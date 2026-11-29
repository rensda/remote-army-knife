//! Connection set-up: TCP, X.224 negotiation (NLA only), TLS with the certificate policy
//! of spec 7, then CredSSP. Credentials are only ever sent over a TLS session whose
//! certificate was accepted.
//!
//! The TLS callback is synchronous and cannot wait for the user. So one [`attempt`] either
//! finishes, or stops and reports what it needs (a certificate decision, a password); the
//! [`drive`] loop asks the user and starts a fresh attempt.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ironrdp_connector::{ClientConnector, ConnectionOutcome, ConnectionResult, ConnectorError, ConnectorErrorKind, Credentials, ServerName};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::cert::{CertGate, CertState, CertStatus, CertStatusLookup};
use super::config::{build_config, split_account};
use super::RdpParams;

/// TCP connect (spec: 15 s).
pub const TCP_TIMEOUT: Duration = Duration::from_secs(15);
/// One network attempt from TCP to the first frame, without the time the user needs to
/// answer a question.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60);
/// Failed logins per connect.
pub const MAX_AUTH_FAILURES: u32 = 3;

pub type UpgradedFramed = ironrdp_tokio::TokioFramed<ironrdp_tls::TlsStream<TcpStream>>;

/// Adds the static channels (DisplayControl, clipboard) to a fresh connector.
pub type ChannelSetup = Arc<dyn Fn(ClientConnector) -> ClientConnector + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpError {
    Unreachable,
    Timeout,
    TlsFailed,
    CertRejected,
    NlaRequired,
    AuthFailed,
    NoPassword,
    /// Internal detail for logs; only [`RdpError::code`] reaches the UI.
    Protocol(String),
    Disconnected,
}

impl RdpError {
    pub fn code(&self) -> &'static str {
        match self {
            RdpError::Unreachable => "rdp.unreachable",
            RdpError::Timeout => "rdp.timeout",
            RdpError::TlsFailed => "rdp.tls_failed",
            RdpError::CertRejected => "rdp.cert_rejected",
            RdpError::NlaRequired => "rdp.nla_required",
            RdpError::AuthFailed => "rdp.auth_failed",
            RdpError::NoPassword => "rdp.no_password",
            RdpError::Protocol(_) => "rdp.protocol",
            RdpError::Disconnected => "rdp.disconnected",
        }
    }
}

/// What the connection needs from the user and the vault.
#[async_trait]
pub trait RdpUi: Send + Sync {
    /// Unknown or changed certificate: may we trust exactly this fingerprint?
    async fn confirm_cert(&self, host: &str, port: u16, fingerprint: &str, old: Option<&str>) -> bool;
    /// Password for `username`; `failed` = logins that failed so far. `None` = cancelled.
    async fn ask_password(&self, username: &str, failed: u32) -> Option<(Zeroizing<String>, bool)>;
    /// Remember a confirmed certificate (called only after a TLS session with it succeeded).
    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str);
    /// The remembered certificate fingerprint for host:port, if any.
    fn known_cert(&self, host: &str, port: u16) -> Option<String>;
}

/// Outcome of one network attempt.
pub enum Step<T> {
    Done(T),
    /// TLS was refused by our certificate policy; the user has to decide.
    AskCert { fingerprint: String, old_fingerprint: Option<String> },
    /// TLS is verified but we have no password yet.
    AskPassword,
    /// The server rejected the credentials.
    AuthFailed,
}

pub struct Connected {
    pub framed: UpgradedFramed,
    pub result: ConnectionResult,
    pub cert: CertState,
}

/// The credentials that worked. `Debug` hides the password.
pub struct Login {
    /// The password used for the successful login (for reconnecting).
    pub password: Option<Zeroizing<String>>,
    /// The user typed it and ticked "save".
    pub save: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("password", &self.password.as_ref().map(|_| "***")).field("save", &self.save).finish()
    }
}

/// Run attempts until one is done, asking the user in between. `attempt` gets the
/// fingerprint the user confirmed (if any) and the password to use (if any). Returns the
/// result and the [`Login`] that worked.
pub async fn drive<T, F, Fut>(
    host: &str,
    port: u16,
    username: &str,
    password: Option<Zeroizing<String>>,
    ui: &dyn RdpUi,
    mut attempt: F,
) -> Result<(T, Login), RdpError>
where
    F: FnMut(Option<String>, Option<Zeroizing<String>>) -> Fut,
    Fut: Future<Output = Result<Step<T>, RdpError>>,
{
    let mut password = password;
    let mut save = false;
    let mut confirmed: Option<String> = None;
    let mut failed = 0;
    loop {
        let step = attempt(confirmed.clone(), password.clone()).await?;
        match step {
            Step::Done(t) => return Ok((t, Login { password, save })),
            Step::AskCert { fingerprint, old_fingerprint } => {
                // A second question means the server showed a different certificate than
                // the one the user just accepted.
                if confirmed.is_some() || !ui.confirm_cert(host, port, &fingerprint, old_fingerprint.as_deref()).await {
                    return Err(RdpError::CertRejected);
                }
                confirmed = Some(fingerprint);
            }
            Step::AskPassword => match ui.ask_password(username, failed).await {
                Some((p, s)) => {
                    password = Some(p);
                    save = s;
                }
                None => return Err(RdpError::NoPassword),
            },
            Step::AuthFailed => {
                failed += 1;
                if failed >= MAX_AUTH_FAILURES {
                    return Err(RdpError::AuthFailed);
                }
                match ui.ask_password(username, failed).await {
                    Some((p, s)) => {
                        password = Some(p);
                        save = s;
                    }
                    None => return Err(RdpError::NoPassword),
                }
            }
        }
    }
}

/// Kerberos is not supported (spec 4); sspi falls back to NTLM.
struct NoNetwork;

impl ironrdp_tokio::NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("Kerberos is not supported"))
    }
}

fn is_auth_failure(e: &ConnectorError) -> bool {
    match e.kind() {
        ConnectorErrorKind::AccessDenied => true,
        ConnectorErrorKind::Credssp(s) => matches!(
            s.error_type,
            sspi::ErrorKind::LogonDenied
                | sspi::ErrorKind::UnknownCredentials
                | sspi::ErrorKind::NoCredentials
                | sspi::ErrorKind::IncompleteCredentials
        ),
        _ => false,
    }
}

/// One network attempt: TCP, negotiation, TLS (policy via [`CertGate`]), then CredSSP and
/// the rest of the connection sequence if a password is available.
pub async fn attempt(
    p: &RdpParams,
    size: (u16, u16),
    scale: u32,
    ui: &dyn RdpUi,
    channels: &ChannelSetup,
    confirmed: Option<String>,
    password: Option<Zeroizing<String>>,
) -> Result<Step<Connected>, RdpError> {
    match tokio::time::timeout(ATTEMPT_TIMEOUT, attempt_inner(p, size, scale, ui, channels, confirmed, password)).await {
        Ok(r) => r,
        Err(_) => Err(RdpError::Timeout),
    }
}

async fn attempt_inner(
    p: &RdpParams,
    size: (u16, u16),
    scale: u32,
    ui: &dyn RdpUi,
    channels: &ChannelSetup,
    confirmed: Option<String>,
    password: Option<Zeroizing<String>>,
) -> Result<Step<Connected>, RdpError> {
    let tcp = match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect((p.host.as_str(), p.port))).await {
        Err(_) => return Err(RdpError::Timeout),
        Ok(Err(_)) => return Err(RdpError::Unreachable),
        Ok(Ok(t)) => t,
    };
    let _ = tcp.set_nodelay(true);
    let client_addr = tcp.local_addr().map_err(|e| RdpError::Protocol(e.to_string()))?;
    let account = split_account(&p.username);
    // The real password goes in only after TLS is verified.
    let mut connector = channels(ClientConnector::new(build_config(p, &account, "", size, scale), client_addr));

    let mut framed = ironrdp_tokio::TokioFramed::new(tcp);
    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await.map_err(|e| match e.kind() {
        ConnectorErrorKind::Negotiation(_) | ConnectorErrorKind::Reason(_) => RdpError::NlaRequired,
        _ => RdpError::Protocol(e.to_string()),
    })?;
    let tcp = framed.into_inner_no_leftover();

    // The TLS callback must own its data: take the remembered fingerprint now.
    let known = ui.known_cert(&p.host, p.port);
    let lookup: CertStatusLookup = Arc::new(move |fp: &str| match &known {
        Some(k) if k == fp => CertStatus::Trusted,
        Some(k) => CertStatus::Changed { old_fingerprint: k.clone() },
        None => CertStatus::Unknown,
    });
    let gate = CertGate::new(lookup, confirmed.clone());
    let (tls, cert) = match ironrdp_tls::upgrade_with_certificate_validation_callback(tcp, &p.host, gate.callback()).await {
        Ok(v) => v,
        Err(_) => {
            return match gate.take_question() {
                Some((fingerprint, old_fingerprint)) => Ok(Step::AskCert { fingerprint, old_fingerprint }),
                None => Err(RdpError::TlsFailed),
            }
        }
    };
    let cert_state = if gate.pinned() { CertState::Pinned } else { CertState::Ca };
    // A fingerprint the user confirmed is remembered as soon as a TLS session with it
    // succeeded, even if the login fails afterwards.
    if let (true, Some(fp)) = (gate.pinned(), &confirmed) {
        ui.trust_cert(&p.host, p.port, fp);
    }
    let Some(password) = password else {
        return Ok(Step::AskPassword);
    };
    connector.config.credentials =
        Credentials::UsernamePassword { username: account.username.clone(), password: password.as_str().to_owned() };
    let public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| RdpError::Protocol("no server public key".into()))?
        .to_owned();
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new(tls);
    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut NoNetwork,
        ServerName::new(p.host.clone()),
        public_key,
        None,
    )
    .await;
    match outcome {
        Ok(ConnectionOutcome::Connected(result)) => Ok(Step::Done(Connected { framed, result, cert: cert_state })),
        Ok(_) => Err(RdpError::Protocol("server redirection is not supported".into())),
        Err(e) if is_auth_failure(&e) => Ok(Step::AuthFailed),
        Err(e) => Err(RdpError::Protocol(e.to_string())),
    }
}

/// Connect with the full policy: [`drive`] over [`attempt`].
pub async fn connect(
    p: &RdpParams,
    size: (u16, u16),
    scale: u32,
    ui: &dyn RdpUi,
    channels: ChannelSetup,
) -> Result<(Connected, Login), RdpError> {
    drive(&p.host, p.port, &p.username, p.password.clone(), ui, |confirmed, password| {
        let channels = channels.clone();
        async move { attempt(p, size, scale, ui, &channels, confirmed, password).await }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeUi {
        /// Answers for `confirm_cert`, in order.
        confirm: Mutex<Vec<bool>>,
        /// Answers for `ask_password`, in order.
        passwords: Mutex<Vec<Option<(&'static str, bool)>>>,
        log: Mutex<Vec<String>>,
    }

    impl FakeUi {
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl RdpUi for FakeUi {
        async fn confirm_cert(&self, host: &str, port: u16, fingerprint: &str, old: Option<&str>) -> bool {
            self.log.lock().unwrap().push(format!("confirm {host}:{port} {fingerprint} old={old:?}"));
            self.confirm.lock().unwrap().remove(0)
        }
        async fn ask_password(&self, username: &str, failed: u32) -> Option<(Zeroizing<String>, bool)> {
            self.log.lock().unwrap().push(format!("password {username} failed={failed}"));
            self.passwords.lock().unwrap().remove(0).map(|(p, s)| (Zeroizing::new(p.to_string()), s))
        }
        fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) {
            self.log.lock().unwrap().push(format!("trust {host}:{port} {fingerprint}"));
        }
        fn known_cert(&self, _host: &str, _port: u16) -> Option<String> {
            None
        }
    }

    type Scripted = std::future::Ready<Result<Step<u32>, RdpError>>;
    type Seen = Arc<Mutex<Vec<String>>>;

    /// Scripted attempts: each call pops the next step and records its inputs.
    #[allow(clippy::type_complexity)]
    fn script(
        steps: Vec<Result<Step<u32>, RdpError>>,
    ) -> (impl FnMut(Option<String>, Option<Zeroizing<String>>) -> Scripted, Seen) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let mut steps = steps.into_iter();
        let f = move |confirmed: Option<String>, pw: Option<Zeroizing<String>>| {
            seen2.lock().unwrap().push(format!("{confirmed:?} {:?}", pw.as_deref().map(|s| s.as_str())));
            std::future::ready(steps.next().expect("no more scripted steps"))
        };
        (f, seen)
    }

    fn ask(fp: &str) -> Result<Step<u32>, RdpError> {
        Ok(Step::AskCert { fingerprint: fp.into(), old_fingerprint: None })
    }

    #[tokio::test]
    async fn unknown_cert_is_confirmed_then_retried_with_it() {
        let ui = FakeUi { confirm: Mutex::new(vec![true]), ..Default::default() };
        let (f, seen) = script(vec![ask("FP1"), Ok(Step::Done(7))]);
        let r = drive("dc", 3389, "alice", Some(Zeroizing::new("pw".into())), &ui, f).await.unwrap();
        assert_eq!(r.0, 7);
        assert!(!r.1.save, "stored password is not saved again");
        assert_eq!(r.1.password.as_deref().map(|s| s.as_str()), Some("pw"), "used password is returned");
        assert_eq!(ui.log(), vec!["confirm dc:3389 FP1 old=None"], "trusting is the attempt's job, after TLS");
        assert_eq!(*seen.lock().unwrap(), vec!["None Some(\"pw\")", "Some(\"FP1\") Some(\"pw\")"]);
    }

    #[tokio::test]
    async fn declined_cert_fails_cert_rejected_and_is_not_trusted() {
        let ui = FakeUi { confirm: Mutex::new(vec![false]), ..Default::default() };
        let (f, _) = script(vec![ask("FP1")]);
        let e = drive("dc", 3389, "alice", None, &ui, f).await.unwrap_err();
        assert_eq!(e, RdpError::CertRejected);
        assert_eq!(ui.log(), vec!["confirm dc:3389 FP1 old=None"], "no password asked, nothing trusted");
    }

    #[tokio::test]
    async fn confirmation_is_bound_to_the_shown_fingerprint() {
        let ui = FakeUi { confirm: Mutex::new(vec![true]), ..Default::default() };
        let (f, _) = script(vec![ask("FP1"), ask("FP2")]);
        let e = drive("dc", 3389, "alice", None, &ui, f).await.unwrap_err();
        assert_eq!(e, RdpError::CertRejected);
        assert!(!ui.log().iter().any(|l| l.starts_with("trust")), "nothing trusted");
        assert_eq!(ui.log().len(), 1, "asked only once");
    }

    #[tokio::test]
    async fn changed_cert_passes_old_fingerprint() {
        let ui = FakeUi { confirm: Mutex::new(vec![false]), ..Default::default() };
        let (f, _) = script(vec![Ok(Step::AskCert { fingerprint: "NEW".into(), old_fingerprint: Some("OLD".into()) })]);
        let _ = drive("dc", 3389, "alice", None, &ui, f).await;
        assert_eq!(ui.log(), vec!["confirm dc:3389 NEW old=Some(\"OLD\")"]);
    }

    #[tokio::test]
    async fn missing_password_is_asked_after_tls_and_returned_for_saving() {
        let ui = FakeUi { passwords: Mutex::new(vec![Some(("typed", true))]), ..Default::default() };
        let (f, seen) = script(vec![Ok(Step::AskPassword), Ok(Step::Done(1))]);
        let (_, login) = drive("dc", 3389, "alice", None, &ui, f).await.unwrap();
        assert!(login.save);
        assert_eq!(login.password.as_deref().map(|s| s.as_str()), Some("typed"));
        assert_eq!(ui.log(), vec!["password alice failed=0"]);
        assert_eq!(seen.lock().unwrap()[1], "None Some(\"typed\")");
    }

    #[tokio::test]
    async fn prompted_password_without_save_is_not_returned() {
        let ui = FakeUi { passwords: Mutex::new(vec![Some(("typed", false))]), ..Default::default() };
        let (f, _) = script(vec![Ok(Step::AskPassword), Ok(Step::Done(1))]);
        assert!(!drive("dc", 3389, "alice", None, &ui, f).await.unwrap().1.save);
    }

    #[tokio::test]
    async fn wrong_password_retries_three_times_then_auth_failed() {
        let ui = FakeUi {
            passwords: Mutex::new(vec![Some(("b", false)), Some(("c", false))]),
            ..Default::default()
        };
        let (f, seen) = script(vec![Ok(Step::AuthFailed), Ok(Step::AuthFailed), Ok(Step::AuthFailed)]);
        let e = drive("dc", 3389, "alice", Some(Zeroizing::new("a".into())), &ui, f).await.unwrap_err();
        assert_eq!(e, RdpError::AuthFailed);
        assert_eq!(ui.log(), vec!["password alice failed=1", "password alice failed=2"]);
        assert_eq!(seen.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn cancelled_password_prompt_is_no_password() {
        let ui = FakeUi { passwords: Mutex::new(vec![None]), ..Default::default() };
        let (f, _) = script(vec![Ok(Step::AskPassword)]);
        assert_eq!(drive("dc", 3389, "alice", None, &ui, f).await.unwrap_err(), RdpError::NoPassword);
    }

    #[tokio::test]
    async fn errors_pass_through() {
        let ui = FakeUi::default();
        let (f, _) = script(vec![Err(RdpError::NlaRequired)]);
        assert_eq!(drive("dc", 3389, "alice", None, &ui, f).await.unwrap_err(), RdpError::NlaRequired);
    }

    #[test]
    fn error_codes() {
        assert_eq!(RdpError::Unreachable.code(), "rdp.unreachable");
        assert_eq!(RdpError::Timeout.code(), "rdp.timeout");
        assert_eq!(RdpError::TlsFailed.code(), "rdp.tls_failed");
        assert_eq!(RdpError::CertRejected.code(), "rdp.cert_rejected");
        assert_eq!(RdpError::NlaRequired.code(), "rdp.nla_required");
        assert_eq!(RdpError::AuthFailed.code(), "rdp.auth_failed");
        assert_eq!(RdpError::NoPassword.code(), "rdp.no_password");
        assert_eq!(RdpError::Protocol("x".into()).code(), "rdp.protocol");
        assert_eq!(RdpError::Disconnected.code(), "rdp.disconnected");
    }
}
