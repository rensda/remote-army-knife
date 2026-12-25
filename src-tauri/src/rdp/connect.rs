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
use ironrdp_connector::credssp::{CredsspAuth, CredsspSequence};
use ironrdp_connector::{
    custom_err, reason_err, ClientConnector, ConnectionOutcome, ConnectionResult, ConnectorError, ConnectorErrorKind,
    ConnectorResult, Credentials, MultitransportResult, ServerName,
};
use ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu;
use ironrdp_tokio::FramedWrite as _;
use sspi::credssp::TsRequest;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::cert::{CertAsk, CertGate, CertState, CertStatusLookup};
use super::config::{build_config, split_account};
use super::kerberos::{self, plan_auth, AuthPlan, CredsspFailure};
use super::RdpParams;
pub use crate::hostkeys::KnownCert;
use crate::tcp::Tcp;
use rm_vault::Protocol;

/// TCP connect (spec: 15 s).
pub const TCP_TIMEOUT: Duration = Duration::from_secs(15);
/// One network attempt from TCP to the first frame, without the time the user needs to
/// answer a question.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60);
/// Failed logins per connect.
pub const MAX_AUTH_FAILURES: u32 = 3;
/// The oldest CredSSP version RAK signs in to. Since version 5 (Windows update of March 2018)
/// both sides prove with a hash over a nonce that they see the same TLS key. Before, the client
/// sealed the key as it is: a server in the middle chooses those bytes in its certificate and can
/// pass them on as a signed message of the user (CVE-2018-0886). Windows refuses it as well.
pub const MIN_CREDSSP_VERSION: u32 = 5;

pub type UpgradedFramed = ironrdp_tokio::TokioFramed<ironrdp_tls::TlsStream<Tcp>>;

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
    /// Locked, disabled or expired account.
    AccountRestricted,
    /// The server's CredSSP version is below [`MIN_CREDSSP_VERSION`].
    CredsspOutdated,
    /// Internal detail for logs; only [`RdpError::code`] reaches the UI.
    Protocol(String),
    Disconnected,
    /// Hyper-V host: the VM is unknown, not running, or the host closed after the PCB.
    HyperVVm,
    /// Hyper-V host: login refused. Same retry flow as [`RdpError::AuthFailed`]; the text adds the
    /// Hyper-V Administrators hint, because nothing tells "denied" from "wrong password".
    HyperVAuthFailed,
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
            RdpError::AccountRestricted => "rdp.account_restricted",
            RdpError::CredsspOutdated => "rdp.credssp_outdated",
            RdpError::Protocol(_) => "rdp.protocol",
            RdpError::Disconnected => "rdp.disconnected",
            RdpError::HyperVVm => "rdp.hyperv_vm",
            RdpError::HyperVAuthFailed => "rdp.hyperv_auth_failed",
        }
    }
}

/// What the connection needs from the user and the vault.
#[async_trait]
pub trait RdpUi: Send + Sync {
    /// Unknown or changed certificate: may we trust exactly this fingerprint?
    async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool;
    /// User name and password. `username` empty = ask for the user name too; `failed` =
    /// logins that failed so far. `None` = cancelled.
    async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer>;
    /// Remember a confirmed certificate (called only after a TLS session with it succeeded).
    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str);
    /// What the vault and this PC know about the certificate of host:port.
    fn known_cert(&self, host: &str, port: u16) -> KnownCert;
    /// A TLS session with this pinned certificate (known or just confirmed) succeeded.
    fn cert_accepted(&self, _host: &str, _port: u16, _fingerprint: &str) {}
    /// A TLS session succeeded with this certificate, which a CA of the system vouches for.
    fn cert_from_ca(&self, _host: &str, _port: u16, _fingerprint: &str) {}
    /// The per-PC setting "Kerberos-Server" (`host` or `host:port`); `None` = DNS SRV.
    fn kerberos_kdc(&self) -> Option<String> {
        None
    }
}

/// Outcome of one network attempt.
pub enum Step<T> {
    Done(T),
    /// TLS was refused by our certificate policy; the user has to decide.
    AskCert(CertAsk),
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

/// What the user typed at the login prompt. No `Debug`: holds the password.
pub struct LoginAnswer {
    /// The user name; the asked one unchanged unless the prompt asked for it.
    pub username: String,
    pub password: Zeroizing<String>,
    pub save: bool,
}

/// The credentials that worked. `Debug` hides the password.
pub struct Login {
    /// The user name used (typed at the prompt if the session had none).
    pub username: String,
    /// The password used for the successful login (for reconnecting).
    pub password: Option<Zeroizing<String>>,
    /// The user typed it and ticked "save".
    pub save: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("save", &self.save)
            .finish()
    }
}

/// Run attempts until one is done, asking the user in between. `attempt` gets the
/// fingerprint the user confirmed (if any), the user name and the password to use (if any).
/// Without a user name no password is used until the user typed both, after the
/// certificate check. Returns the result and the [`Login`] that worked.
pub async fn drive<T, F, Fut>(
    host: &str,
    port: u16,
    username: &str,
    password: Option<Zeroizing<String>>,
    ui: &dyn RdpUi,
    mut attempt: F,
) -> Result<(T, Login), RdpError>
where
    F: FnMut(Option<String>, String, Option<Zeroizing<String>>) -> Fut,
    Fut: Future<Output = Result<Step<T>, RdpError>>,
{
    let mut username = username.trim().to_string();
    let ask_user = username.is_empty();
    let mut password = if ask_user { None } else { password };
    let mut save = false;
    let mut confirmed: Option<String> = None;
    let mut failed = 0;
    loop {
        let step = attempt(confirmed.clone(), username.clone(), password.clone()).await?;
        match step {
            Step::Done(t) => return Ok((t, Login { username, password, save })),
            Step::AskCert(ask) => {
                // A second question means the server showed a different certificate than
                // the one the user just accepted.
                if confirmed.is_some() || !ui.confirm_cert(host, port, &ask).await {
                    return Err(RdpError::CertRejected);
                }
                confirmed = Some(ask.fingerprint);
                continue;
            }
            Step::AskPassword => {}
            Step::AuthFailed => {
                failed += 1;
                if failed >= MAX_AUTH_FAILURES {
                    return Err(RdpError::AuthFailed);
                }
            }
        }
        let asked = if ask_user { "" } else { username.as_str() };
        let Some(a) = ui.ask_login(asked, failed).await else { return Err(RdpError::NoPassword) };
        if ask_user && !a.username.trim().is_empty() {
            username = a.username.trim().to_string();
        }
        password = Some(a.password);
        // A typed user name is not stored in the session, so neither is its password.
        save = a.save && !ask_user;
    }
}

/// The detail of the protocol error of a server below [`MIN_CREDSSP_VERSION`].
const OUTDATED_CREDSSP: &str = "the server's CredSSP version is too old";

/// Length of the signature at the beginning of the server's pubKeyAuth.
const KEY_SIGNATURE: usize = 16;

/// What sspi leaves out when it reads a CredSSP message of the server. sspi must not get a
/// message this refuses: it answers it at once, or panics if the signature is cut off. That
/// would end the task without a word to the tab, which would wait for ever.
pub(super) fn check_credssp(message: &TsRequest) -> ConnectorResult<()> {
    // A refused login comes first, so that a wrong password is shown as such.
    message.check_error().map_err(credssp_err)?;
    if message.version < MIN_CREDSSP_VERSION {
        return Err(reason_err!("CredSSP", "{OUTDATED_CREDSSP}"));
    }
    if message.pub_key_auth.as_ref().is_some_and(|key| key.len() < KEY_SIGNATURE) {
        return Err(reason_err!("CredSSP", "the server's pubKeyAuth is too short"));
    }
    Ok(())
}

pub(super) fn credssp_err(e: sspi::Error) -> ConnectorError {
    ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e))
}

/// The connection after TLS: CredSSP with NTLM unless it is already done (Kerberos), then the rest
/// of the sequence. The same steps as `ironrdp_tokio::connect_finalize` 0.14, whose future rustc
/// cannot prove to be `Send` (it nests async closures), and `tokio::spawn` needs that; and with
/// [`check_credssp`] and [`kerberos::TsRequestHint`].
async fn finalize<S>(
    mut connector: ClientConnector,
    framed: &mut ironrdp_tokio::Framed<S>,
    server_name: ServerName,
    server_public_key: Vec<u8>,
) -> ConnectorResult<ConnectionOutcome>
where
    S: ironrdp_tokio::FramedRead + ironrdp_tokio::FramedWrite,
{
    let mut buf = ironrdp_core::WriteBuf::new();
    if connector.should_perform_credssp() {
        let (mut sequence, mut request) =
            CredsspSequence::init_for_connector(&connector, server_name, server_public_key, CredsspAuth::Ntlm)?;
        loop {
            // NTLM never contacts a KDC, so a request to the network is an error here. Kerberos
            // runs through [`kerberos::credssp`].
            let state = sequence.process_ts_request(request).resolve_to_result().map_err(credssp_err)?;
            let more = matches!(state, sspi::credssp::ClientState::ReplyNeeded(_));
            buf.clear();
            if let Some(len) = sequence.handle_process_result(state, &mut buf)?.size() {
                framed.write_all(&buf[..len]).await.map_err(|e| custom_err!("write all", e))?;
            }
            let Some(hint) = sequence.next_pdu_hint() else { break };
            let hint = if more { &kerberos::TsRequestHint } else { hint };
            let pdu = framed.read_by_hint(hint).await.map_err(|e| custom_err!("read frame by hint", e))?;
            let Some(next) = sequence.decode_server_message(&pdu)? else { break };
            check_credssp(&next)?;
            request = next;
        }
        connector.complete_credssp(sequence)?;
    }
    loop {
        if connector.should_perform_multitransport() {
            // RAK never announces UDP; a server that asks anyway is told no.
            let no = MultitransportResult::Failure(MultitransportResponsePdu::E_ABORT);
            ironrdp_tokio::complete_multitransport(&mut connector, framed, no).await?;
            continue;
        }
        ironrdp_tokio::single_sequence_step(framed, &mut connector, &mut buf).await?;
        if let Some(outcome) = connector.state.take_outcome() {
            return Ok(outcome);
        }
    }
}

/// How a failed CredSSP exchange should be handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    /// Wrong user name or password: ask again.
    Retry,
    /// Locked, disabled or expired account: asking again does not help.
    Account,
}

/// Windows reports a rejected NTLM login as a TSRequest error code (NTSTATUS), which sspi
/// turns into `InvalidToken` with `nstatus` set; older paths use the SSPI error kinds.
pub fn login_error(e: &ConnectorError) -> Option<LoginError> {
    use sspi::credssp::NStatusCode as S;
    match e.kind() {
        ConnectorErrorKind::AccessDenied => Some(LoginError::Retry),
        ConnectorErrorKind::Credssp(s) => match s.nstatus {
            Some(S::LOGON_FAILURE | S::WRONG_PASSWORD | S::NO_SUCH_USER) => Some(LoginError::Retry),
            Some(S::ACCOUNT_LOCKED_OUT | S::ACCOUNT_DISABLED | S::PASSWORD_EXPIRED | S::PASSWORD_MUST_CHANGE) => {
                Some(LoginError::Account)
            }
            _ => matches!(
                s.error_type,
                sspi::ErrorKind::LogonDenied
                    | sspi::ErrorKind::UnknownCredentials
                    | sspi::ErrorKind::NoCredentials
                    | sspi::ErrorKind::IncompleteCredentials
            )
            .then_some(LoginError::Retry),
        },
        _ => None,
    }
}

/// The activation factory with a config that carries no password.
pub fn scrubbed_activation(
    f: &ironrdp_connector::connection_activation::ConnectionActivationFactory,
    p: &RdpParams,
    account: &super::config::Account,
    size: (u16, u16),
    scale: u32,
) -> ironrdp_connector::connection_activation::ConnectionActivationFactory {
    ironrdp_connector::connection_activation::ConnectionActivationFactory::new(
        activation_config(p, account, size, scale),
        f.io_channel_id(),
        f.user_channel_id(),
    )
}

/// The config the activation factory keeps: as for the connection, without the password.
fn activation_config(p: &RdpParams, account: &super::config::Account, size: (u16, u16), scale: u32) -> ironrdp_connector::Config {
    build_config(p, account, "", size, scale)
}

/// Preconnection PDU version 2 (MS-RDPEPS 2.2.1.2) with `Id = 0` and `vm_id` as the string.
/// Fails for a `vm_id` whose length does not fit its 16-bit field.
pub fn preconnection_bytes(vm_id: &str) -> Result<Vec<u8>, RdpError> {
    let pdu =
        ironrdp_pdu::pcb::PreconnectionBlob { version: ironrdp_pdu::pcb::PcbVersion::V2, id: 0, v2_payload: Some(vm_id.into()) };
    ironrdp_core::encode_vec(&pdu).map_err(|e| RdpError::Protocol(e.to_string()))
}

/// One network attempt: TCP, negotiation, TLS (policy via [`CertGate`]), then CredSSP and
/// the rest of the connection sequence if a password is available.
#[allow(clippy::too_many_arguments)]
pub async fn attempt(
    p: &RdpParams,
    size: (u16, u16),
    scale: u32,
    ui: &dyn RdpUi,
    channels: &ChannelSetup,
    confirmed: Option<String>,
    username: String,
    password: Option<Zeroizing<String>>,
) -> Result<Step<Connected>, RdpError> {
    let run = async {
        let first = attempt_inner(p, size, scale, ui, channels, confirmed.clone(), username.clone(), password.clone(), None).await?;
        match first {
            Conn::Step(step) => Ok(step),
            // Kerberos failed without refusing the login: the same attempt again with NTLM, on a
            // fresh connection that must show the certificate the Kerberos session had.
            Conn::KerberosFailed { fingerprint } => {
                match attempt_inner(p, size, scale, ui, channels, confirmed, username, password, Some(fingerprint)).await? {
                    Conn::Step(step) => Ok(step),
                    Conn::KerberosFailed { .. } => Err(RdpError::Protocol(KERBEROS_REDO_FAILED.into())),
                }
            }
        }
    };
    match tokio::time::timeout(ATTEMPT_TIMEOUT, run).await {
        Ok(r) => r,
        Err(_) => Err(RdpError::Timeout),
    }
}

/// What one connection of an [`attempt`] ended with. Passed back once per connection, like
/// [`Step`], so the size of the connected variant does not matter.
#[allow(clippy::large_enum_variant)]
enum Conn {
    Step(Step<Connected>),
    /// Kerberos failed for a reason other than a refused login (KDC error, KDC gone, sspi
    /// error); the TLS session had the certificate with this fingerprint.
    KerberosFailed {
        fingerprint: String,
    },
}

/// SHA-256 fingerprint of the certificate the server showed in this TLS session.
fn peer_fingerprint(tls: &ironrdp_tls::TlsStream<Tcp>) -> Option<String> {
    let der = tls.get_ref().1.peer_certificates()?.first()?;
    Some(super::cert::fingerprint(der.as_ref()))
}

#[allow(clippy::too_many_arguments)]
async fn attempt_inner(
    p: &RdpParams,
    size: (u16, u16),
    scale: u32,
    ui: &dyn RdpUi,
    channels: &ChannelSetup,
    confirmed: Option<String>,
    username: String,
    password: Option<Zeroizing<String>>,
    // `Some`: redo with NTLM after a Kerberos failure, only with the certificate of this fingerprint.
    ntlm_with_cert: Option<String>,
) -> Result<Conn, RdpError> {
    let tcp = match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect((p.host.as_str(), p.port))).await {
        Err(_) => return Err(RdpError::Timeout),
        Ok(Err(_)) => return Err(RdpError::Unreachable),
        Ok(Ok(t)) => t,
    };
    let _ = tcp.set_nodelay(true);
    let mut tcp = Tcp::new(tcp);
    if let Some(vm) = &p.vm_id {
        // Hyper-V names the VM in a Preconnection PDU that precedes the X.224 request.
        use tokio::io::AsyncWriteExt;
        let pcb = preconnection_bytes(vm)?;
        let sent = async {
            tcp.write_all(&pcb).await?;
            tcp.flush().await
        };
        sent.await.map_err(|e| RdpError::Protocol(e.to_string()))?;
    }
    let client_addr = tcp.local_addr().map_err(|e| RdpError::Protocol(e.to_string()))?;
    let account = split_account(&username);
    // The real password goes in only after TLS is verified.
    let mut connector = channels(ClientConnector::new(build_config(p, &account, "", size, scale), client_addr));

    let mut framed = ironrdp_tokio::TokioFramed::new(tcp);
    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await.map_err(|e| match e.kind() {
        ConnectorErrorKind::Negotiation(_) | ConnectorErrorKind::Reason(_) => RdpError::NlaRequired,
        _ => RdpError::Protocol(e.to_string()),
    })?;
    let tcp = framed.into_inner_no_leftover();

    // The TLS callback must own its data: take what is remembered now.
    let known = ui.known_cert(&p.host, p.port);
    let lookup: CertStatusLookup = Arc::new(move |fp: &str| known.status(fp));
    let gate = CertGate::new(lookup, confirmed.clone());
    let (tls, cert) = match ironrdp_tls::upgrade_with_certificate_validation_callback(tcp, &p.host, gate.callback()).await {
        Ok(v) => v,
        Err(_) => {
            return match gate.take_question() {
                // The NTLM redo never asks: another certificate is refused.
                Some(_) if ntlm_with_cert.is_some() => Err(RdpError::CertRejected),
                Some(ask) => Ok(Conn::Step(Step::AskCert(ask))),
                None => Err(RdpError::TlsFailed),
            };
        }
    };
    let cert_state = if gate.pinned() { CertState::Pinned } else { CertState::Ca };
    let shown = peer_fingerprint(&tls);
    if let Some(want) = &ntlm_with_cert {
        if shown.as_deref() != Some(want.as_str()) {
            return Err(RdpError::CertRejected);
        }
    } else {
        // A fingerprint the user confirmed is remembered as soon as a TLS session with it
        // succeeded, even if the login fails afterwards.
        if let (true, Some(fp)) = (gate.pinned(), &confirmed) {
            ui.trust_cert(&p.host, p.port, fp);
        }
        match (gate.accepted(), &shown) {
            (Some(fp), _) => ui.cert_accepted(&p.host, p.port, &fp),
            (None, Some(fp)) => ui.cert_from_ca(&p.host, p.port, fp),
            (None, None) => {}
        }
    }
    let Some(password) = password else {
        return Ok(Conn::Step(Step::AskPassword));
    };
    connector.config.credentials =
        Credentials::UsernamePassword { username: account.username.clone(), password: password.as_str().to_owned() };
    let public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| RdpError::Protocol("no server public key".into()))?
        .to_owned();
    // Kerberos or NTLM is decided only now, after the certificate check: a rejected
    // certificate sends nothing to the KDC either.
    let protocol = if p.vm_id.is_some() { Protocol::HyperV } else { Protocol::Rdp };
    let plan = match ntlm_with_cert {
        Some(_) => AuthPlan::Ntlm,
        None => plan_auth(&username, &p.host, protocol, ui.kerberos_kdc().as_deref()).await,
    };
    tracing::debug!(kerberos = matches!(plan, AuthPlan::Kerberos { .. }), "RDP sign-in");
    ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new(tls);
    let outcome = async {
        if let AuthPlan::Kerberos { kdc, spn, .. } = &plan {
            kerberos::credssp(&mut framed, &mut connector, *kdc, spn, public_key.clone()).await?;
        }
        // After a Kerberos CredSSP the connector is past CredSSP and this only finishes the
        // connection; otherwise it runs the NTLM CredSSP as before.
        Box::pin(finalize(connector, &mut framed, ServerName::new(p.host.clone()), public_key))
            .await
            .map_err(CredsspFailure::Connector)
    }
    .await;
    match outcome {
        Ok(ConnectionOutcome::Connected(mut result)) => {
            let d = result.desktop_size;
            if !super::config::server_size_ok(d.width, d.height) {
                return Err(RdpError::Protocol(format!("desktop size {}x{} out of range", d.width, d.height)));
            }
            // The activation factory keeps a copy of the config for later reactivations;
            // it must not keep the password for the whole session.
            result.activation_factory = scrubbed_activation(&result.activation_factory, p, &account, size, scale);
            Ok(Conn::Step(Step::Done(Connected { framed, result, cert: cert_state })))
        }
        Ok(_) => Err(RdpError::Protocol("server redirection is not supported".into())),
        Err(CredsspFailure::Kerberos(why)) => {
            tracing::debug!(%why, "Kerberos failed, redoing the attempt with NTLM");
            let fingerprint = shown.ok_or_else(|| RdpError::Protocol("no server certificate".into()))?;
            Ok(Conn::KerberosFailed { fingerprint })
        }
        Err(CredsspFailure::Connector(e)) => match login_error(&e) {
            Some(LoginError::Retry) => Ok(Conn::Step(Step::AuthFailed)),
            Some(LoginError::Account) => Err(RdpError::AccountRestricted),
            None if matches!(e.kind(), ConnectorErrorKind::Reason(why) if why == OUTDATED_CREDSSP) => Err(RdpError::CredsspOutdated),
            None => Err(RdpError::Protocol(e.to_string())),
        },
    }
}

/// The detail of the protocol error when Kerberos was chosen again on the NTLM redo.
const KERBEROS_REDO_FAILED: &str = "Kerberos on the NTLM connection";

/// On a Hyper-V connection (`hyperv`) a refused login and a connection the host drops are
/// reported with texts that name the account group and the VM.
pub fn hyperv_error(hyperv: bool, e: RdpError) -> RdpError {
    match (hyperv, e) {
        (true, RdpError::AuthFailed) => RdpError::HyperVAuthFailed,
        // a sign-in problem, not a bad VM id
        (true, RdpError::Protocol(m)) if m == KERBEROS_REDO_FAILED => RdpError::Protocol(m),
        (true, RdpError::Protocol(_) | RdpError::Disconnected) => RdpError::HyperVVm,
        (_, e) => e,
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
    drive(&p.host, p.port, &p.username, p.password.clone(), ui, |confirmed, username, password| {
        let channels = channels.clone();
        async move { attempt(p, size, scale, ui, &channels, confirmed, username, password).await }
    })
    .await
    .map_err(|e| hyperv_error(p.vm_id.is_some(), e))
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
        async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool {
            let (fingerprint, old) = (&ask.fingerprint, ask.old_fingerprint.as_deref());
            self.log.lock().unwrap().push(format!("confirm {host}:{port} {fingerprint} old={old:?}"));
            self.confirm.lock().unwrap().remove(0)
        }
        async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
            self.log.lock().unwrap().push(format!("password {username} failed={failed}"));
            let next = self.passwords.lock().unwrap().remove(0);
            next.map(|(p, s)| LoginAnswer { username: username.to_string(), password: Zeroizing::new(p.to_string()), save: s })
        }
        fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) {
            self.log.lock().unwrap().push(format!("trust {host}:{port} {fingerprint}"));
        }
        fn known_cert(&self, _host: &str, _port: u16) -> KnownCert {
            KnownCert::default()
        }
    }

    type Scripted = std::future::Ready<Result<Step<u32>, RdpError>>;
    type Seen = Arc<Mutex<Vec<String>>>;

    /// Scripted attempts: each call pops the next step and records its inputs.
    #[allow(clippy::type_complexity)]
    fn script(
        steps: Vec<Result<Step<u32>, RdpError>>,
    ) -> (impl FnMut(Option<String>, String, Option<Zeroizing<String>>) -> Scripted, Seen) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let mut steps = steps.into_iter();
        let f = move |confirmed: Option<String>, user: String, pw: Option<Zeroizing<String>>| {
            let pw = pw.as_deref().map(|s| s.as_str().to_string());
            seen2.lock().unwrap().push(if user == "alice" {
                format!("{confirmed:?} {pw:?}")
            } else {
                format!("{confirmed:?} {pw:?} {user}")
            });
            std::future::ready(steps.next().expect("no more scripted steps"))
        };
        (f, seen)
    }

    fn ask(fp: &str) -> Result<Step<u32>, RdpError> {
        Ok(Step::AskCert(CertAsk { fingerprint: fp.into(), old_fingerprint: None, name_mismatch: false, changed_by: None }))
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
        let (f, _) = script(vec![Ok(Step::AskCert(CertAsk {
            fingerprint: "NEW".into(),
            old_fingerprint: Some("OLD".into()),
            name_mismatch: false,
            changed_by: None,
        }))]);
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
        let ui = FakeUi { passwords: Mutex::new(vec![Some(("b", false)), Some(("c", false))]), ..Default::default() };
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

#[cfg(test)]
mod review_tests {
    use super::*;
    use sspi::credssp::NStatusCode;

    fn credssp(kind: sspi::ErrorKind, status: Option<NStatusCode>) -> ConnectorError {
        let mut e = sspi::Error::new(kind, "x");
        e.nstatus = status;
        ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e))
    }

    #[test]
    fn logon_failure_status_is_auth_failed() {
        for s in [NStatusCode::LOGON_FAILURE, NStatusCode::WRONG_PASSWORD] {
            assert_eq!(login_error(&credssp(sspi::ErrorKind::InvalidToken, Some(s))), Some(LoginError::Retry));
        }
        assert_eq!(login_error(&credssp(sspi::ErrorKind::LogonDenied, None)), Some(LoginError::Retry));
        assert_eq!(login_error(&ConnectorError::new("CredSSP", ConnectorErrorKind::AccessDenied)), Some(LoginError::Retry));
    }

    #[test]
    fn account_problems_are_not_retried() {
        for s in [NStatusCode::ACCOUNT_LOCKED_OUT, NStatusCode::ACCOUNT_DISABLED, NStatusCode::PASSWORD_EXPIRED] {
            assert_eq!(login_error(&credssp(sspi::ErrorKind::InvalidToken, Some(s))), Some(LoginError::Account));
        }
        assert_eq!(RdpError::AccountRestricted.code(), "rdp.account_restricted");
    }

    #[test]
    fn other_errors_are_not_login_errors() {
        assert_eq!(login_error(&credssp(sspi::ErrorKind::InvalidToken, None)), None);
        assert_eq!(login_error(&ConnectorError::new("x", ConnectorErrorKind::General)), None);
    }

    #[test]
    fn an_old_credssp_version_is_refused_but_a_refused_login_comes_first() {
        let message = |version, error_code| TsRequest { version, error_code, ..Default::default() };
        for version in [5, 6, u32::MAX] {
            assert!(check_credssp(&message(version, None)).is_ok(), "{version}");
        }
        for version in [0, 2, 4] {
            for status in [None, Some(NStatusCode::SUCCESS)] {
                let e = check_credssp(&message(version, status)).unwrap_err();
                assert_eq!(login_error(&e), None, "{version}: not a wrong password");
            }
        }
        for version in [3, 6] {
            let e = check_credssp(&message(version, Some(NStatusCode::LOGON_FAILURE))).unwrap_err();
            assert_eq!(login_error(&e), Some(LoginError::Retry), "{version}");
        }
        assert_eq!(RdpError::CredsspOutdated.code(), "rdp.credssp_outdated");
    }

    #[test]
    fn a_public_key_without_a_whole_signature_is_refused() {
        let check = |len| check_credssp(&TsRequest { version: 6, pub_key_auth: Some(vec![0; len]), ..Default::default() });
        assert!(check(0).is_err() && check(15).is_err());
        assert!(check(16).is_ok(), "sspi checks the rest");
    }

    #[test]
    fn activation_factory_is_scrubbed_of_the_password() {
        let p = super::super::RdpParams {
            host: "h".into(),
            port: 3389,
            username: "alice".into(),
            password: None,
            resolution: rm_vault::RdpResolution::Fit,
            color_depth: 32,
            clipboard: false,
            session_id: None,
            keyboard_layout: 0,
            vm_id: None,
        };
        let account = split_account(&p.username);
        let with_pw = build_config(&p, &account, "Canary-pw-77", (1024, 768), 100);
        let f = ironrdp_connector::connection_activation::ConnectionActivationFactory::new(with_pw, 1003, 1007);
        assert!(!format!("{f:?}").contains("Canary-pw-77"), "IronRDP keeps passwords out of Debug output");
        // The factory does not give its config back. A size of its own shows that the new factory
        // is built from `activation_config` and is not a copy of the old one with the password.
        let s = scrubbed_activation(&f, &p, &account, (801, 601), 100);
        assert_eq!((s.io_channel_id(), s.user_channel_id()), (1003, 1007));
        let shown = format!("{s:?}");
        assert!(shown.contains("801") && !shown.contains("1024"), "{shown}");
        match activation_config(&p, &account, (801, 601), 100).credentials {
            Credentials::UsernamePassword { password, .. } => assert_eq!(password, ""),
            _ => panic!("expected username/password"),
        }
    }
}

#[cfg(test)]
mod username_tests {
    use super::*;
    use std::sync::Mutex;

    struct Ui {
        log: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl RdpUi for Ui {
        async fn confirm_cert(&self, _: &str, _: u16, _: &CertAsk) -> bool {
            true
        }
        async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
            self.log.lock().unwrap().push(format!("ask '{username}' failed={failed}"));
            Some(LoginAnswer { username: "CORP\\bob".into(), password: Zeroizing::new("pw2".into()), save: true })
        }
        fn trust_cert(&self, _: &str, _: u16, _: &str) {}
        fn known_cert(&self, _: &str, _: u16) -> KnownCert {
            KnownCert::default()
        }
    }

    #[tokio::test]
    async fn empty_username_asks_for_user_and_password_after_tls() {
        let ui = Ui { log: Mutex::new(Vec::new()) };
        let seen = Mutex::new(Vec::new());
        let (_, login) = drive("dc", 3389, "  ", Some(Zeroizing::new("stored".into())), &ui, |_c, user, pw| {
            seen.lock().unwrap().push(format!("{user}|{:?}", pw.as_deref().map(|s| s.as_str().to_string())));
            let done = pw.is_some();
            std::future::ready(Ok(if done { Step::Done(()) } else { Step::AskPassword }))
        })
        .await
        .unwrap();
        assert_eq!(*seen.lock().unwrap(), vec!["|None".to_string(), "CORP\\bob|Some(\"pw2\")".to_string()]);
        assert_eq!(*ui.log.lock().unwrap(), vec!["ask '' failed=0".to_string()]);
        assert_eq!(login.username, "CORP\\bob");
        assert!(!login.save, "typed user name: password is not saved to the session");
    }
}

#[cfg(test)]
mod preconnection_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn params(port: u16, vm_id: Option<&str>) -> RdpParams {
        RdpParams {
            host: "127.0.0.1".into(),
            port,
            username: "u".into(),
            password: None,
            resolution: rm_vault::RdpResolution::Fit,
            color_depth: 32,
            clipboard: false,
            session_id: None,
            keyboard_layout: 0,
            vm_id: vm_id.map(str::to_owned),
        }
    }

    /// Accepts one connection, reads what the client sends first and closes.
    async fn first_bytes(vm_id: Option<&str>) -> Vec<u8> {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
            buf.truncate(n);
            buf
        });
        let p = params(port, vm_id);
        let setup: ChannelSetup = Arc::new(|c| c);
        let _ = attempt(&p, (800, 600), 100, &NoUi, &setup, None, "u".into(), None).await;
        server.await.unwrap()
    }

    struct NoUi;
    #[async_trait]
    impl RdpUi for NoUi {
        async fn confirm_cert(&self, _: &str, _: u16, _: &CertAsk) -> bool {
            false
        }
        async fn ask_login(&self, _: &str, _: u32) -> Option<LoginAnswer> {
            None
        }
        fn trust_cert(&self, _: &str, _: u16, _: &str) {}
        fn known_cert(&self, _: &str, _: u16) -> KnownCert {
            KnownCert::default()
        }
    }

    #[test]
    fn preconnection_pdu_v2_layout() {
        let vm = "0a1b2c3d-0000-4000-8000-000000000001";
        let b = preconnection_bytes(vm).unwrap();
        let chars = vm.len() + 1; // 37 incl. NUL
        let total = 16 + 2 + chars * 2;
        assert_eq!(b.len(), total);
        assert_eq!(&b[0..4], &(total as u32).to_le_bytes(), "cbSize");
        assert_eq!(&b[4..8], &[0, 0, 0, 0], "Flags");
        assert_eq!(&b[8..12], &[2, 0, 0, 0], "Version");
        assert_eq!(&b[12..16], &[0, 0, 0, 0], "Id");
        assert_eq!(&b[16..18], &(chars as u16).to_le_bytes(), "cchPCB");
        let mut want: Vec<u8> = vm.encode_utf16().flat_map(u16::to_le_bytes).collect();
        want.extend_from_slice(&[0, 0]);
        assert_eq!(&b[18..], &want[..]);
    }

    #[tokio::test]
    async fn rdp_without_vm_sends_no_preconnection() {
        let got = first_bytes(None).await;
        assert_eq!(got.first(), Some(&0x03), "first byte is the X.224 TPKT header");
    }

    #[tokio::test]
    async fn rdp_with_vm_sends_preconnection_first() {
        let vm = "0a1b2c3d-0000-4000-8000-000000000001";
        let want = preconnection_bytes(vm).unwrap();
        let got = first_bytes(Some(vm)).await;
        assert!(got.starts_with(&want), "PCB is the first thing on the wire");
    }

    /// A host that does not know the VM drops the connection right after the PCB.
    #[tokio::test]
    async fn hyperv_unknown_vm_fails_fast() {
        let vm = "0a1b2c3d-0000-4000-8000-000000000001";
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; preconnection_bytes(vm).unwrap().len()];
            s.read_exact(&mut buf).await.unwrap();
            // dropped: the connection closes
        });
        let setup: ChannelSetup = Arc::new(|c| c);
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(ATTEMPT_TIMEOUT, connect(&params(port, Some(vm)), (800, 600), 100, &NoUi, setup)).await;
        let e = r.expect("fails within the attempt timeout").err().expect("an error");
        assert_eq!(e.code(), "rdp.hyperv_vm");
        assert!(started.elapsed() < Duration::from_secs(5));
        server.await.unwrap();
    }

    /// The length of the string is a 16-bit number, its NUL included.
    #[tokio::test]
    async fn a_vm_too_long_for_the_preconnection_pdu_is_an_error() {
        for len in [65_534, 65_535, 70_000] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let server = tokio::spawn(async move { drop(l.accept().await.unwrap()) });
            let setup: ChannelSetup = Arc::new(|c| c);
            let p = params(port, Some(&"a".repeat(len)));
            let connecting = tokio::spawn(async move { connect(&p, (800, 600), 100, &NoUi, setup).await.map(drop) });
            let e = connecting.await.expect("no panic").expect_err("an error");
            assert_eq!(e.code(), "rdp.hyperv_vm", "{len}");
            server.await.unwrap();
        }
    }

    #[test]
    fn hyperv_errors_have_their_own_codes() {
        let hv = |e| hyperv_error(true, e);
        assert_eq!(hv(RdpError::AuthFailed).code(), "rdp.hyperv_auth_failed");
        assert_eq!(hv(RdpError::Protocol("x".into())).code(), "rdp.hyperv_vm");
        assert_eq!(hv(RdpError::Unreachable).code(), "rdp.unreachable");
        assert_eq!(hyperv_error(false, RdpError::AuthFailed).code(), "rdp.auth_failed");
        assert_eq!(hyperv_error(false, RdpError::Protocol("x".into())).code(), "rdp.protocol");
        // Kerberos failing again on the NTLM redo says nothing about the VM id
        assert_eq!(hv(RdpError::Protocol(KERBEROS_REDO_FAILED.into())).code(), "rdp.protocol");
    }

    /// UI that trusts whatever certificate the host shows (probe only).
    struct AcceptUi;
    #[async_trait]
    impl RdpUi for AcceptUi {
        async fn confirm_cert(&self, host: &str, _: u16, ask: &CertAsk) -> bool {
            eprintln!("hyperv_probe: certificate of {host} accepted, fingerprint {}", ask.fingerprint);
            true
        }
        async fn ask_login(&self, _: &str, _: u32) -> Option<LoginAnswer> {
            None
        }
        fn trust_cert(&self, _: &str, _: u16, _: &str) {}
        fn known_cert(&self, _: &str, _: u16) -> KnownCert {
            KnownCert::default()
        }
    }

    /// Manual probe against a real Hyper-V host (port 2179). Run by hand, see row H0 of
    /// docs/superpowers/spikes/2026-12-02-plan14-acceptance.md.
    #[tokio::test]
    #[ignore]
    async fn hyperv_probe() {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let (Some(host), Some(vm), Some(user), Some(pass)) =
            (var("RAK_HV_HOST"), var("RAK_HV_VM"), var("RAK_HV_USER"), var("RAK_HV_PASS"))
        else {
            eprintln!("hyperv_probe skipped: set RAK_HV_HOST, RAK_HV_VM, RAK_HV_USER and RAK_HV_PASS");
            return;
        };
        let mut p = params(2179, Some(&vm));
        p.host = host;
        p.username = user;
        p.password = Some(Zeroizing::new(pass));
        let setup = super::super::config::channel_setup(None);
        let (connected, _login) = connect(&p, (1024, 768), 100, &AcceptUi, setup)
            .await
            .unwrap_or_else(|e| panic!("hyperv_probe: connection failed: {}", e.code()));
        eprintln!(
            "hyperv_probe: connected, desktop {}x{}",
            connected.result.desktop_size.width, connected.result.desktop_size.height
        );
        assert!(connected.result.desktop_size.width > 0);
    }
}
