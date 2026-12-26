//! RDP connection tests: certificate policy and ordering against a fake server, the real
//! login against a Windows host (opt-in, `REAL_RDP_HOST`).

mod support;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use remote_manager_lib::dto::{AuthInput, AuthKind, SessionInput, SessionOptionsDto};
use remote_manager_lib::rdp::cert::{fingerprint, CertAsk, CertStatus};
use remote_manager_lib::rdp::connect::{connect, ChannelSetup, KnownCert, LoginAnswer, RdpError, RdpUi};
use remote_manager_lib::rdp::input::RdpInput;
use remote_manager_lib::rdp::session::RdpEvent;
use remote_manager_lib::rdp::RdpParams;
use remote_manager_lib::service::VaultService;
use remote_manager_lib::ssh::manager::Closeable;
use rm_vault::{KdfParams, Protocol, RdpResolution, TrustKind};
use support::rdp_server::{self, self_signed, start, FakeRdp, Select};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[derive(Default)]
struct TestUi {
    known: Option<String>,
    /// Who changed the vault's entry; the fingerprint this PC trusted (M5).
    known_by: Option<String>,
    confirmed: Option<String>,
    ask_again: Option<Vec<String>>,
    confirm: bool,
    /// The user's yes does not count any more when the connection gets to it.
    changed_since: bool,
    password: Option<&'static str>,
    log: Mutex<Vec<String>>,
    /// `changed_by` of each question; fingerprints reported as accepted.
    asked_by: Mutex<Vec<Option<String>>>,
    accepted: Mutex<Vec<String>>,
    /// The per-PC setting "Kerberos-Server".
    kdc: Option<String>,
}

impl TestUi {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

#[async_trait]
impl RdpUi for TestUi {
    async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool {
        // As the question goes by it.
        let (old, by) = match self.known_cert(host, port).status(&ask.fingerprint) {
            CertStatus::Changed { old_fingerprint: old, changed_by } | CertStatus::NotInVault { in_vault: old, changed_by } => {
                (Some(old), changed_by)
            }
            _ => (None, None),
        };
        self.log.lock().unwrap().push(format!("confirm {} old={old:?}", ask.fingerprint));
        self.asked_by.lock().unwrap().push(by);
        self.confirm
    }
    async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
        self.log.lock().unwrap().push(format!("password failed={failed}"));
        self.password.map(|p| LoginAnswer { username: username.to_string(), password: Zeroizing::new(p.to_string()), save: false })
    }
    fn trust_cert(&self, _host: &str, _port: u16, fingerprint: &str) -> bool {
        self.log.lock().unwrap().push(format!("trust {fingerprint}"));
        !self.changed_since
    }
    fn known_cert(&self, _host: &str, _port: u16) -> KnownCert {
        let (shared, shared_by, confirmed) = (self.known.clone(), self.known_by.clone(), self.confirmed.clone());
        KnownCert { shared, shared_by, confirmed, ask_again: self.ask_again.clone(), ..Default::default() }
    }
    fn cert_accepted(&self, _host: &str, _port: u16, fingerprint: &str) {
        self.accepted.lock().unwrap().push(fingerprint.to_string());
    }
    fn kerberos_kdc(&self) -> Option<String> {
        self.kdc.clone()
    }
}

fn params(port: u16, password: Option<&str>) -> RdpParams {
    RdpParams {
        host: "127.0.0.1".into(),
        port,
        username: "alice".into(),
        password: password.map(|p| Zeroizing::new(p.to_string())),
        resolution: RdpResolution::Fit,
        color_depth: 32,
        clipboard: false,
        session_id: None,
        keyboard_layout: 0,
        vm_id: None,
    }
}

/// A domain user on a host name: the Kerberos path, if a KDC answers.
fn kerberos_params(port: u16, password: Option<&str>) -> RdpParams {
    RdpParams { host: "localhost".into(), username: "CORP\\rene".into(), ..params(port, password) }
}

fn no_channels() -> ChannelSetup {
    Arc::new(|c| c)
}

#[tokio::test]
async fn unknown_cert_is_asked_once_then_trusted_and_login_starts() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { confirm: true, ..Default::default() };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    // The fake server stops after TLS, so the login itself fails.
    assert!(!matches!(r, Ok(_) | Err(RdpError::CertRejected)));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}")]);
    assert_eq!(server.connections(), 2);
    assert_eq!(server.tls_ok_eventually(1).await, 1);
    assert!(server.bytes_after_tls() > 0, "CredSSP started over the accepted TLS session");
}

#[tokio::test]
async fn declined_cert_is_not_stored_and_fails_cert_rejected() {
    let server = start(Select::Hybrid, vec![self_signed()]).await;
    let ui = TestUi { confirm: false, password: Some("pw"), ..Default::default() };
    let r = connect(&params(server.port, None), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log().len(), 1, "only the question: {:?}", ui.log());
    assert_eq!(server.tls_ok(), 0);
}

#[tokio::test]
async fn a_cert_that_cannot_be_trusted_any_more_after_the_yes_ends_the_connection() {
    // Another tab trusted another certificate since.
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { confirm: true, changed_since: true, ..Default::default() };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}")]);
    assert!(ui.accepted.lock().unwrap().is_empty());
    assert_eq!(server.bytes_after_tls(), 0, "no password went out");
}

/// [`TestUi`] that knows and remembers certificates in a vault, as the app does.
struct VaultUi {
    svc: Mutex<VaultService>,
    session: String,
    asked: Mutex<KnownCert>,
    ui: TestUi,
}

#[async_trait]
impl RdpUi for VaultUi {
    async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool {
        *self.asked.lock().unwrap() = self.known_cert(host, port);
        self.ui.confirm_cert(host, port, ask).await
    }
    async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
        self.ui.ask_login(username, failed).await
    }
    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) -> bool {
        let shown = self.asked.lock().unwrap().clone();
        let saved = self.svc.lock().unwrap().rdp_cert_answered(Some(&self.session), host, port, fingerprint, &shown);
        let code = saved.err().map(|e| e.code);
        self.ui.log.lock().unwrap().push(format!("trust {code:?}"));
        code.as_deref() != Some("input.invalid")
    }
    fn known_cert(&self, host: &str, port: u16) -> KnownCert {
        self.svc.lock().unwrap().rdp_cert_known(Some(&self.session), host, port).unwrap()
    }
    fn cert_accepted(&self, host: &str, port: u16, fingerprint: &str) {
        self.svc.lock().unwrap().session_key_seen(&self.session, TrustKind::RdpCert, host, port, fingerprint).unwrap();
    }
}

#[tokio::test]
async fn a_renewed_cert_that_cannot_be_saved_still_connects_after_the_password_was_typed() {
    let (old, renewed) = (self_signed(), self_signed());
    let old = fingerprint(&old.der);
    let server = start(Select::Hybrid, vec![renewed]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("main.rmvault");
    let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
    svc.vault_create(&path, "master").unwrap();
    let session = SessionInput {
        id: None,
        folder_id: None,
        name: "dc".into(),
        protocol: Protocol::Rdp,
        host: "127.0.0.1".into(),
        port: server.port,
        username: Some("alice".into()),
        favorite: false,
        notes: String::new(),
        auth: AuthInput { kind: AuthKind::None, password: None, private_key: None, passphrase: None, credential_id: None },
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    };
    let session = svc.session_save(session).unwrap();
    svc.rdp_cert_trust("127.0.0.1", server.port, &old).unwrap();
    svc.session_key_seen(&session, TrustKind::RdpCert, "127.0.0.1", server.port, &old).unwrap();
    // The backup cannot be written, so every save fails and is undone.
    let bak = rm_vault::store::bak_path(&path);
    let _ = std::fs::remove_file(&bak);
    std::fs::create_dir_all(bak.join("in the way")).unwrap();

    let ui = TestUi { confirm: true, password: Some("pw"), ..Default::default() };
    let ui = VaultUi { svc: Mutex::new(svc), session, asked: Mutex::default(), ui };
    let r = connect(&params(server.port, None), (1024, 768), 100, &ui, no_channels()).await;
    // The fake server stops after TLS, so the login itself fails.
    assert!(!matches!(r, Ok(_) | Err(RdpError::CertRejected)));
    let log = ui.ui.log();
    assert!(log[0].starts_with("confirm "), "{log:?}");
    assert_eq!(log[1..], ["trust Some(\"vault.io\")", "password failed=0", "trust Some(\"vault.io\")"]);
    assert!(server.bytes_after_tls() > 0, "the login started");
}

#[tokio::test]
async fn known_cert_connects_without_question() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { known: Some(fp), ..Default::default() };
    let _ = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert!(ui.log().is_empty(), "{:?}", ui.log());
    assert_eq!(server.tls_ok_eventually(1).await, 1);
}

#[tokio::test]
async fn known_cert_is_reported_as_accepted() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { known: Some(fp.clone()), confirmed: Some(fp.clone()), ..Default::default() };
    let _ = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert!(ui.log().is_empty(), "{:?}", ui.log());
    assert_eq!(*ui.accepted.lock().unwrap(), vec![fp]);
}

#[tokio::test]
async fn cert_the_vault_trusts_but_this_pc_did_not_asks_and_names_who_changed_it() {
    // M5: a colleague replaced the vault's entry; this PC trusted another certificate here.
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi {
        known: Some(fp.clone()),
        known_by: Some("kollege@pc2".into()),
        confirmed: Some("SHA256:MINE".into()),
        confirm: false,
        ..Default::default()
    };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=Some(\"SHA256:MINE\")")]);
    assert_eq!(*ui.asked_by.lock().unwrap(), vec![Some("kollege@pc2".to_string())]);
    assert!(ui.accepted.lock().unwrap().is_empty());
    assert_eq!(server.bytes_after_tls(), 0, "no password went out");
}

#[tokio::test]
async fn cert_only_the_vault_trusts_is_asked_about_after_the_known_one_was_deleted() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { known: Some(fp.clone()), ask_again: Some(vec![]), confirm: false, ..Default::default() };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None")], "as at a first contact");
    assert_eq!(server.bytes_after_tls(), 0, "no password went out");
}

#[tokio::test]
async fn changed_cert_asks_with_old_fingerprint() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { known: Some("SHA256:OLD".into()), confirm: false, ..Default::default() };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=Some(\"SHA256:OLD\")")]);
}

#[tokio::test]
async fn confirmation_is_bound_to_the_shown_fingerprint() {
    let shown = self_signed();
    let fp = fingerprint(&shown.der);
    let server = start(Select::Hybrid, vec![shown, self_signed()]).await;
    let ui = TestUi { confirm: true, ..Default::default() };
    let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None")], "nothing trusted, asked once");
    assert_eq!(server.tls_ok(), 0);
    assert_eq!(server.bytes_after_tls(), 0);
}

#[tokio::test]
async fn no_credentials_are_sent_before_a_password_exists() {
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::Hybrid, vec![cert]).await;
    let ui = TestUi { confirm: true, password: None, ..Default::default() };
    let r = connect(&params(server.port, None), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::NoPassword));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}"), "password failed=0".into()]);
    assert_eq!(server.tls_ok_eventually(1).await, 1);
    assert_eq!(server.bytes_after_tls(), 0, "no CredSSP without a password");
}

#[tokio::test]
async fn server_without_nla_is_nla_required() {
    for select in [Select::Ssl, Select::Failure(2)] {
        let server = start(select, vec![self_signed()]).await;
        let ui = TestUi { confirm: true, ..Default::default() };
        let r = connect(&params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
        assert_eq!(r.err(), Some(RdpError::NlaRequired));
        assert!(ui.log().is_empty());
    }
}

#[tokio::test]
async fn unreachable_port_reports_unreachable() {
    let port = support::closed_port().await;
    let ui = TestUi::default();
    let r = connect(&params(port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::Unreachable));
}

/// `REAL_RDP_HOST=192.168.1.90 REAL_RDP_USER=... REAL_RDP_PASSWORD=... cargo test --test rdp real_host -- --ignored`
#[tokio::test]
#[ignore]
async fn real_host_login() {
    let host = std::env::var("REAL_RDP_HOST").expect("REAL_RDP_HOST");
    let user = std::env::var("REAL_RDP_USER").expect("REAL_RDP_USER");
    let password = std::env::var("REAL_RDP_PASSWORD").expect("REAL_RDP_PASSWORD");
    let p = RdpParams { host, username: user, password: Some(Zeroizing::new(password)), ..params(3389, None) };
    let ui = TestUi { confirm: true, ..Default::default() };
    let (c, _) = connect(&p, (1280, 720), 100, &ui, no_channels()).await.expect("login");
    assert!(c.result.desktop_size.width > 0);

    let wrong = RdpParams { password: Some(Zeroizing::new("definitely-wrong".into())), ..p };
    let ui = TestUi { confirm: true, password: Some("still-wrong"), ..Default::default() };
    let r = connect(&wrong, (1280, 720), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::AuthFailed));
    assert_eq!(ui.log().iter().filter(|l| l.starts_with("password")).count(), 2);
}

/// Same environment as `real_host_login`: the session delivers a first frame and closes cleanly.
#[tokio::test]
#[ignore]
async fn real_host_first_frame_and_close() {
    use remote_manager_lib::rdp::session::run;
    let host = std::env::var("REAL_RDP_HOST").expect("REAL_RDP_HOST");
    let user = std::env::var("REAL_RDP_USER").expect("REAL_RDP_USER");
    let password = std::env::var("REAL_RDP_PASSWORD").expect("REAL_RDP_PASSWORD");
    let p = RdpParams { host, username: user, password: Some(Zeroizing::new(password)), ..params(3389, None) };
    let ui = TestUi { confirm: true, ..Default::default() };
    let (c, _) = connect(&p, (1280, 720), 100, &ui, no_channels()).await.expect("login");
    let (ftx, mut frx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (etx, mut erx) = tokio::sync::mpsc::unbounded_channel::<RdpEvent>();
    let conn = run(
        c,
        Box::new(move |p| {
            let _ = ftx.send(p);
        }),
        Arc::new(move |e| {
            let _ = etx.send(e);
        }),
        remote_manager_lib::rdp::session::SessionOpts { fit: true, clip: None },
    );
    let first = tokio::time::timeout(std::time::Duration::from_secs(15), frx.recv()).await.expect("frame in time").unwrap();
    let w = u16::from_le_bytes([first[4], first[5]]);
    let h = u16::from_le_bytes([first[6], first[7]]);
    assert!(w > 0 && h > 0 && first.len() == 8 + usize::from(w) * usize::from(h) * 4);
    conn.close();
    loop {
        let e = tokio::time::timeout(std::time::Duration::from_secs(10), erx.recv()).await.expect("end in time").unwrap();
        if matches!(e, RdpEvent::Closed | RdpEvent::Error { .. }) {
            assert_eq!(e, RdpEvent::Closed);
            break;
        }
    }
}

/// Needs only `REAL_RDP_HOST`: negotiation (NLA offered), TLS and the certificate question
/// against a real server, then stop before any credentials are sent.
#[tokio::test]
#[ignore]
async fn real_host_tls_without_credentials() {
    let host = std::env::var("REAL_RDP_HOST").expect("REAL_RDP_HOST");
    let p = RdpParams { host, username: "nobody".into(), ..params(3389, None) };
    let ui = TestUi { confirm: true, password: None, ..Default::default() };
    let r = connect(&p, (1280, 720), 100, &ui, no_channels()).await;
    let log = ui.log();
    println!("result: {:?}", r.as_ref().err());
    println!("log: {log:?}");
    assert_eq!(r.err(), Some(RdpError::NoPassword), "got to the password prompt");
    assert!(log.iter().any(|l| l.starts_with("password failed=0")));
}

// ----- Kerberos (plan 14) ------------------------------------------------------------------

use support::fake_kdc::{
    self, CLOSE, KDC_ERR_CLIENT_REVOKED, KDC_ERR_PREAUTH_FAILED, KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_S_PRINCIPAL_UNKNOWN,
    KRB_AP_ERR_SKEW, SHORT_DES3,
};

/// The KDC refuses the password: the login fails as a wrong password (the user is asked
/// again), and no NTLM message (nor anything else) goes to the server.
#[tokio::test]
async fn kdc_rejection_does_not_retry_ntlm() {
    let kdc = fake_kdc::start(vec![KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_PREAUTH_FAILED]).await;
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::HybridKerberos, vec![cert]).await;
    let ui = TestUi { confirm: true, password: None, kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let r = connect(&kerberos_params(server.port, Some("wrong")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::NoPassword), "asked again after the rejection, then cancelled");
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}"), "password failed=1".into()]);
    assert_eq!(kdc.requests(), 2, "AS-REQ without and with pre-authentication, no second try");
    assert_eq!(server.tls_ok_eventually(1).await, 1);
    // CredSSP asks for user-to-user Kerberos: the first message names the service, no secret.
    let first = server.first_request();
    assert!(contains(&first, b"TERMSRV") && contains(&first, b"localhost"), "Kerberos TGT request for TERMSRV/localhost");
    assert!(!contains(&first, b"NTLMSSP"), "no NTLM message");
    assert_eq!(server.bytes_after_reply(), 0, "nothing after the KDC rejected the login, no NTLM");
    assert_eq!(server.first_requests().len(), 1, "no second connection for NTLM");
}

/// A locked or disabled account (KDC_ERR_CLIENT_REVOKED): sspi alone would report it as
/// unknown credentials (shown as a wrong password); RAK reports the account problem and
/// sends nothing more, no NTLM.
#[tokio::test]
async fn locked_account_at_the_kdc_does_not_fall_back_to_ntlm() {
    let kdc = fake_kdc::start(vec![KDC_ERR_CLIENT_REVOKED]).await;
    let cert = self_signed();
    let server = start(Select::HybridKerberos, vec![cert]).await;
    let ui = TestUi { confirm: true, password: Some("pw"), kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let r = connect(&kerberos_params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::AccountRestricted));
    assert!(!ui.log().iter().any(|l| l.starts_with("password")), "not asked again: {:?}", ui.log());
    assert_eq!(kdc.requests(), 1);
    assert_eq!(server.tls_ok_eventually(1).await, 1);
    assert!(!server.first_request().is_empty());
    assert_eq!(server.bytes_after_reply(), 0, "no NTLM");
    assert_eq!(server.first_requests().len(), 1, "no second connection for NTLM");
}

/// Kerberos fails for a reason other than a refused login: the same attempt is redone with
/// NTLM over a fresh connection with the same certificate, without asking for the password.
/// The fake server speaks no NTLM, so the attempt then ends in a protocol error.
async fn kerberos_failure_redone_with_ntlm(script: Vec<u8>) {
    let kdc = fake_kdc::start(script).await;
    let cert = self_signed();
    let fp = fingerprint(&cert.der);
    let server = start(Select::HybridKerberos, vec![cert]).await;
    let ui = TestUi { confirm: true, password: Some("pw"), kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let r = connect(&kerberos_params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert!(matches!(r, Err(RdpError::Protocol(_))), "{:?}", r.err());
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}")], "no password prompt");
    assert_eq!(server.connections(), 3, "certificate question, Kerberos, NTLM");
    let requests = server.first_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(!contains(&requests[0], b"NTLMSSP"), "first session: Kerberos");
    assert!(contains(&requests[1], b"NTLMSSP"), "second session: NTLM");
}

#[tokio::test]
async fn unknown_service_at_the_kdc_redoes_the_attempt_with_ntlm() {
    kerberos_failure_redone_with_ntlm(vec![KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_S_PRINCIPAL_UNKNOWN]).await;
}

#[tokio::test]
async fn clock_skew_redoes_the_attempt_with_ntlm() {
    kerberos_failure_redone_with_ntlm(vec![KDC_ERR_PREAUTH_REQUIRED, KRB_AP_ERR_SKEW]).await;
}

#[tokio::test]
async fn kdc_closing_mid_exchange_redoes_the_attempt_with_ntlm() {
    kerberos_failure_redone_with_ntlm(vec![KDC_ERR_PREAUTH_REQUIRED, CLOSE]).await;
}

/// The NTLM connection after a Kerberos failure shows another certificate: certificate error,
/// no question, and no credentials go to it.
#[tokio::test]
async fn ntlm_redo_with_a_different_certificate_is_refused() {
    let kdc = fake_kdc::start(vec![KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_S_PRINCIPAL_UNKNOWN]).await;
    let (a, b) = (self_signed(), self_signed());
    let fp = fingerprint(&a.der);
    let server = start(Select::HybridKerberos, vec![a.clone(), a, b]).await;
    let ui = TestUi { confirm: true, password: Some("pw"), kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let r = connect(&kerberos_params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log(), vec![format!("confirm {fp} old=None"), format!("trust {fp}")], "asked once, for the first certificate");
    assert_eq!(server.connections(), 3);
    assert_eq!(server.tls_ok_eventually(1).await, 1, "no TLS session with the other certificate");
    assert_eq!(server.first_requests().len(), 1, "only the Kerberos request, nothing to the other certificate");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A declined certificate: neither Kerberos nor NTLM data leaves the PC, the KDC is not even
/// contacted.
#[tokio::test]
async fn rejected_cert_sends_no_credentials() {
    let kdc = fake_kdc::start(vec![KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_PREAUTH_FAILED]).await;
    let server = start(Select::Hybrid, vec![self_signed()]).await;
    let ui = TestUi { confirm: false, password: Some("pw"), kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let r = connect(&kerberos_params(server.port, Some("pw")), (1024, 768), 100, &ui, no_channels()).await;
    assert_eq!(r.err(), Some(RdpError::CertRejected));
    assert_eq!(ui.log().len(), 1, "only the question: {:?}", ui.log());
    assert_eq!(kdc.connections(), 0, "no connection to the KDC");
    assert_eq!(server.tls_ok(), 0);
    assert_eq!(server.bytes_after_tls(), 0);
}

// ----- the CredSSP exchange -------------------------------------------------------------------

/// The server of a self-signed certificate that `ui` knows, and the end of the sign-in there.
async fn sign_in(select: Select, params: impl Fn(u16) -> RdpParams, ui: TestUi) -> (FakeRdp, TestUi, Option<RdpError>) {
    let cert = self_signed();
    let ui = TestUi { known: Some(fingerprint(&cert.der)), ..ui };
    let server = start(select, vec![cert]).await;
    let r = connect(&params(server.port), (1024, 768), 100, &ui, no_channels()).await;
    (server, ui, r.err())
}

#[tokio::test]
async fn ntlm_signs_in_to_a_current_server() {
    for version in [5, 6] {
        let (server, ui, end) =
            sign_in(Select::Credssp { version }, |port| params(port, Some(rdp_server::PASSWORD)), TestUi::default()).await;
        assert_eq!(server.signed_in(), 1, "version {version}: {end:?}");
        assert!(ui.log().is_empty(), "{:?}", ui.log());
        // The server ends here, after the sign-in.
        assert!(matches!(end, Some(RdpError::Protocol(_))), "{end:?}");
    }
}

/// Below version 5 the client seals the key of the certificate as it is (CVE-2018-0886): a
/// server in the middle could pass those bytes on as a signed message of the user.
#[tokio::test]
async fn an_old_credssp_version_is_refused_before_the_key_is_sealed() {
    for version in [2, 3, 4] {
        let (server, ui, end) =
            sign_in(Select::Credssp { version }, |port| params(port, Some(rdp_server::PASSWORD)), TestUi::default()).await;
        let sent = server.credssp();
        assert!(sent.iter().all(|m| m.pub_key_auth.is_none()), "version {version}: the key was sealed");
        assert_eq!(sent.len(), 1, "version {version}: nothing after the server's first answer");
        assert_eq!(end, Some(RdpError::CredsspOutdated));
        assert!(ui.log().is_empty(), "{:?}", ui.log());
    }
}

#[tokio::test]
async fn an_old_credssp_version_is_refused_with_kerberos_too() {
    let kdc = fake_kdc::start(vec![KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_S_PRINCIPAL_UNKNOWN]).await;
    let ui = TestUi { kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let (server, ui, end) = sign_in(Select::Credssp { version: 4 }, |port| kerberos_params(port, Some("pw")), ui).await;
    assert_eq!(end, Some(RdpError::CredsspOutdated));
    assert!(!contains(&server.first_request(), b"NTLMSSP"));
    assert_eq!(server.connections(), 1, "not tried again with NTLM");
    assert_eq!((kdc.requests(), server.bytes_after_reply()), (0, 0), "nothing after the server's first answer");
    assert!(ui.log().is_empty(), "{:?}", ui.log());
}

/// The server answers a wrong password with an error code, which is no matter of the version.
#[tokio::test]
async fn a_wrong_password_is_asked_again() {
    let ui = TestUi { password: Some(rdp_server::PASSWORD), ..Default::default() };
    let (server, ui, _) = sign_in(Select::Credssp { version: 6 }, |port| params(port, Some("wrong")), ui).await;
    assert_eq!(ui.log(), ["password failed=1"]);
    assert_eq!(server.signed_in(), 1);
}

/// sspi takes the first 16 bytes as the signature without looking at the length: the connection
/// attempt would panic, and the tab would show "Connecting" for ever.
#[tokio::test]
async fn a_cut_proof_of_the_key_is_a_protocol_error() {
    for len in [0, 4, 15, 16, 47] {
        let params = |port| params(port, Some(rdp_server::PASSWORD));
        let (server, ui, end) = sign_in(Select::CutKeyProof(len), params, TestUi::default()).await;
        assert!(matches!(end, Some(RdpError::Protocol(_))), "{len} bytes: {end:?}");
        assert_eq!((server.signed_in(), server.credssp().len()), (0, 2), "{len} bytes: no password for this server");
        assert!(ui.log().is_empty(), "{:?}", ui.log());
    }
}

/// Bytes that are no CredSSP message are no unfinished one: RAK ends the attempt at once and does
/// not keep what else the server sends.
#[tokio::test]
async fn a_server_that_answers_with_anything_else_is_not_read_on() {
    for kerberos in [false, true] {
        let params = |port| if kerberos { kerberos_params(port, Some("pw")) } else { params(port, Some("pw")) };
        let kdc = fake_kdc::start(vec![KDC_ERR_PREAUTH_REQUIRED]).await;
        let ui = TestUi { kdc: Some(kdc.addr.to_string()), ..Default::default() };
        let (server, ui, end) = sign_in(Select::Flood, params, ui).await;
        assert!(matches!(end, Some(RdpError::Protocol(_))), "kerberos={kerberos}: {end:?}");
        assert!(ui.log().is_empty(), "{:?}", ui.log());
        // What the sockets hold; far below the 64 MB the server has.
        assert!(server.flooded() < 32 << 20, "kerberos={kerberos}: {} bytes", server.flooded());
    }
}

/// picky-krb panics on such a reply; the tab would show "Connecting" for ever. It is no refused
/// login, so RAK goes on with NTLM as after any other useless reply of a KDC.
#[tokio::test]
async fn a_kdc_reply_that_cannot_be_read_falls_back_to_ntlm() {
    let kdc = fake_kdc::start(vec![SHORT_DES3]).await;
    let ui = TestUi { kdc: Some(kdc.addr.to_string()), ..Default::default() };
    let params = |port| kerberos_params(port, Some(rdp_server::PASSWORD));
    let (server, ui, end) = sign_in(Select::Credssp { version: 6 }, params, ui).await;
    assert_eq!(kdc.requests(), 1);
    assert_eq!((server.connections(), server.signed_in()), (2, 1), "{end:?}");
    assert!(ui.log().is_empty(), "{:?}", ui.log());
}

// ----- the running session, against a server that does not read or goes silent --------------

use ironrdp_pdu::fast_path::{Fragmentation, UpdateCode};
use support::rdp_session::{fast_path, key, play, server_text, slow_path, FakeClip, Played, Sent, EMPTY_UPDATE, HELD};

/// What RAK sent apart from the keys of [`Played::stall`].
fn without_stall_keys(sent: Vec<Sent>) -> Vec<Sent> {
    sent.into_iter().filter(|s| !matches!(s, Sent::Key(0x1e, _))).collect()
}

fn texts(sent: &[Sent]) -> Vec<&str> {
    sent.iter().filter_map(|s| if let Sent::Text(Some(t)) = s { Some(t.as_str()) } else { None }).collect()
}

/// How often RAK has read the clipboard, or begun to.
fn reads(clip: &FakeClip) -> usize {
    clip.reads.load(std::sync::atomic::Ordering::SeqCst)
}

/// A session that shares `clip`, with the clipboard channel open.
async fn play_with_clipboard(clip: &FakeClip) -> Played {
    let mut p = play(Some(clip.clone())).await;
    assert!(p.open_clipboard().await.contains(&Sent::Offer(false)), "nothing offered before the first poll");
    p
}

#[tokio::test]
async fn a_polled_text_is_offered_and_sent() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    p.request_text().await;
    assert_eq!(p.read(1).await, [Sent::Text(Some("copied".into()))]);
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read_all().await, [], "offered once");
}

/// The poll was allowed because RAK had the focus and the vault was open. A server that lets
/// it wait must not get what the user copies afterwards.
#[tokio::test]
async fn text_copied_after_a_clipboard_poll_is_not_sent_by_a_waiting_session() {
    let clip = FakeClip::with("copied before");
    let mut p = play_with_clipboard(&clip).await;
    p.stall().await;
    p.conn.clipboard_poll(|| true);
    clip.copy("password");
    let _ = p.read_all().await;
    // The session looks once more. Until then it skips the next poll.
    clip.until(|c| reads(c) == 2).await;
    p.request_text().await;
    assert_eq!(p.read(1).await, [Sent::Text(None)]);
    // Back in the tab: offered as usual.
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
}

#[tokio::test]
async fn text_copied_after_a_clipboard_poll_is_not_sent_after_a_reactivation() {
    let clip = FakeClip::with("copied before");
    let mut p = play_with_clipboard(&clip).await;
    p.deactivate().await;
    p.conn.clipboard_poll(|| true);
    clip.copy("password");
    p.reactivate().await;
    let _ = p.read_all().await;
    p.request_text().await;
    assert_eq!(texts(&p.read_all().await), [""; 0]);
}

/// The text is still there when the server reads on: the poll was worth waiting for.
#[tokio::test]
async fn a_text_that_waited_for_the_server_is_offered() {
    let clip = FakeClip::with("copied before");
    let mut p = play_with_clipboard(&clip).await;
    p.stall().await;
    p.conn.clipboard_poll(|| true);
    let sent = p.read_until(|sent| sent.contains(&Sent::Offer(true))).await;
    assert_eq!(without_stall_keys(sent), [Sent::Offer(true)]);
    p.request_text().await;
    assert_eq!(p.read(1).await, [Sent::Text(Some("copied before".into()))]);
}

#[tokio::test]
async fn one_clipboard_poll_at_a_time_waits_for_the_server() {
    let clip = FakeClip::default();
    let mut p = play_with_clipboard(&clip).await;
    p.stall().await;
    for i in 0..50 {
        clip.copy(&format!("text {i}"));
        p.conn.clipboard_poll(|| true);
    }
    let _ = p.read_all().await;
    let reads = clip.reads.load(std::sync::atomic::Ordering::SeqCst);
    assert!(reads <= 2, "{reads} polls waited");
}

/// Another program may take its time to hand over its text.
#[tokio::test(flavor = "multi_thread")]
async fn keys_do_not_wait_for_a_slow_clipboard() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    let slow = clip.hold();
    let conn = p.conn.clone();
    let poll = std::thread::spawn(move || conn.clipboard_poll(|| true));
    while clip.reads.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    goes_on(&mut p).await;
    drop(slow);
    poll.join().unwrap();
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
}

/// All tabs share the thread of this test: while the program that owns the clipboard hangs, the
/// session has to go on, and so has everything else.
async fn goes_on(p: &mut Played) {
    let start = std::time::Instant::now();
    p.conn.input(key(0x1f, true));
    assert_eq!(p.read(1).await, [Sent::Key(0x1f, true)]);
    assert!(start.elapsed() < HELD / 2, "the thread was busy for {:?}", start.elapsed());
}

#[tokio::test]
async fn a_hanging_clipboard_holds_nothing_up_when_the_server_asks_for_the_text() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    let hung = clip.hold();
    p.request_text().await;
    goes_on(&mut p).await;
    drop(hung);
    assert_eq!(p.read(1).await, [Sent::Text(Some("copied".into()))], "answered once the clipboard is there");
}

#[tokio::test]
async fn a_hanging_clipboard_holds_nothing_up_when_the_server_hands_over_a_text() {
    let clip = FakeClip::default();
    let mut p = play_with_clipboard(&clip).await;
    let hung = clip.hold();
    for _ in 0..50 {
        p.send(&server_text()).await;
    }
    goes_on(&mut p).await;
    drop(hung);
    clip.until(|c| c.text().is_some()).await;
    let _ = p.read_all().await;
    assert_eq!(clip.text().as_deref(), Some("server text"));
    let writes = clip.writes.load(std::sync::atomic::Ordering::SeqCst);
    assert!(writes <= 2, "{writes} texts waited for the clipboard");
}

/// The session looks at the clipboard once more before it offers the text a poll found.
#[tokio::test]
async fn a_clipboard_that_hangs_after_the_poll_holds_nothing_up() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    let hung = clip.hold();
    goes_on(&mut p).await;
    clip.until(|c| reads(c) == 2).await;
    for _ in 0..50 {
        p.conn.clipboard_poll(|| true);
    }
    assert_eq!(p.read_all().await, []);
    assert_eq!(clip.reads.load(std::sync::atomic::Ordering::SeqCst), 2, "no poll while the offer waits");
    drop(hung);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
}

/// A slow read may return what was copied after the user has left RAK or locked the vault.
#[tokio::test]
async fn text_is_not_offered_if_it_may_not_be_shared_any_more_once_it_is_read() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| false);
    assert_eq!(clip.reads.load(std::sync::atomic::Ordering::SeqCst), 0, "not even read");
    p.conn.clipboard_poll(|| clip.reads.load(std::sync::atomic::Ordering::SeqCst) == 0);
    assert_eq!(clip.reads.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(p.read_all().await, []);
    p.request_text().await;
    assert_eq!(p.read(1).await, [Sent::Text(None)]);
    // Back in the tab: offered as usual.
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
}

/// The user leaves RAK, copies a password, copies something else and is back before the slow read
/// is over: RAK had the focus before and after it, but never while the password was there.
#[tokio::test]
async fn text_that_was_there_only_while_rak_had_no_focus_is_not_offered() {
    let clip = FakeClip::with("password");
    let mut p = play_with_clipboard(&clip).await;
    let asked = std::cell::Cell::new(0);
    p.conn.clipboard_poll(|| {
        asked.set(asked.get() + 1);
        if asked.get() == 2 {
            clip.copy("copied since");
        }
        true
    });
    assert_eq!(p.read_all().await, []);
    p.request_text().await;
    assert_eq!(p.read(1).await, [Sent::Text(None)]);
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
}

/// A server that asks again and again must not get a thread for each time.
#[tokio::test]
async fn one_data_request_at_a_time_waits_for_a_hanging_clipboard() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    let before = reads(&clip);
    let hung = clip.hold();
    for _ in 0..50 {
        p.request_text().await;
    }
    // Four may wait.
    let refused = p.read(46).await;
    clip.until(|c| reads(c) > before).await;
    assert_eq!(reads(&clip), before + 1);
    drop(hung);
    let answered = p.read(50 - refused.len()).await;
    assert!(refused.iter().all(|s| *s == Sent::Text(None)), "{refused:?}");
    assert!(answered.iter().all(|s| *s == Sent::Text(Some("copied".into()))), "{answered:?}");
    assert_eq!(refused.len() + answered.len(), 50, "each request has one answer");
    assert!(!answered.is_empty());
}

/// The read for the server's request began with the offered text on the clipboard, but it returns
/// what the user has copied since.
#[tokio::test]
async fn text_copied_while_a_data_request_waits_for_the_clipboard_is_not_sent() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    let before = reads(&clip);
    let hung = clip.hold();
    p.request_text().await;
    p.request_text().await;
    clip.until(|c| reads(c) > before).await;
    clip.copy("password");
    drop(hung);
    assert_eq!(p.read(2).await, [Sent::Text(None), Sent::Text(None)]);
}

/// While the server's text is being written, a poll still finds the local text from before.
#[tokio::test]
async fn a_poll_during_the_write_of_a_server_text_offers_nothing() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    let hung = clip.hold();
    p.send(&server_text()).await;
    clip.until(|c| c.writes.load(std::sync::atomic::Ordering::SeqCst) == 1).await;
    p.conn.clipboard_poll(|| true);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    drop(hung);
    clip.until(|c| c.text().as_deref() != Some("copied")).await;
    assert_eq!(p.read_all().await, []);
    assert_eq!(clip.text().as_deref(), Some("server text"));
}

/// MS-RDPBCGR 3.2.5.5.1: a deactivation concerns the picture and the input. The programs of the
/// server, such as the one for the clipboard, know nothing of it.
#[tokio::test]
async fn clipboard_messages_during_a_reactivation_are_handled_as_usual() {
    let clip = FakeClip::with("copied");
    let mut p = play_with_clipboard(&clip).await;
    p.conn.clipboard_poll(|| true);
    assert_eq!(p.read(1).await, [Sent::Offer(true)]);
    p.deactivate().await;
    p.request_text().await;
    p.demand_active().await;
    p.request_text().await;
    p.send(&server_text()).await;
    p.font_map().await;
    assert_eq!(texts(&p.read_until(|sent| texts(sent).len() >= 2).await), ["copied", "copied"]);
    clip.until(|c| c.text().as_deref() != Some("copied")).await;
    assert_eq!(clip.text().as_deref(), Some("server text"));
    p.conn.input(key(0x1f, true));
    assert_eq!(p.read(1).await, [Sent::Key(0x1f, true)], "the session goes on");
}

/// The server may also end the connection instead of sending a new desktop.
#[tokio::test]
async fn a_server_can_end_the_session_during_a_reactivation() {
    let mut p = play(None).await;
    p.deactivate().await;
    p.log_off().await;
    assert_eq!(p.end_events().await, [RdpEvent::Closed]);
}

#[tokio::test]
async fn closing_ends_a_session_whose_server_does_not_read() {
    let mut p = play(None).await;
    p.stall().await;
    p.close();
    assert_eq!(p.end_events().await, [RdpEvent::Closed]);
}

#[tokio::test]
async fn closing_ends_a_session_whose_server_never_reactivates() {
    let mut p = play(None).await;
    p.deactivate().await;
    p.close();
    assert_eq!(p.end_events().await, [RdpEvent::Closed]);
}

/// The tab shows the end at once, and a new connection of the same tab hears nothing of the
/// old one, whatever its server still does.
#[tokio::test]
async fn the_end_event_comes_at_once_and_is_the_last() {
    let mut p = play(None).await;
    p.deactivate().await;
    p.close();
    let first = tokio::time::timeout(std::time::Duration::from_millis(500), p.events.recv()).await;
    assert_eq!(first, Ok(Some(RdpEvent::Closed)));
    while p.frames.try_recv().is_ok() {}
    p.reactivate().await;
    assert_eq!(p.end_events().await, []);
    assert!(p.frames.recv().await.is_none(), "a frame after the end");
}

#[tokio::test]
async fn keys_sent_before_closing_still_arrive() {
    let before_close = [Sent::Key(0x1d, true), Sent::Key(0x1d, false), Sent::ShutdownRequest];
    for reactivating in [false, true] {
        let mut p = play(None).await;
        match reactivating {
            true => p.deactivate().await,
            false => p.stall().await,
        }
        p.conn.input(key(0x1d, true));
        p.conn.input(RdpInput::ReleaseAll);
        p.close();
        if reactivating {
            p.reactivate().await;
        }
        let sent = without_stall_keys(p.read_all().await);
        assert!(sent.ends_with(&before_close), "reactivating: {reactivating}, {sent:?}");
        assert_eq!(p.end_events().await, [RdpEvent::Closed]);
    }
}

/// Text the server handed over just before the tab was closed, still unread behind a write.
#[tokio::test]
async fn a_closed_session_takes_no_clipboard_text() {
    for close in [false, true] {
        let clip = FakeClip::default();
        let mut p = play_with_clipboard(&clip).await;
        p.stall().await;
        p.send(&server_text()).await;
        if close {
            p.close();
        }
        let _ = p.read_all().await;
        if !close {
            clip.until(|c| c.text().is_some()).await;
        }
        assert_eq!(clip.text().is_none(), close, "{:?}", clip.text());
    }
}

/// Messages that have already arrived cost the runtime nothing, so the session must let other
/// tasks (other tabs) run in between by itself.
#[tokio::test]
async fn a_flood_leaves_time_for_other_tasks() {
    let mut p = play(None).await;
    let turns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let other = turns.clone();
    tokio::spawn(async move {
        loop {
            tokio::task::yield_now().await;
            other.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    p.send(&EMPTY_UPDATE.repeat(100_000)).await;
    drop(p.server);
    assert_eq!(p.events.recv().await, Some(RdpEvent::Error { code: "rdp.disconnected".into() }));
    let turns = turns.load(std::sync::atomic::Ordering::SeqCst);
    assert!(turns > 500, "another task ran {turns} times during 100,000 messages");
}

/// The smallest messages there are, as fast as the server can send them.
#[tokio::test(flavor = "multi_thread")]
async fn closing_ends_a_session_under_a_flood() {
    for reactivating in [false, true] {
        let mut p = play(None).await;
        if reactivating {
            p.deactivate().await;
        }
        let (mut rd, mut wr) = tokio::io::split(p.server);
        tokio::spawn(async move { while matches!(rd.read(&mut [0u8; 4096]).await, Ok(n) if n > 0) {} });
        tokio::spawn(async move { while wr.write_all(&EMPTY_UPDATE.repeat(8192)).await.is_ok() {} });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        p.conn.close();
        let end = tokio::time::timeout(std::time::Duration::from_secs(20), p.events.recv()).await;
        assert_eq!(end, Ok(Some(RdpEvent::Closed)), "reactivating: {reactivating}");
        let gone = tokio::time::timeout(std::time::Duration::from_secs(20), p.events.recv()).await;
        assert_eq!(gone, Ok(None), "reactivating: {reactivating}, the session goes on");
    }
}

// ----- updates that are too large ----------------------------------------------------------

fn protocol_error() -> RdpEvent {
    RdpEvent::Error { code: "rdp.protocol".into() }
}

/// IronRDP alone would collect the pieces until the memory is used up.
#[tokio::test]
async fn an_update_in_pieces_without_an_end_ends_the_session() {
    let mut p = play(None).await;
    let piece = [0; 32_000];
    p.send(&fast_path(UpdateCode::Bitmap, Fragmentation::First, &piece)).await;
    let next = fast_path(UpdateCode::Bitmap, Fragmentation::Next, &piece);
    for _ in 0..(65 << 20) / piece.len() {
        if p.server.write_all(&next).await.is_err() {
            break; // RAK has closed the connection.
        }
    }
    assert_eq!(p.end_events().await, [protocol_error()]);
}

/// An update for 4 pixels in one row, uncompressed, 24 bits each.
const FOUR_PIXELS: [u8; 34] = [
    1, 0, 1, 0, // bitmap update, one rectangle:
    0, 0, 0, 0, 3, 0, 0, 0, 4, 0, 1, 0, 24, 0, 0, 0, 12, 0, // destination, width, height, depth, flags, length
    1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, // blue, green, red
];

#[tokio::test]
async fn an_update_in_pieces_is_drawn() {
    let mut p = play(None).await;
    let _ = p.frames.recv().await; // the desktop size
    for (fragmentation, piece) in
        [(Fragmentation::First, 0..5), (Fragmentation::Next, 5..5), (Fragmentation::Next, 5..30), (Fragmentation::Last, 30..34)]
    {
        p.send(&fast_path(UpdateCode::Bitmap, fragmentation, &FOUR_PIXELS[piece])).await;
    }
    assert_eq!(p.frames.recv().await, Some(four_pixels()));
}

/// What the UI gets for [`FOUR_PIXELS`].
fn four_pixels() -> Vec<u8> {
    [&[0, 0, 0, 0, 4, 0, 1, 0][..], &[3, 2, 1, 255].repeat(4)].concat()
}

#[tokio::test]
async fn a_slow_path_update_is_drawn() {
    let mut p = play(None).await;
    let _ = p.frames.recv().await; // the desktop size
    p.send(&slow_path(&FOUR_PIXELS)).await;
    assert_eq!(p.frames.recv().await, Some(four_pixels()));
}

/// A bitmap update with `n` rectangles for the whole desktop, each 8192 pixels wide and
/// compressed to nothing.
fn wide_rectangles(n: u16) -> Vec<u8> {
    let mut rect = Vec::new();
    for field in [0, 0, 63, 47, 8192, 48, 24, 0x401, 0] {
        rect.extend(u16::to_le_bytes(field));
    }
    [&[1, 0], &n.to_le_bytes()[..], &rect.repeat(usize::from(n))].concat()
}

#[tokio::test]
async fn a_bitmap_update_with_too_many_large_rectangles_ends_the_session() {
    let fast = fast_path(UpdateCode::Bitmap, Fragmentation::Single, &wide_rectangles(1800));
    for update in [fast, slow_path(&wide_rectangles(800))] {
        let mut p = play(None).await;
        p.send(&update).await;
        assert_eq!(p.end_events().await, [protocol_error()]);
    }
}

/// The messages come in one read, so RAK does not have to wait for the next one.
#[tokio::test]
async fn large_bitmap_updates_leave_turns_for_other_tasks() {
    let mut p = play(None).await;
    let _ = p.frames.recv().await; // the desktop size
    let update = fast_path(UpdateCode::Bitmap, Fragmentation::Single, &wide_rectangles(43));
    p.send(&update.repeat(20)).await;
    let (mut frames, mut turns) = (0, 0);
    while frames < 20 {
        frames += p.frames.recv_many(&mut Vec::new(), 20).await;
        turns += 1;
    }
    assert!(turns > 15, "20 updates in {turns} turns");
}

// ----- surface commands, which RAK does not announce ----------------------------------------

/// Set Surface Bits for the whole desktop with NSCodec: 11 bytes for each colour plane, however
/// large it is.
fn nscodec_picture() -> Vec<u8> {
    let plane = [&[7, 7, 0xff][..], &(64 * 48 - 4u32).to_le_bytes(), &[7; 4]].concat();
    let mut data = Vec::new();
    for len in [11u32, 11, 11, 0] {
        data.extend(len.to_le_bytes());
    }
    data.extend([1, 0, 0, 0]); // colour loss, no subsampling
    data.extend(plane.repeat(3));
    let mut command = Vec::new();
    for field in [1, 0, 0, 64, 48] {
        command.extend(u16::to_le_bytes(field)); // command, destination
    }
    command.extend([32, 0, 0, 1, 64, 0, 48, 0]); // depth, flags, reserved, codec, width, height
    command.extend((data.len() as u32).to_le_bytes());
    [command, data].concat()
}

const END_OF_FRAME: [u8; 8] = [4, 0, 1, 0, 9, 0, 0, 0];

/// It would be drawn past the limit for bitmap updates.
#[tokio::test]
async fn a_picture_in_a_surface_command_ends_the_session() {
    let mut p = play(None).await;
    p.send(&fast_path(UpdateCode::SurfaceCommands, Fragmentation::Single, &nscodec_picture())).await;
    assert_eq!(p.end_events().await, [protocol_error()]);
}

/// Together they would take many times their size in memory.
#[tokio::test]
async fn frame_markers_in_pieces_end_the_session() {
    let mut p = play(None).await;
    p.send(&fast_path(UpdateCode::SurfaceCommands, Fragmentation::First, &END_OF_FRAME.repeat(100))).await;
    assert_eq!(p.end_events().await, [protocol_error()]);
}

/// It draws nothing. IronRDP knows Windows servers that leave out the frame's number.
#[tokio::test]
async fn a_lone_frame_marker_does_not_end_the_session() {
    let mut p = play(None).await;
    for marker in [&END_OF_FRAME[..], &END_OF_FRAME[..4]] {
        p.send(&fast_path(UpdateCode::SurfaceCommands, Fragmentation::Single, marker)).await;
    }
    p.send(&fast_path(UpdateCode::Bitmap, Fragmentation::Single, &FOUR_PIXELS)).await;
    let drawn = async { while p.frames.recv().await.expect("the session goes on") != four_pixels() {} };
    tokio::time::timeout(std::time::Duration::from_secs(3), drawn).await.expect("the update after the markers is drawn");
    assert!(p.events.try_recv().is_err(), "no event");
}
