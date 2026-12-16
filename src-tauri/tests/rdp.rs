//! RDP connection tests: certificate policy and ordering against a fake server, the real
//! login against a Windows host (opt-in, `REAL_RDP_HOST`).

mod support;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use remote_manager_lib::rdp::cert::{fingerprint, CertAsk};
use remote_manager_lib::rdp::connect::{connect, ChannelSetup, KnownCert, LoginAnswer, RdpError, RdpUi};
use remote_manager_lib::rdp::RdpParams;
use rm_vault::RdpResolution;
use support::rdp_server::{self_signed, start, Select};
use zeroize::Zeroizing;

#[derive(Default)]
struct TestUi {
    known: Option<String>,
    /// Who changed the vault's entry; the fingerprint this PC trusted (M5).
    known_by: Option<String>,
    confirmed: Option<String>,
    confirm: bool,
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
    async fn confirm_cert(&self, _host: &str, _port: u16, ask: &CertAsk) -> bool {
        let (fingerprint, old) = (&ask.fingerprint, ask.old_fingerprint.as_deref());
        self.log.lock().unwrap().push(format!("confirm {fingerprint} old={old:?}"));
        self.asked_by.lock().unwrap().push(ask.changed_by.clone());
        self.confirm
    }
    async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
        self.log.lock().unwrap().push(format!("password failed={failed}"));
        self.password.map(|p| LoginAnswer { username: username.to_string(), password: Zeroizing::new(p.to_string()), save: false })
    }
    fn trust_cert(&self, _host: &str, _port: u16, fingerprint: &str) {
        self.log.lock().unwrap().push(format!("trust {fingerprint}"));
    }
    fn known_cert(&self, _host: &str, _port: u16) -> KnownCert {
        KnownCert { shared: self.known.clone(), shared_by: self.known_by.clone(), confirmed: self.confirmed.clone() }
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
    use remote_manager_lib::rdp::session::{run, RdpEvent};
    use remote_manager_lib::ssh::manager::Closeable;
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
    KRB_AP_ERR_SKEW,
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
