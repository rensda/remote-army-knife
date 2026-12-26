//! RDP certificates that a CA of the system vouches for: a real vault and connection against the
//! fake server. On its own, because the environment of the process says which CAs there are.

mod support;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use remote_manager_lib::dto::{AuthInput, AuthKind, SessionInput, SessionOptionsDto};
use remote_manager_lib::rdp::cert::{fingerprint, CertAsk, CertStatus};
use remote_manager_lib::rdp::connect::{connect, KnownCert, LoginAnswer, RdpError, RdpUi};
use remote_manager_lib::service::VaultService;
use remote_manager_lib::vault_watch::tick;
use rm_vault::{KdfParams, KnownHost, Protocol, TrustKind, UnlockedVault, Uuid};
use support::rdp_server::{self_signed, start, Select, TestCert};

/// `TauriRdpUi` without the app: what it asks the vault and tells it, and a user who trusts every
/// certificate and cancels the login.
struct Ui {
    svc: Mutex<VaultService>,
    session: String,
    asked: Mutex<Vec<(String, CertStatus)>>,
}

#[async_trait]
impl RdpUi for Ui {
    async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool {
        let status = self.known_cert(host, port).status(&ask.fingerprint);
        self.asked.lock().unwrap().push((ask.fingerprint.clone(), status));
        true
    }
    async fn ask_login(&self, _username: &str, _failed: u32) -> Option<LoginAnswer> {
        None
    }
    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) -> bool {
        self.svc.lock().unwrap().rdp_cert_trust(host, port, fingerprint).is_ok()
    }
    fn known_cert(&self, host: &str, port: u16) -> KnownCert {
        self.svc.lock().unwrap().rdp_cert_known(Some(&self.session), host, port).unwrap()
    }
    fn cert_accepted(&self, host: &str, port: u16, fingerprint: &str) {
        self.svc.lock().unwrap().session_key_seen(&self.session, TrustKind::RdpCert, host, port, fingerprint).unwrap();
    }
    fn cert_from_ca(&self, host: &str, port: u16, fingerprint: &str) {
        self.svc.lock().unwrap().session_ca_cert_seen(&self.session, host, port, fingerprint).unwrap();
    }
}

impl Ui {
    /// Connects up to the login prompt; the questions about the certificate on the way.
    async fn questions(&self) -> Vec<(String, CertStatus)> {
        let params = self.svc.lock().unwrap().rdp_params(&self.session, false).unwrap();
        let r = connect(&params, (800, 600), 100, self, Arc::new(|c| c)).await;
        assert_eq!(r.err(), Some(RdpError::NoPassword), "the certificate was accepted");
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

fn pem(cert: &TestCert) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for c in cert.der.chunks(3) {
        let n = c.iter().chain([0, 0].iter()).take(3).fold(0usize, |n, b| n << 8 | usize::from(*b));
        (0..4).for_each(|i| text.push(if i > c.len() { '=' } else { ALPHABET[n >> (18 - 6 * i) & 63].into() }));
    }
    format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n")
}

#[tokio::test]
async fn a_certificate_only_the_vault_vouches_for_is_asked_about_where_a_ca_did_before() {
    let (first, renewed, planted) = (self_signed(), self_signed(), self_signed());
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("roots.pem"), pem(&first) + &pem(&renewed)).unwrap();
    std::env::remove_var("SSL_CERT_DIR");
    std::env::set_var("SSL_CERT_FILE", dir.path().join("roots.pem"));

    let old = fingerprint(&renewed.der);
    let new = fingerprint(&planted.der);
    let server = start(Select::Hybrid, vec![first, renewed, planted]).await;
    let path = dir.path().join("main.rmvault");
    let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
    svc.vault_create(&path, "master").unwrap();
    let session = svc
        .session_save(SessionInput {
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
        })
        .unwrap();
    let ui = Ui { svc: Mutex::new(svc), session, asked: Mutex::default() };

    assert_eq!(ui.questions().await, [], "a CA vouches for it");
    assert_eq!(ui.questions().await, [], "also for the renewed one");
    assert!(ui.svc.lock().unwrap().known_hosts_raw().unwrap().is_empty());

    // A colleague puts another one into the list, and the server shows it.
    std::thread::sleep(std::time::Duration::from_millis(50)); // the time of files goes in steps
    let mut file = UnlockedVault::open(&path, "master").unwrap();
    file.set_writer("kollege@pc2".into());
    file.data.known_hosts.push(KnownHost {
        id: Uuid::new_v4(),
        host: "127.0.0.1".into(),
        port: server.port,
        kind: TrustKind::RdpCert,
        algorithm: "x509".into(),
        fingerprint_sha256: new.clone(),
        added_ms: 0,
        modified_by: None,
    });
    file.save().unwrap();
    assert!(tick(&ui.svc, &mut None).is_some(), "this PC takes it over");
    let changed = CertStatus::Changed { old_fingerprint: old, changed_by: Some("kollege@pc2".into()) };
    assert_eq!(ui.questions().await, [(new, changed)]);
    assert_eq!(ui.questions().await, [], "asked once");
}
