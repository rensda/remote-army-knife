//! SSH client tests against an in-process russh server.

mod support;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use remote_manager_lib::hostkeys;
use remote_manager_lib::prompts::Prompts;
use remote_manager_lib::ssh::client::{
    connect, establish, ConnectParams, ConnectionInfo, CredentialKind, CredentialReply, CredentialRequest, DisconnectReason,
    HostKeyQuestion, SshError, SshUi,
};
use remote_manager_lib::ssh::manager::SshManager;
use rm_vault::{Auth, Charset, KnownHost, Secret, TrustKind, Uuid};
use russh::keys::{Algorithm, HashAlg, PublicKey};
use support::*;
use zeroize::Zeroizing;

/// The attempt, and each prompt with its echo.
type Asked = (u8, Vec<(String, bool)>);

#[derive(Default)]
struct TestUi {
    trust: bool,
    /// Answers for credential requests, in order; `None` = cancel. Empty queue = hang.
    replies: Mutex<VecDeque<Option<CredentialReply>>>,
    host_key_asked: Mutex<u32>,
    /// Of the last host key question: it is no first contact.
    asked_again: Mutex<bool>,
    /// How long the "user" looks at the fingerprint.
    host_key_delay: Duration,
    requests: Mutex<Vec<(String, u8, bool)>>,
    /// The server's own questions to the user.
    prompts: Mutex<Vec<Asked>>,
    output: Mutex<Vec<u8>>,
    /// Calls of `output`: each is one message to the UI.
    chunks: Mutex<usize>,
    closed: Mutex<Option<DisconnectReason>>,
    trusted: Mutex<Vec<String>>,
    /// Why the key cannot be trusted any more when the user has said yes.
    known_by_then: Mutex<Option<SshError>>,
    saved_password: Mutex<Option<String>>,
    /// Fingerprints reported as accepted (M5).
    accepted: Mutex<Vec<String>>,
    /// "connected" / "closed" in the order they were reported.
    events: Mutex<Vec<&'static str>>,
}

impl TestUi {
    fn trusting() -> Arc<Self> {
        Arc::new(TestUi { trust: true, ..Default::default() })
    }
    fn with_replies(replies: Vec<Option<&str>>, save: bool) -> Arc<Self> {
        let q =
            replies.into_iter().map(|r| r.map(|v| CredentialReply { values: vec![Zeroizing::new(v.to_string())], save })).collect();
        Arc::new(TestUi { trust: true, replies: Mutex::new(q), ..Default::default() })
    }
    /// Answers several prompts at once.
    fn answering(replies: &[&[&str]]) -> Arc<Self> {
        let values = |r: &&[&str]| r.iter().map(|v| Zeroizing::new(v.to_string())).collect();
        let q = replies.iter().map(|r| Some(CredentialReply { values: values(r), save: false })).collect();
        Arc::new(TestUi { trust: true, replies: Mutex::new(q), ..Default::default() })
    }
    fn out(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl SshUi for TestUi {
    async fn host_key(&self, q: HostKeyQuestion) -> Result<(), SshError> {
        *self.host_key_asked.lock().unwrap() += 1;
        *self.asked_again.lock().unwrap() = q.ask_again;
        tokio::time::sleep(self.host_key_delay).await;
        self.trust.then_some(()).ok_or(SshError::HostKeyRejected)
    }
    async fn credentials(&self, r: CredentialRequest) -> Option<CredentialReply> {
        let kind = match &r.kind {
            CredentialKind::Password => "password".to_string(),
            CredentialKind::Passphrase => "passphrase".to_string(),
            CredentialKind::Interactive { .. } => "interactive".to_string(),
        };
        if let CredentialKind::Interactive { prompts, .. } = &r.kind {
            self.prompts.lock().unwrap().push((r.attempt, prompts.clone()));
        }
        self.requests.lock().unwrap().push((kind, r.attempt, r.can_save));
        let next = self.replies.lock().unwrap().pop_front();
        match next {
            Some(reply) => reply,
            None => std::future::pending().await,
        }
    }
    fn connected(&self, _info: ConnectionInfo) {
        self.events.lock().unwrap().push("connected");
    }
    fn output(&self, utf8: Vec<u8>) {
        *self.chunks.lock().unwrap() += 1;
        self.output.lock().unwrap().extend_from_slice(&utf8);
    }
    fn closed(&self, reason: DisconnectReason) {
        self.events.lock().unwrap().push("closed");
        *self.closed.lock().unwrap() = Some(reason);
    }
    fn host_key_trusted(&self, _host: &str, _port: u16, _algorithm: &str, fingerprint: &str) -> Result<(), SshError> {
        self.trusted.lock().unwrap().push(fingerprint.to_string());
        self.known_by_then.lock().unwrap().take().map_or(Ok(()), Err)
    }
    fn password_to_save(&self, password: Zeroizing<String>) {
        *self.saved_password.lock().unwrap() = Some(password.to_string());
    }
    fn host_key_accepted(&self, _host: &str, _port: u16, fingerprint: &str) {
        self.accepted.lock().unwrap().push(fingerprint.to_string());
    }
}

fn params(port: u16, auth: Auth) -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        auth,
        legacy: false,
        charset: Charset::Utf8,
        cols: 80,
        rows: 24,
        can_save: false,
        connect_timeout: Duration::from_secs(15),
        confirmed_key: None,
        ask_again: None,
    }
}

fn password(p: &str) -> Auth {
    Auth::Password { password: Secret::new(p.into()) }
}

fn known_for(server: &TestServer) -> Vec<KnownHost> {
    known_for_port(server, server.port)
}

/// The server's key at another port ([`relay::Relay`]).
fn known_for_port(server: &TestServer, port: u16) -> Vec<KnownHost> {
    vec![known_key(&server.host_key, port)]
}

fn known_key(key: &PublicKey, port: u16) -> KnownHost {
    KnownHost {
        id: Uuid::new_v4(),
        host: "127.0.0.1".into(),
        port,
        kind: TrustKind::SshHostKey,
        algorithm: key.algorithm().to_string(),
        fingerprint_sha256: hostkeys::fingerprint(key),
        added_ms: 0,
        modified_by: None,
    }
}

async fn wait_for(ui: &TestUi, pred: impl Fn(&[u8]) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !pred(&ui.out()) {
        assert!(tokio::time::Instant::now() < deadline, "timeout; output so far: {:?}", String::from_utf8_lossy(&ui.out()));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn password_login_and_echo() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), vec![], ui.clone()).await.unwrap();
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 1);
    assert!(!*ui.asked_again.lock().unwrap(), "a first contact");
    assert_eq!(ui.trusted.lock().unwrap().as_slice(), [hostkeys::fingerprint(&s.host_key)]);
    conn.input(b"hallo".to_vec());
    wait_for(&ui, |o| contains(o, b"hallo")).await;
    conn.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn known_host_skips_question() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_cannot_be_trusted_any_more_after_the_yes_ends_the_connection() {
    // Another tab trusted another key while the question was open.
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let new = hostkeys::fingerprint(&s.host_key);
    let changed = SshError::HostKeyChanged { old: "SHA256:real".into(), new, changed_by: None };
    *ui.known_by_then.lock().unwrap() = Some(changed.clone());
    assert_eq!(connect(params(s.port, password(PASSWORD)), vec![], ui.clone()).await.unwrap_err(), changed);
    assert_eq!((*ui.host_key_asked.lock().unwrap(), ui.accepted.lock().unwrap().len()), (1, 0), "before any login");
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_host_key_is_refused_without_asking() {
    let s = start(ServerOptions::default()).await;
    let mut known = known_for(&s);
    known[0].fingerprint_sha256 = "SHA256:somethingelse".into();
    let ui = TestUi::trusting();
    let err = connect(params(s.port, password(PASSWORD)), known, ui.clone()).await.unwrap_err();
    match err {
        SshError::HostKeyChanged { old, new, changed_by: None } => {
            assert_eq!(old, "SHA256:somethingelse");
            assert_eq!(new, hostkeys::fingerprint(&s.host_key));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_the_vault_trusts_but_this_pc_did_not_is_refused_as_changed() {
    // M5: a colleague put this key into the shared list in place of the one this PC trusted.
    let s = start(ServerOptions::default()).await;
    let mut known = known_for(&s);
    known[0].modified_by = Some("kollege@pc2".into());
    let ui = TestUi::trusting();
    let mut p = params(s.port, password(PASSWORD));
    p.confirmed_key = Some("SHA256:what-this-pc-trusted".into());
    let err = connect(p, known.clone(), ui.clone()).await.unwrap_err();
    assert_eq!(
        err,
        SshError::HostKeyChanged {
            old: "SHA256:what-this-pc-trusted".into(),
            new: hostkeys::fingerprint(&s.host_key),
            changed_by: Some("kollege@pc2".into()),
        }
    );
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
    assert!(ui.accepted.lock().unwrap().is_empty(), "refused during the key exchange, before any login");

    // The key this PC trusted: connects, and it is reported as accepted.
    let ui = TestUi::trusting();
    let mut p = params(s.port, password(PASSWORD));
    p.confirmed_key = Some(hostkeys::fingerprint(&s.host_key));
    connect(p, known, ui.clone()).await.unwrap();
    assert_eq!(*ui.accepted.lock().unwrap(), vec![hostkeys::fingerprint(&s.host_key)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_only_the_vault_trusts_is_asked_about_after_the_known_one_was_deleted() {
    let s = start(ServerOptions::default()).await;
    let login = || ConnectParams { ask_again: Some(vec![]), ..params(s.port, password(PASSWORD)) };
    // No: refused before any login.
    let ui = Arc::new(TestUi { trust: false, ..Default::default() });
    assert_eq!(connect(login(), known_for(&s), ui.clone()).await.unwrap_err(), SshError::HostKeyRejected);
    assert_eq!((*ui.host_key_asked.lock().unwrap(), ui.accepted.lock().unwrap().len()), (1, 0));
    assert!(*ui.asked_again.lock().unwrap(), "the question does not speak of a first connection");
    // Yes: told as a key the user trusts, then as accepted.
    let ui = TestUi::trusting();
    connect(login(), known_for(&s), ui.clone()).await.unwrap();
    let key = vec![hostkeys::fingerprint(&s.host_key)];
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 1);
    assert_eq!((ui.trusted.lock().unwrap().clone(), ui.accepted.lock().unwrap().clone()), (key.clone(), key));
    // Where this PC knows several keys there, another one is refused without a question.
    let ui = TestUi::trusting();
    let p = ConnectParams { ask_again: Some(vec!["SHA256:a".into(), "SHA256:b".into()]), ..login() };
    let changed = SshError::HostKeyChanged {
        old: "SHA256:a".into(),
        new: hostkeys::fingerprint(&s.host_key),
        changed_by: Some(hostkeys::UNKNOWN_CHANGER.into()),
    };
    assert_eq!(connect(p, known_for(&s), ui.clone()).await.unwrap_err(), changed);
    assert_eq!((*ui.host_key_asked.lock().unwrap(), ui.accepted.lock().unwrap().len()), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_host_key_aborts() {
    let s = start(ServerOptions::default()).await;
    let ui = Arc::new(TestUi { trust: false, ..Default::default() });
    let err = connect(params(s.port, password(PASSWORD)), vec![], ui).await.unwrap_err();
    assert!(matches!(err, SshError::HostKeyRejected), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn keyboard_interactive_uses_stored_password() {
    let s = start(ServerOptions { methods: Methods::KeyboardInteractive, ..Default::default() }).await;
    let ui = TestUi::trusting();
    connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    assert!(ui.requests.lock().unwrap().is_empty());
}

const CODE: (&str, bool, &str) = ("Verification code: ", false, "123456");

/// Log in with the stored password where the server asks these questions, and the user knows
/// `replies`. Returns the result, what the user was asked, and what the server got.
async fn interactive_login(
    interactive: Vec<Vec<(&'static str, bool, &'static str)>>,
    replies: &[&[&str]],
) -> (Result<(), SshError>, Vec<Asked>, Vec<(String, String)>) {
    let s = start(ServerOptions { methods: Methods::KeyboardInteractive, interactive, ..Default::default() }).await;
    let ui = TestUi::answering(replies);
    let login = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone());
    let result = tokio::time::timeout(Duration::from_secs(10), login).await;
    let asked = ui.prompts.lock().unwrap().clone();
    let answers = s.shared.answers.lock().unwrap().clone();
    let result = result.unwrap_or_else(|_| panic!("login hangs; user asked {asked:?}, server got {answers:?}"));
    (result.map(|_| ()), asked, answers)
}

fn texts(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_one_time_code_is_asked_after_the_stored_password() {
    let (result, asked, answers) = interactive_login(vec![vec![("Password: ", false, PASSWORD)], vec![CODE]], &[&["123456"]]).await;
    assert_eq!(result, Ok(()));
    assert_eq!(asked, [(1, vec![("Verification code: ".to_string(), false)])], "only for the code");
    assert_eq!(answers, texts(&[("Password: ", PASSWORD), ("Verification code: ", "123456")]));
}

#[tokio::test(flavor = "multi_thread")]
async fn password_and_one_time_code_in_one_request_are_both_asked() {
    let (result, asked, _) = interactive_login(vec![vec![("Password: ", false, PASSWORD), CODE]], &[&[PASSWORD, "123456"]]).await;
    assert_eq!(result, Ok(()));
    assert_eq!(asked, [(1, vec![("Password: ".to_string(), false), ("Verification code: ".to_string(), false)])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_one_time_code_counts_as_the_first_attempt() {
    let ask = || vec![vec![("Password: ", false, PASSWORD)], vec![CODE]];
    let (result, asked, _) = interactive_login(ask(), &[&["000000"], &[PASSWORD], &["123456"]]).await;
    assert_eq!(result, Ok(()));
    assert_eq!(asked.iter().map(|a| a.0).collect::<Vec<_>>(), [1, 2, 2]);

    let (result, asked, _) = interactive_login(ask(), &[&["0"], &["0"], &["0"]]).await;
    assert_eq!(result, Err(SshError::AuthFailed));
    assert_eq!(asked.iter().map(|a| a.0).collect::<Vec<_>>(), [1, 2, 3]);
}

/// OpenSSH hangs up after `MaxAuthTries` wrong attempts.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_hangs_up_after_a_wrong_code_means_login_failed() {
    let interactive = vec![vec![("Password: ", false, PASSWORD)], vec![CODE]];
    let opts = ServerOptions { methods: Methods::KeyboardInteractive, interactive, max_auth_attempts: 2, ..Default::default() };
    let s = start(opts).await;
    let ui = TestUi::with_replies(vec![Some("000000")], false);
    let login = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone());
    let result = tokio::time::timeout(Duration::from_secs(10), login).await.expect("login hangs");
    assert_eq!(result.unwrap_err(), SshError::AuthFailed);
    assert_eq!(ui.requests.lock().unwrap().len(), 1, "the server allowed no second attempt");
}

/// The stored password answers a single hidden prompt in the first request, nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_gets_the_stored_password_into_no_other_prompt() {
    let hidden = ("Password: ", false, "typed");
    let echoed = ("Password: ", true, "typed");
    for first in [vec![echoed], vec![hidden, hidden], vec![hidden, echoed], vec![echoed, hidden]] {
        let typed: &[&str] = if first.len() == 1 { &["typed"] } else { &["typed", "typed"] };
        let (result, _, answers) =
            interactive_login(vec![first.clone(), vec![hidden], vec![echoed]], &[typed, &["typed"], &["typed"]]).await;
        assert_eq!(result, Ok(()), "{first:?}");
        assert!(answers.iter().all(|a| a.1 == "typed"), "{first:?}: {answers:?}");
    }
    let first = ("Password: ", false, PASSWORD);
    let (result, _, answers) =
        interactive_login(vec![vec![], vec![first], vec![hidden], vec![echoed]], &[&["typed"], &["typed"]]).await;
    assert_eq!(result, Ok(()));
    assert_eq!(answers.iter().map(|a| a.1.as_str()).collect::<Vec<_>>(), [PASSWORD, "typed", "typed"]);
}

/// Each question becomes an input field, and one message has room for 52,000 of them.
#[tokio::test(flavor = "multi_thread")]
async fn too_many_questions_at_once_end_the_login_before_the_user_is_asked() {
    let codes = |n| vec![("Code: ", false, "1"); n];
    let (result, asked, _) = interactive_login(vec![codes(32)], &[&["1"; 32]]).await;
    assert_eq!(result, Ok(()));
    assert_eq!(asked.iter().map(|a| a.1.len()).collect::<Vec<_>>(), [32]);

    let too_many = Err("ssh.too_many_prompts");
    let (result, asked, _) = interactive_login(vec![codes(33)], &[]).await;
    assert_eq!((result.map_err(|e| e.code()), asked.len()), (too_many, 0));
    let password = |right| vec![("Password: ", false, right)];
    let (result, asked, _) = interactive_login(vec![password(PASSWORD), codes(33)], &[]).await;
    assert_eq!((result.map_err(|e| e.code()), asked.len()), (too_many, 0), "after the stored password");
    // After a wrong password it is still no wrong password.
    let (result, asked, _) = interactive_login(vec![password("other"), codes(33)], &[&["other"]]).await;
    assert_eq!((result.map_err(|e| e.code()), asked.len()), (too_many, 1), "asked only for the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_stored_password_prompts_then_gives_up() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::with_replies(vec![Some("a"), Some("b"), Some("c"), Some(PASSWORD)], false);
    let err = connect(params(s.port, password("x")), known_for(&s), ui.clone()).await.unwrap_err();
    assert!(matches!(err, SshError::AuthFailed), "{err:?}");
    let req = ui.requests.lock().unwrap().clone();
    assert_eq!(req.iter().map(|r| r.1).collect::<Vec<_>>(), [1, 2, 3]);
    assert!(req.iter().all(|r| r.0 == "password"));
}

#[tokio::test(flavor = "multi_thread")]
async fn prompted_password_can_be_saved() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::with_replies(vec![Some(PASSWORD)], true);
    let mut p = params(s.port, Auth::None);
    p.can_save = true;
    connect(p, known_for(&s), ui.clone()).await.unwrap();
    assert!(ui.requests.lock().unwrap()[0].2, "can_save passed to UI");
    assert_eq!(ui.saved_password.lock().unwrap().as_deref(), Some(PASSWORD));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_prompt_aborts() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::with_replies(vec![None], false);
    let err = connect(params(s.port, Auth::None), known_for(&s), ui).await.unwrap_err();
    assert!(matches!(err, SshError::Cancelled), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn openssh_key_login() {
    let s = start(ServerOptions { methods: Methods::PublicKey, ..Default::default() }).await;
    let ui = TestUi::trusting();
    let auth = Auth::Key { private_key: Secret::new(openssh_key()), passphrase: None };
    connect(params(s.port, auth), known_for(&s), ui).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ppk_key_with_passphrase_prompts_for_passphrase() {
    let s = start(ServerOptions { methods: Methods::PublicKey, ..Default::default() }).await;
    let ui = TestUi::with_replies(vec![Some(PPK_PASSPHRASE)], false);
    let auth = Auth::Key { private_key: Secret::new(ppk_key()), passphrase: None };
    connect(params(s.port, auth), known_for(&s), ui.clone()).await.unwrap();
    assert_eq!(ui.requests.lock().unwrap()[0].0, "passphrase");
}

/// The best the server names counts, even if that is SHA-1. For a server that names nothing the session
/// has to allow SHA-1.
#[tokio::test(flavor = "multi_thread")]
async fn an_rsa_key_signs_with_the_best_the_server_names_or_else_sha256() {
    let rsa = |hash| Algorithm::Rsa { hash };
    let (sha1, sha256, sha512) = (rsa(None), rsa(Some(HashAlg::Sha256)), rsa(Some(HashAlg::Sha512)));
    let cases = [
        // The server names no algorithm for RSA keys.
        (vec![], false, &sha256),
        (vec![], true, &sha1),
        // It names some.
        (vec![sha1.clone(), sha256.clone()], true, &sha256),
        (vec![sha1.clone(), sha256.clone(), sha512.clone()], false, &sha512),
        (vec![sha1.clone()], false, &sha1),
    ];
    for (named, legacy, want) in cases {
        let what = format!("{named:?}, legacy {legacy}");
        let key_algorithms = [vec![Algorithm::Ed25519], named].concat();
        let s = start(ServerOptions { methods: Methods::PublicKey, key_algorithms, ..Default::default() }).await;
        let auth = Auth::Key { private_key: Secret::new(rsa_key()), passphrase: Some(Secret::new(PPK_PASSPHRASE.into())) };
        let p = ConnectParams { legacy, ..params(s.port, auth) };
        connect(p, known_for(&s), TestUi::trusting()).await.expect(&what);
        assert_eq!(*s.shared.signed_with.lock().unwrap(), std::slice::from_ref(want), "{what}");
    }
}

/// A colleague can put any key into a shared session. The panic left the tab connecting for ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_breaks_the_decoder_ends_the_attempt() {
    let s = start(ServerOptions { methods: Methods::PublicKey, ..Default::default() }).await;
    let ui = TestUi::trusting();
    let auth = Auth::Key { private_key: Secret::new(scrypt_zero_key()), passphrase: Some(Secret::new("123".into())) };
    let manager = SshManager::new(Prompts::default());
    let (tx, rx) = tokio::sync::oneshot::channel();
    manager.reserve("main", "t1").start(connect(params(s.port, auth), known_for(&s), ui.clone()), move |e| {
        let _ = tx.send(e);
    });
    let err = tokio::time::timeout(Duration::from_secs(10), rx).await.expect("still connecting").unwrap();
    assert_eq!(err, SshError::KeyTooCostly);
    assert_eq!(manager.active(), 0);
    assert!(ui.requests.lock().unwrap().is_empty(), "no passphrase helps");
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_only_server_fails_without_legacy_and_works_with_it() {
    let s = start(ServerOptions { legacy_only: true, ..Default::default() }).await;
    let err = connect(params(s.port, password(PASSWORD)), known_for(&s), TestUi::trusting()).await.unwrap_err();
    assert!(matches!(err, SshError::NoAlgorithm), "{err:?}");
    let mut p = params(s.port, password(PASSWORD));
    p.legacy = true;
    let conn = connect(p, known_for(&s), TestUi::trusting()).await.unwrap();
    assert!(conn.info().legacy);
}

#[tokio::test(flavor = "multi_thread")]
async fn resize_reaches_server() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"size".to_vec());
    wait_for(&ui, |o| contains(o, b"SIZE 80 24")).await;
    conn.resize(100, 40);
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.input(b"size".to_vec());
    wait_for(&ui, |o| contains(o, b"SIZE 100 40")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn large_output_arrives_complete_and_in_order() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"big".to_vec());
    let expected = big_payload();
    wait_acking(&conn, &ui, |o| o.len() >= expected.len()).await;
    assert!(ui.out() == expected, "10 MB payload differs");
}

#[tokio::test(flavor = "multi_thread")]
async fn split_utf8_passes_through_unchanged() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"utf8".to_vec());
    wait_for(&ui, |o| o.len() >= 2).await;
    assert_eq!(ui.out(), "ü".as_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn server_close_reports_disconnect() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"bye".to_vec());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(r) = ui.closed.lock().unwrap().clone() {
            assert_eq!(r, DisconnectReason::ServerClosed { exit_status: Some(3) });
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no disconnect reported");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn user_close_reports_user_closed() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.close();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ui.closed.lock().unwrap().clone(), Some(DisconnectReason::UserClosed));
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_during_prompt_aborts_connect() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::with_replies(vec![], false); // credentials() never returns
    let task = tokio::spawn(connect(params(s.port, Auth::None), known_for(&s), ui.clone()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while ui.requests.lock().unwrap().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "prompt never shown");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    let r = tokio::time::timeout(Duration::from_secs(2), task).await.expect("task did not stop");
    assert!(r.unwrap_err().is_cancelled());
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_host() {
    let port = closed_port().await;
    let r = tokio::time::timeout(Duration::from_secs(10), connect(params(port, password(PASSWORD)), vec![], TestUi::trusting()))
        .await
        .expect("connect hung");
    assert!(matches!(r, Err(SshError::Unreachable(_))), "{:?}", r.err());
}

/// Like `wait_for`, but acknowledges output like the terminal does (flow control).
async fn wait_acking(conn: &remote_manager_lib::ssh::client::SshConnection, ui: &TestUi, pred: impl Fn(&[u8]) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut acked = 0usize;
    loop {
        let out = ui.out();
        if out.len() > acked {
            conn.ack(out.len() - acked);
            acked = out.len();
        }
        if pred(&out) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timeout; got {} bytes", out.len());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_host_key_decision_does_not_time_out() {
    let s = start(ServerOptions::default()).await;
    let ui = Arc::new(TestUi { trust: true, host_key_delay: Duration::from_millis(2500), ..Default::default() });
    let mut p = params(s.port, password(PASSWORD));
    p.connect_timeout = Duration::from_secs(1);
    connect(p, vec![], ui.clone()).await.expect("looking at the fingerprint must not count against the timeout");
}

#[tokio::test(flavor = "multi_thread")]
async fn output_pauses_without_acks_and_resumes() {
    use remote_manager_lib::ssh::client::FLOW_HIGH_WATER;
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"big".to_vec());
    // Not much less before it pauses.
    wait_for(&ui, |o| o.len() >= FLOW_HIGH_WATER / 2).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let stalled = ui.out().len();
    assert!(stalled <= FLOW_HIGH_WATER + 64 * 1024, "did not pause: {stalled} bytes without acks");
    let expected = big_payload();
    wait_acking(&conn, &ui, |o| o.len() >= expected.len()).await;
    assert!(ui.out() == expected);
}

/// Each chunk is one message on the UI's unbounded queue: 1-byte chunks stay far below the
/// byte limit, empty ones do not even use up the SSH window.
#[tokio::test(flavor = "multi_thread")]
async fn tiny_and_empty_output_cannot_flood_the_ui() {
    use remote_manager_lib::flow::MAX_MESSAGES;
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    conn.input(b"empty".to_vec());
    wait_for(&ui, |o| o == b"END").await;
    let after_empty = *ui.chunks.lock().unwrap();
    assert!(after_empty <= 3, "{after_empty} messages for empty output");
    conn.input(b"tiny".to_vec());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let chunks = *ui.chunks.lock().unwrap();
    assert!(chunks <= MAX_MESSAGES + 3, "{chunks} messages without acks");
    wait_acking(&conn, &ui, |o| o.len() == support::TINY_CHUNKS + 6).await;
}

/// Heavy traffic in both directions at once. Stalls intermittently (~1 in 6 runs) between
/// the russh client and the in-process russh *test server*, also with client flow control
/// disabled; each direction alone is covered by `large_paste_reaches_server` and
/// `large_output_arrives_complete_and_in_order`. Verified manually against OpenSSH instead.
/// Run with `cargo test -- --ignored`.
#[ignore = "flaky against the in-process russh test server; manual check against OpenSSH"]
#[tokio::test(flavor = "multi_thread")]
async fn large_paste_with_echo_does_not_deadlock() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    let paste = vec![b'x'; 6 * 1024 * 1024];
    for chunk in paste.chunks(64 * 1024) {
        conn.input(chunk.to_vec());
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut acked = 0usize;
    loop {
        let out = ui.out();
        if out.len() > acked {
            conn.ack(out.len() - acked);
            acked = out.len();
        }
        if out.len() >= paste.len() {
            break;
        }
        let got = s.shared.received.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            tokio::time::Instant::now() < deadline,
            "stalled: server received {got}, client got back {}; closed: {:?}",
            out.len(),
            ui.closed.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn other_key_type_for_known_host_is_blocked() {
    let s = start(ServerOptions::default()).await;
    let mut known = known_for(&s);
    known[0].algorithm = "ecdsa-sha2-nistp256".into();
    known[0].fingerprint_sha256 = "SHA256:ecdsa-key".into();
    let ui = TestUi::trusting();
    let err = connect(params(s.port, password(PASSWORD)), known, ui.clone()).await.unwrap_err();
    assert!(matches!(err, SshError::HostKeyChanged { .. }), "{err:?}");
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_paste_reaches_server() {
    let s = start(ServerOptions { echo: false, ..Default::default() }).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    let total = 6 * 1024 * 1024;
    for _ in 0..(total / (64 * 1024)) {
        conn.input(vec![b'x'; 64 * 1024]);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let got = s.shared.received.load(std::sync::atomic::Ordering::SeqCst);
        if got >= total {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "server got only {got} of {total} bytes");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Interop check against a real OpenSSH server (no login): key exchange works and the
/// host key question shows the server's fingerprint.
/// Run: REAL_SSH_PORT=22 REAL_SSH_FP=SHA256:... cargo test --test ssh real_openssh -- --ignored
#[ignore = "needs a local OpenSSH server"]
#[tokio::test(flavor = "multi_thread")]
async fn real_openssh_host_key_interop() {
    struct Capture(Mutex<Option<HostKeyQuestion>>);
    #[async_trait::async_trait]
    impl SshUi for Capture {
        async fn host_key(&self, q: HostKeyQuestion) -> Result<(), SshError> {
            *self.0.lock().unwrap() = Some(q);
            Err(SshError::HostKeyRejected)
        }
        async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
            None
        }
        fn output(&self, _: Vec<u8>) {}
        fn closed(&self, _: DisconnectReason) {}
        fn host_key_trusted(&self, _: &str, _: u16, _: &str, _: &str) -> Result<(), SshError> {
            Ok(())
        }
        fn password_to_save(&self, _: Zeroizing<String>) {}
    }
    let port: u16 = std::env::var("REAL_SSH_PORT").unwrap_or("22".into()).parse().unwrap();
    let ui = Arc::new(Capture(Mutex::new(None)));
    let err = connect(params(port, Auth::None), vec![], ui.clone()).await.unwrap_err();
    assert!(matches!(err, SshError::HostKeyRejected), "{err:?}");
    let q = ui.0.lock().unwrap().clone().expect("host key question");
    println!("negotiated host key: {} {}", q.algorithm, q.fingerprint);
    if let Ok(fp) = std::env::var("REAL_SSH_FP") {
        assert_eq!(q.fingerprint, fp);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn establish_then_exec_runs_command() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let est = establish(&params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    let mut ch = est.handle.channel_open_session().await.unwrap();
    ch.exec(true, "echo hi").await.unwrap();
    let mut out = Vec::new();
    let mut status = None;
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(10), ch.wait()).await.unwrap() {
        match msg {
            russh::ChannelMsg::Data { data } => out.extend_from_slice(&data),
            russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    assert_eq!(out, b"hi\n");
    assert_eq!(status, Some(0));
}

// ----- closing a connection whose server does not cooperate ------------------------------

async fn wait_closed(ui: &TestUi) -> DisconnectReason {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(r) = ui.closed.lock().unwrap().clone() {
            return r;
        }
        assert!(tokio::time::Instant::now() < deadline, "no end reported");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Time for the buffers of both ends to fill, or for a message to cross.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(500)).await;
}

/// Once with so much input that RAK waits to write, once with little enough that the system took
/// it all and only the server's end is missing.
#[tokio::test(flavor = "multi_thread")]
async fn closing_ends_the_connection_of_a_server_that_does_not_read() {
    for unread in [16 << 20, 200 << 10] {
        let s = start(ServerOptions { window: 64 << 20, echo: false, ..Default::default() }).await;
        let relay = relay::Relay::start(s.port).await;
        let ui = TestUi::trusting();
        let conn = connect(params(relay.port, password(PASSWORD)), known_for_port(&s, relay.port), ui.clone()).await.unwrap();
        relay.stop_reading();
        conn.input(vec![b'x'; unread]);
        settle().await;
        assert!(relay.is_open());
        conn.close();
        relay.assert_gone().await;
        assert_eq!(wait_closed(&ui).await, DisconnectReason::UserClosed);
    }
}

/// The same while the server sends all it may and the terminal has not drawn anything of it.
#[tokio::test(flavor = "multi_thread")]
async fn closing_ends_the_connection_of_a_flooding_server_that_does_not_read() {
    let s = start(ServerOptions { window: 64 << 20, ..Default::default() }).await;
    let relay = relay::Relay::start(s.port).await;
    let ui = TestUi::trusting();
    let conn = connect(params(relay.port, password(PASSWORD)), known_for_port(&s, relay.port), ui.clone()).await.unwrap();
    conn.input(b"big".to_vec());
    wait_for(&ui, |o| o.len() > 100_000).await;
    relay.stop_reading();
    conn.input(vec![b'x'; 16 << 20]);
    settle().await;
    conn.close();
    relay.assert_gone().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_ends_a_connection_stuck_in_a_later_key_exchange() {
    let s = start(ServerOptions { rekey_after: Duration::from_millis(1000), ..Default::default() }).await;
    let relay = relay::Relay::start(s.port).await;
    let ui = TestUi::trusting();
    let conn = connect(params(relay.port, password(PASSWORD)), known_for_port(&s, relay.port), ui.clone()).await.unwrap();
    relay.stop_reading();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    conn.close();
    relay.assert_gone().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_connect_ends_in_the_first_key_exchange() {
    let s = start(ServerOptions::default()).await;
    let relay = relay::Relay::stuck_in_key_exchange(s.port).await;
    let connecting = tokio::spawn(connect(params(relay.port, password(PASSWORD)), vec![], TestUi::trusting()));
    settle().await;
    connecting.abort();
    relay.assert_gone().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connect_that_timed_out_ends_in_the_first_key_exchange() {
    let s = start(ServerOptions::default()).await;
    let relay = relay::Relay::stuck_in_key_exchange(s.port).await;
    let mut p = params(relay.port, password(PASSWORD));
    p.connect_timeout = Duration::from_millis(500);
    let err = connect(p, vec![], TestUi::trusting()).await.unwrap_err();
    assert_eq!(err, SshError::Unreachable("timeout".into()));
    relay.assert_gone().await;
}

/// The server waits with its key until the tab is closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_tab_asks_no_host_key_question() {
    let s = start(ServerOptions::default()).await;
    let relay = relay::Relay::stuck_in_key_exchange(s.port).await;
    let ui = TestUi::trusting();
    let connecting = tokio::spawn(connect(params(relay.port, password(PASSWORD)), vec![], ui.clone()));
    settle().await;
    connecting.abort();
    let _ = connecting.await;
    relay.release();
    relay.assert_gone().await;
    settle().await;
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_during_the_host_key_question_ends_the_connection() {
    let s = start(ServerOptions::default()).await;
    let relay = relay::Relay::start(s.port).await;
    let ui = Arc::new(TestUi { trust: true, host_key_delay: Duration::from_secs(60), ..Default::default() });
    let connecting = tokio::spawn(connect(params(relay.port, password(PASSWORD)), vec![], ui.clone()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while *ui.host_key_asked.lock().unwrap() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "no question");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    connecting.abort();
    relay.assert_gone().await;
    assert!(ui.trusted.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn input_typed_right_before_closing_still_arrives() {
    let s = start(ServerOptions { echo: false, ..Default::default() }).await;
    for i in 1..=20 {
        let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), TestUi::trusting()).await.unwrap();
        conn.input(b"ex".to_vec());
        conn.input(b"it\r".to_vec());
        conn.close();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while s.shared.received.load(std::sync::atomic::Ordering::SeqCst) < 5 * i {
            assert!(tokio::time::Instant::now() < deadline, "the last input of connection {i} is missing");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

// ----- input that waits for the server ----------------------------------------------------

/// The terminal answers a server's queries on its own, so a server that does not read the
/// answers must not be able to pile them up.
#[tokio::test(flavor = "multi_thread")]
async fn answers_the_server_does_not_read_end_the_session() {
    let s = start(ServerOptions { window: 64 << 20, echo: false, ..Default::default() }).await;
    let relay = relay::Relay::start(s.port).await;
    let ui = TestUi::trusting();
    let conn = connect(params(relay.port, password(PASSWORD)), known_for_port(&s, relay.port), ui.clone()).await.unwrap();
    relay.stop_reading();
    for _ in 0..400_000 {
        conn.input(b"\x1b[0n".to_vec());
    }
    let reason = wait_closed(&ui).await;
    assert!(matches!(&reason, DisconnectReason::Network(m) if m.contains("does not read")), "{reason:?}");
    relay.assert_gone().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_paste_waits_for_a_slow_server() {
    let s = start(ServerOptions { echo: false, ..Default::default() }).await;
    // The paste is much larger still, and it has to get through later.
    let relay = relay::Relay::with_buffer(s.port, 256 << 10).await;
    let ui = TestUi::trusting();
    let conn = connect(params(relay.port, password(PASSWORD)), known_for_port(&s, relay.port), ui.clone()).await.unwrap();
    relay.stop_reading();
    let paste = 32 << 20;
    conn.input(vec![b'x'; paste]);
    for key in *b"typed meanwhile" {
        conn.input(vec![key]);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    relay.release();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        let got = s.shared.received.load(std::sync::atomic::Ordering::SeqCst);
        if got == paste + 15 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "server got only {got} bytes; closed: {:?}", ui.closed.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*ui.closed.lock().unwrap(), None);
}

// ----- channels the server opens ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn channels_the_server_opens_are_refused() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    let server = s.shared.sessions.lock().unwrap()[0].clone();
    let opened = [
        ("session", server.channel_open_session().await),
        ("agent", server.channel_open_agent().await),
        ("x11", server.channel_open_x11("10.0.0.1", 6000).await),
        ("direct-tcpip", server.channel_open_direct_tcpip("10.0.0.1", 80, "10.0.0.1", 81).await),
        ("direct-streamlocal", server.channel_open_direct_streamlocal("/run/x").await),
        ("forwarded-tcpip", server.channel_open_forwarded_tcpip("10.0.0.1", 80, "10.0.0.1", 81).await),
        ("forwarded-streamlocal", server.channel_open_forwarded_streamlocal("/run/x").await),
    ];
    for (kind, channel) in opened {
        assert!(
            matches!(channel, Err(russh::Error::ChannelOpenFailure(russh::ChannelOpenFailure::AdministrativelyProhibited))),
            "{kind}: {channel:?}"
        );
    }
    conn.input(b"still here".to_vec());
    wait_for(&ui, |o| contains(o, b"still here")).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_keeps_opening_channels_ends_the_session() {
    let s = start(ServerOptions::default()).await;
    let ui = TestUi::trusting();
    let _conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
    let server = s.shared.sessions.lock().unwrap()[0].clone();
    for _ in 0..1000 {
        if server.channel_open_session().await.is_err_and(|e| !matches!(e, russh::Error::ChannelOpenFailure(_))) {
            break;
        }
    }
    let reason = wait_closed(&ui).await;
    assert!(matches!(&reason, DisconnectReason::Network(m) if m.contains("channels")), "{reason:?}");
}

/// The reason may be 256 KiB long, and a browser engine can need more than a minute to break that
/// much Thai into lines. The terminal gets it with the end, the file tab reads `ended`.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_a_server_gives_for_the_end_is_cleaned_and_cut() {
    let long = format!("\u{202E}Too many\r\n\tlogins {}", "\u{E01}".repeat(87_000));
    let cut = format!("Too many logins {}…", "\u{E01}".repeat(283));
    for (sent, shown) in [(long.as_str(), cut.as_str()), ("Too many logins", "Too many logins"), ("", "")] {
        let s = start(ServerOptions::default()).await;
        let ui = TestUi::trusting();
        let _conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
        let est = establish(&params(s.port, password(PASSWORD)), known_for(&s), TestUi::trusting()).await.unwrap();
        let _channel = est.handle.channel_open_session().await.unwrap();
        s.disconnect_saying(sent).await;
        let DisconnectReason::Network(terminal) = wait_closed(&ui).await else { panic!("no reason") };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        // Not until `is_closed`: russh gives the reason a moment later.
        let files = loop {
            if let Some(DisconnectReason::Network(m)) = est.ended.take() {
                break m;
            }
            assert!(tokio::time::Instant::now() < deadline, "file tab: no reason");
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        // Not `assert_eq!`, which would print it all.
        assert!(terminal == shown, "terminal: {} characters", terminal.chars().count());
        assert!(files == shown, "file tab: {} characters", files.chars().count());
    }
}

/// A shell that ends at once must not leave a tab that says "connected".
#[tokio::test(flavor = "multi_thread")]
async fn connected_comes_before_closed() {
    let s = start(ServerOptions::default()).await;
    s.shared.shell_ends.store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..20 {
        let ui = TestUi::trusting();
        let _conn = connect(params(s.port, password(PASSWORD)), known_for(&s), ui.clone()).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while ui.closed.lock().unwrap().is_none() {
            assert!(tokio::time::Instant::now() < deadline, "still open");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(*ui.closed.lock().unwrap(), Some(DisconnectReason::ServerClosed { exit_status: Some(3) }));
        assert_eq!(ui.events.lock().unwrap().as_slice(), ["connected", "closed"]);
    }
}

// ----- the host key in a later key exchange -----------------------------------------------

use raw_ssh::{host_key, RawSsh};

/// The vault knows both keys: that does not count once the session runs.
fn known_both(s: &RawSsh) -> Vec<KnownHost> {
    [1, 2].map(|number| known_key(&host_key(number), s.port)).into()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_host_key_in_later_key_exchanges_keeps_the_session() {
    let mut s = RawSsh::start(vec![]).await;
    s.rekey(1); // during the login
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_both(&s), ui.clone()).await.unwrap();
    for n in 3..6 {
        conn.input(format!("before {n}").into_bytes());
        s.rekey(1);
        s.exchanged(n).await;
        conn.input(format!("after {n}").into_bytes());
        wait_for(&ui, |o| contains(o, format!("before {n}").as_bytes()) && contains(o, format!("after {n}").as_bytes())).await;
    }
    assert_eq!(*ui.closed.lock().unwrap(), None);
    assert_eq!((*ui.host_key_asked.lock().unwrap(), ui.accepted.lock().unwrap().len()), (0, 1), "checked once, at the start");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_host_key_in_a_later_key_exchange_ends_the_session_and_is_named() {
    let [old, new] = [1, 2].map(|number| hostkeys::fingerprint(&host_key(number)));
    let changed = DisconnectReason::HostKeyChanged { old: old.clone(), new: new.clone() };
    // A terminal.
    let s = RawSsh::start(vec![]).await;
    let ui = TestUi::trusting();
    let conn = connect(params(s.port, password(PASSWORD)), known_both(&s), ui.clone()).await.unwrap();
    conn.input(b"exit".to_vec()); // an exit status does not take the place of the warning
    conn.input(b"before".to_vec());
    wait_for(&ui, |o| contains(o, b"before")).await;
    s.rekey(2);
    assert_eq!(wait_closed(&ui).await, changed);
    assert_eq!(*ui.host_key_asked.lock().unwrap(), 0);
    assert_eq!(*ui.accepted.lock().unwrap(), std::slice::from_ref(&old));

    // A file tab: it looks once the connection is closed.
    let s = RawSsh::start(vec![]).await;
    let est = establish(&params(s.port, password(PASSWORD)), known_both(&s), TestUi::trusting()).await.unwrap();
    s.rekey(2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !est.handle.is_closed() {
        assert!(tokio::time::Instant::now() < deadline, "still open");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(est.ended.take(), Some(changed));

    // During the login, as soon as the first key exchange is over.
    let s = RawSsh::start(vec![]).await;
    s.rekey(2);
    let err = connect(params(s.port, password(PASSWORD)), known_both(&s), TestUi::trusting()).await.unwrap_err();
    assert_eq!(err, SshError::HostKeyChanged { old, new, changed_by: None });
}
