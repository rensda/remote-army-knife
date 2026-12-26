//! Spec 14: no secret reaches the disk in clear text. A full round (create a vault, store
//! a session password, connect over SSH with it, trust the host key, lock, save settings)
//! runs in a temp folder; afterwards no file in the data folder, the vault folder or the
//! new files in the temp folder may contain either canary, in UTF-8 or UTF-16LE.
//!
//! The temp folder is private to this test binary ([`private_temp`]): other programs' files
//! in the real %TEMP% (e.g. logs that quote the canary text) cannot fool the scan, while
//! everything RAK itself puts into its temp folder is still scanned.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use remote_manager_lib::dto::{AuthInput, AuthKind, CredentialInput, CredentialSaveResult, SessionInput, SessionOptionsDto};
use remote_manager_lib::service::VaultService;
use remote_manager_lib::ssh::client::{
    connect, CredentialReply, CredentialRequest, DisconnectReason, HostKeyQuestion, SshError, SshUi,
};
use remote_manager_lib::terminal_log::{LocalTime, LogLine, LogTarget, TerminalLogs};
use rm_vault::{KdfParams, Protocol};
use support::*;

const MASTER: &str = "Kanarienvogel-M4ster!";
const SESSION_PW: &str = "Kanarienvogel-Sitzung!";

#[derive(Default)]
struct Ui {
    output: std::sync::Mutex<Vec<u8>>,
}

#[async_trait::async_trait]
impl SshUi for Ui {
    async fn host_key(&self, _q: HostKeyQuestion) -> Result<(), SshError> {
        Ok(())
    }
    async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
        None
    }
    fn output(&self, utf8: Vec<u8>) {
        self.output.lock().unwrap().extend_from_slice(&utf8);
    }
    fn closed(&self, _reason: DisconnectReason) {}
    fn host_key_trusted(&self, _host: &str, _port: u16, _algorithm: &str, _fingerprint: &str) -> Result<(), SshError> {
        Ok(())
    }
    fn password_to_save(&self, _password: zeroize::Zeroizing<String>) {}
}

/// Points the temp folder of this process (`TEMP`/`TMP`, `TMPDIR` on Unix) at a fresh private
/// folder, once, before anything in RAK or `tempfile` asks for it. Every test calls this
/// first. Returns the folder.
fn private_temp() -> &'static Path {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("rak-secrets-{}", std::process::id()));
        for var in ["TEMP", "TMP", "TMPDIR"] {
            std::env::set_var(var, &dir);
        }
        assert_eq!(std::env::temp_dir(), dir, "the temp folder is private to this test");
        dir
    });
    std::fs::create_dir_all(dir).unwrap();
    dir
}

/// Held by every test for its whole run. When the last running test ends, also by a panic,
/// the private temp folder is removed: a failing test must not leave `rak-secrets-<pid>`
/// (possibly with a canary in it) behind. The next test to start creates it again.
struct TempGuard;

static RUNNING: std::sync::Mutex<usize> = std::sync::Mutex::new(0);

impl TempGuard {
    fn enter() -> TempGuard {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        *running += 1;
        private_temp();
        TempGuard
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        *running -= 1;
        if *running == 0 {
            let _ = std::fs::remove_dir_all(private_temp());
        }
    }
}

fn files_below(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => files_below(&p, out),
            Ok(t) if t.is_file() => out.push(p),
            _ => {}
        }
    }
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file in `roots` (recursively) and every file in the temp folder changed since
/// `since`, that contains a canary.
fn leaks(roots: &[&Path], since: SystemTime, canaries: &[&str]) -> Vec<String> {
    let mut files = Vec::new();
    for r in roots {
        files_below(r, &mut files);
    }
    if let Ok(entries) = std::fs::read_dir(private_temp()) {
        for e in entries.flatten() {
            let fresh = e.metadata().and_then(|m| m.modified()).map(|t| t >= since).unwrap_or(false);
            match e.file_type() {
                Ok(t) if fresh && t.is_file() => files.push(e.path()),
                Ok(t) if fresh && t.is_dir() => files_below(&e.path(), &mut files),
                _ => {}
            }
        }
    }
    files.sort();
    files.dedup();
    let needles: Vec<Vec<u8>> = canaries.iter().flat_map(|c| [c.as_bytes().to_vec(), utf16(c)]).collect();
    let mut found = Vec::new();
    for f in files {
        let Ok(bytes) = std::fs::read(&f) else { continue };
        if needles.iter().any(|n| contains(&bytes, n)) {
            found.push(f.display().to_string());
        }
    }
    found
}

fn canary_session(port: u16) -> SessionInput {
    SessionInput {
        id: None,
        folder_id: None,
        name: "canary".into(),
        protocol: Protocol::Ssh,
        host: "127.0.0.1".into(),
        port,
        username: Some(USER.into()),
        favorite: false,
        notes: String::new(),
        auth: AuthInput {
            kind: AuthKind::Password,
            password: Some(SESSION_PW.into()),
            private_key: None,
            passphrase: None,
            credential_id: None,
        },
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_reaches_the_disk() {
    let _guard = TempGuard::enter();
    let since = SystemTime::now() - Duration::from_secs(1);
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let vault_dir = dir.path().join("vaults");
    let log_dir = dir.path().join("logs");
    std::fs::create_dir_all(&vault_dir).unwrap();

    let server = start(ServerOptions { password: SESSION_PW, ..Default::default() }).await;

    let mut svc = VaultService::new(data_dir.clone(), Some(KdfParams::MIN));
    svc.vault_create(&vault_dir.join("main.rmvault"), MASTER).unwrap();
    // The password lives in a central entry; the session refers to it (plan 8).
    let cred = match svc
        .credential_save(CredentialInput {
            id: None,
            name: "canary-entry".into(),
            username: USER.into(),
            password: Some(SESSION_PW.into()),
            notes: String::new(),
            allow_duplicate: false,
            base_modified_ms: None,
            overwrite: false,
        })
        .unwrap()
    {
        CredentialSaveResult::Saved { id } => id,
        other => panic!("{other:?}"),
    };
    let mut via_entry = canary_session(server.port);
    via_entry.auth =
        AuthInput { kind: AuthKind::Credential, password: None, private_key: None, passphrase: None, credential_id: Some(cred) };
    let id = svc.session_save(via_entry).unwrap();

    // Connect with the stored password (resolved from the entry, as the app does), with a
    // recording running, to a server that echoes what is typed.
    let params = svc.connect_params(&id, 80, 24, false).unwrap();
    let logs = TerminalLogs::default();
    let at = LocalTime { year: 2026, month: 11, day: 29, hour: 12, minute: 0, second: 0 };
    let target = LogTarget {
        session_id: Some(id.clone()),
        session_name: Some("canary".into()),
        protocol: "ssh".into(),
        host: "127.0.0.1".into(),
        port: server.port,
        user: Some(USER.into()),
        window: "main".into(),
    };
    logs.start("t1", &target, &log_dir, svc.session_log_secrets(&id).unwrap(), at, "test").unwrap();
    let ui = Arc::new(Ui::default());
    let conn = connect(params, vec![], ui.clone()).await.expect("login with the stored password");
    // The user sends the stored password into the session (like Telnet "send password");
    // the server echoes it back onto the screen.
    conn.input(format!("echo hello {SESSION_PW}\r").into_bytes());
    for _ in 0..100 {
        if contains(&ui.output.lock().unwrap(), b"hello") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let screen = String::from_utf8_lossy(&ui.output.lock().unwrap()).into_owned();
    assert!(screen.contains(SESSION_PW), "the server echoed the password onto the screen");
    // What the UI would send as screen lines.
    let lines: Vec<LogLine> = screen.split('\n').map(|l| l.trim_end_matches('\r').into()).collect();
    logs.write("t1", &lines).unwrap();
    logs.stop("t1", "disconnected", at);
    svc.known_host_trust("127.0.0.1", server.port, "ssh-ed25519", "SHA256:canary-test").unwrap();
    conn.close();

    // Someone else changes the same session meanwhile: our change of it is a merge
    // conflict, and the lock keeps it in an (encrypted) recovery copy in the data folder.
    let vault_file = vault_dir.join("main.rmvault");
    let mut other = rm_vault::UnlockedVault::open(&vault_file, MASTER).unwrap();
    other.data.sessions[0].name = "canary-elsewhere".into();
    other.save().unwrap();
    drop(other);
    let mut again = canary_session(server.port);
    again.id = Some(id.clone());
    again.name = "canary-2".into();
    assert_eq!(svc.session_save(again).unwrap_err().code, "vault.merge_conflict");

    // Lock, then save settings (written after locking, as on app exit).
    svc.vault_lock();
    let settings = svc.settings_get();
    svc.settings_set(settings).unwrap();
    drop(svc);

    let found = leaks(&[&data_dir, &vault_dir, &log_dir], since, &[MASTER, SESSION_PW]);
    assert!(found.is_empty(), "canary found in: {found:?}");
    // the test really wrote something there
    assert!(vault_dir.join("main.rmvault").is_file());
    assert!(data_dir.join("settings.json").is_file());
    assert_eq!(std::fs::read_dir(&log_dir).unwrap().count(), 1, "a recording was written");
    assert_eq!(std::fs::read_dir(data_dir.join("recovery")).unwrap().count(), 1, "recovery copy written");
}

/// Plan 9: two services (two PCs, each with its own data folder) share one team vault. A
/// merge conflict arises and is resolved, a favorite and a font size are set (personal,
/// local settings). Neither the vault folder (with `.lock`, `.writing`, `.bak`), nor either
/// data folder, nor %TEMP% may contain a secret in clear text.
#[test]
fn team_vault_round_leaves_no_secret_on_the_disk() {
    use remote_manager_lib::dto::PickDto;
    use rm_vault::{RecordKind, Side};

    let _guard = TempGuard::enter();
    let since = SystemTime::now() - Duration::from_secs(1);
    let dir = tempfile::tempdir().unwrap();
    let data_a = dir.path().join("data-a");
    let data_b = dir.path().join("data-b");
    let vault_dir = dir.path().join("share");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let vault_file = vault_dir.join("team.rmvault");

    let mut a = VaultService::new(data_a.clone(), Some(KdfParams::MIN));
    a.vault_create(&vault_file, MASTER).unwrap();
    let id = a.session_save(canary_session(22)).unwrap();

    let mut b = VaultService::new(data_b.clone(), Some(KdfParams::MIN));
    b.vault_open(&vault_file, MASTER).unwrap();

    // A saves first; B changes the same session from its older state: merge conflict.
    let mut change_a = canary_session(22);
    change_a.id = Some(id.clone());
    change_a.name = "canary-a".into();
    a.session_save(change_a).unwrap();
    let mut change_b = canary_session(22);
    change_b.id = Some(id.clone());
    change_b.name = "canary-b".into();
    assert_eq!(b.session_save(change_b).unwrap_err().code, "vault.merge_conflict");
    let conflicts = b.vault_conflicts();
    assert_eq!(conflicts.len(), 1);
    b.vault_resolve(vec![PickDto { kind: RecordKind::Session, key: conflicts[0].key.clone(), side: Side::Mine }]).unwrap();

    // Personal values go to the local settings only.
    b.session_set_favorite(&id, true).unwrap();
    b.session_set_font_size(&id, 18).unwrap();

    // While both are open: lock file and write-lock traces are on the share, no secret in them.
    let mut names: Vec<String> =
        std::fs::read_dir(&vault_dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert!(names.iter().any(|n| n == "team.rmvault.lock"), "lock file present: {names:?}");
    let found = leaks(&[&data_a, &data_b, &vault_dir], since, &[MASTER, SESSION_PW]);
    assert!(found.is_empty(), "canary found while open in: {found:?}");

    a.vault_lock();
    b.vault_lock();
    let settings = b.settings_get();
    b.settings_set(settings).unwrap();
    drop((a, b));

    let found = leaks(&[&data_a, &data_b, &vault_dir], since, &[MASTER, SESSION_PW]);
    assert!(found.is_empty(), "canary found in: {found:?}");
    // the test really wrote the personal values, and the vault is on the share
    assert!(vault_file.is_file());
    let settings_b = std::fs::read_to_string(data_b.join("settings.json")).unwrap();
    assert!(settings_b.contains("personal"), "personal values in the local settings: {settings_b}");
    assert!(!settings_b.contains(MASTER) && !settings_b.contains(SESSION_PW));
}

/// The scan itself works: a file with the canary is reported.
#[test]
fn scan_finds_a_planted_canary() {
    let _guard = TempGuard::enter();
    let since = SystemTime::now() - Duration::from_secs(1);
    let dir = tempfile::tempdir().unwrap();
    // its own canary: tests run in parallel and the other one also scans %TEMP%
    const PLANTED: &str = "Kanarienvogel-gepflanzt!";
    std::fs::write(dir.path().join("utf16.txt"), utf16(PLANTED)).unwrap();
    let found = leaks(&[dir.path()], since, &[PLANTED]);
    assert_eq!(found.len(), 1, "{found:?}");
}

/// A leak planted in the temp folder (where RAK writes its temp files) is found, in a file
/// and in a sub folder.
#[test]
fn scan_covers_the_private_temp_folder() {
    let _guard = TempGuard::enter();
    let since = SystemTime::now() - Duration::from_secs(1);
    let tmp = private_temp();
    const PLANTED: &str = "Kanarienvogel-im-Temp!";
    let leak = tmp.join("rak-leak.tmp");
    std::fs::write(&leak, PLANTED).unwrap();
    let nested = tmp.join("rak-leak-dir");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("inner.tmp"), utf16(PLANTED)).unwrap();
    let found = leaks(&[], since, &[PLANTED]);
    std::fs::remove_file(&leak).unwrap();
    std::fs::remove_dir_all(&nested).unwrap();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(leaks(&[], since, &[PLANTED]).is_empty());
}

/// Plan 10: what the hardening keeps on this PC (high-water marks, confirmed targets) lives
/// in the local settings and holds no secret; a rollback answer, a restore pick held in
/// memory and dropped by the lock leave no backup copy and no clear text behind.
#[test]
fn hardening_state_leaves_no_secret_on_the_disk() {
    let _guard = TempGuard::enter();
    let since = SystemTime::now() - Duration::from_secs(1);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let vault_dir = dir.path().join("share");
    let backups = dir.path().join("backups");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::create_dir_all(&backups).unwrap();
    let vault_file = vault_dir.join("team.rmvault");
    let listing = |roots: &[&Path]| {
        let mut files = Vec::new();
        for r in roots {
            files_below(r, &mut files);
        }
        files.sort();
        files.retain(|f| f.extension().is_none_or(|e| e != "lock")); // the lock file comes and goes
        files
    };

    let mut svc = VaultService::new(data.clone(), Some(KdfParams::MIN));
    svc.vault_create(&vault_file, MASTER).unwrap();
    let older = std::fs::read(&vault_file).unwrap();
    // An own save confirms the target of the stored password (M5) and raises the mark (H1).
    let id = svc.session_save(canary_session(22)).unwrap();
    let newer = std::fs::read(&vault_file).unwrap();
    let backup = backups.join("sicherung.rmvault");
    svc.vault_export(&backup).unwrap();
    assert!(svc.connect_params(&id, 80, 24, false).is_ok(), "the target is confirmed");

    // The file is put back to an older state: refused from its header, no password tried.
    svc.vault_lock();
    std::fs::write(&vault_file, &older).unwrap();
    assert_eq!(svc.vault_open(&vault_file, MASTER).unwrap_err().code, "vault.rolled_back");
    std::fs::write(&vault_file, &newer).unwrap();
    svc.vault_open(&vault_file, MASTER).unwrap();

    // The settings now hold a mark and a confirmed target, and no secret.
    let settings_file = data.join("settings.json");
    let settings = std::fs::read_to_string(&settings_file).unwrap();
    assert!(settings.contains("\"marks\"") && settings.contains("\"revision\""), "a mark is kept: {settings}");
    assert!(settings.contains("\"binding\"") && settings.contains("127.0.0.1"), "a confirmed target is kept: {settings}");
    assert!(!settings.contains(MASTER) && !settings.contains(SESSION_PW), "no secret in the settings");

    // A restore pick is held in memory; the lock drops it. Nothing new on the disk by that.
    let before = listing(&[dir.path()]);
    let info = svc.vault_restore_pick(&backup, MASTER).unwrap();
    assert_eq!(info.sessions, 1);
    assert_eq!(listing(&[dir.path()]), before, "picking writes no copy");
    svc.vault_lock();
    assert_eq!(listing(&[dir.path()]), before, "locking leaves no copy of the pick");
    svc.vault_open(&vault_file, MASTER).unwrap();
    assert_eq!(svc.vault_restore_confirm().unwrap_err().code, "input.invalid", "the pick is gone");

    svc.vault_lock();
    let s = svc.settings_get();
    svc.settings_set(s).unwrap();
    drop(svc);
    let settings = std::fs::read_to_string(&settings_file).unwrap();
    assert!(settings.contains("\"marks\"") && !settings.contains(MASTER) && !settings.contains(SESSION_PW));
    let found = leaks(&[&data, &vault_dir], since, &[MASTER, SESSION_PW]);
    assert!(found.is_empty(), "canary found in: {found:?}");
}
