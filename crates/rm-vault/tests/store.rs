use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rm_vault::lockfile::{self, LockHolder};
use rm_vault::*;

fn kdf() -> KdfParams {
    KdfParams::MIN
}

fn session(name: &str) -> Session {
    Session {
        id: Uuid::new_v4(),
        folder: None,
        name: name.into(),
        protocol: Protocol::Ssh,
        host: format!("{name}.example"),
        port: 22,
        username: None,
        auth: Auth::Password { password: Secret::new("pw".into()) },
        favorite: false,
        notes: String::new(),
        options: SessionOptions::default(),
        modified_ms: now_ms(),
    }
}

fn vault_path(dir: &Path) -> PathBuf {
    dir.join("test.rmvault")
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn create_then_open() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    let back = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(back.data.sessions.len(), 1);
    assert_eq!(back.path(), p.as_path());
}

#[test]
fn create_refuses_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    fs::write(&p, b"something").unwrap();
    assert!(UnlockedVault::create(&p, "pw", kdf()).is_err());
    assert_eq!(fs::read(&p).unwrap(), b"something");
}

#[test]
fn wrong_password_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    assert!(matches!(UnlockedVault::open(&p, "nope"), Err(VaultError::WrongPasswordOrCorrupt)));
}

#[test]
fn second_save_writes_bak_with_previous_revision() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    v.data.sessions.push(session("b"));
    v.save().unwrap();
    let bak = UnlockedVault::open(&dir.path().join("test.rmvault.bak"), "pw").unwrap();
    assert_eq!(bak.data.sessions.len(), 1);
    assert_eq!(UnlockedVault::open(&p, "pw").unwrap().data.sessions.len(), 2);
}

#[test]
fn concurrent_edit_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut a = UnlockedVault::open(&p, "pw").unwrap();
    let mut b = UnlockedVault::open(&p, "pw").unwrap();
    a.data.sessions.push(session("from-a"));
    a.save().unwrap();
    b.data.sessions.push(session("from-b"));
    assert!(matches!(b.save(), Err(VaultError::Conflict)));
    let now = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(now.data.sessions.len(), 1);
    assert_eq!(now.data.sessions[0].name, "from-a");
}

#[test]
fn reload_picks_up_other_writers_changes() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut a = UnlockedVault::open(&p, "pw").unwrap();
    let b = UnlockedVault::open(&p, "pw").unwrap();
    a.data.sessions.push(session("from-a"));
    a.save().unwrap();
    let mut b = b.reload("pw").unwrap();
    assert_eq!(b.data.sessions.len(), 1);
    b.data.sessions.push(session("from-b"));
    b.save().unwrap();
}

#[test]
fn change_password_rotates_main_and_bak() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    v.save().unwrap(); // make sure a .bak with the old key exists
    v.change_password("neu", kdf()).unwrap();
    let bak = dir.path().join("test.rmvault.bak");
    assert!(UnlockedVault::open(&p, "alt").is_err());
    assert!(UnlockedVault::open(&bak, "alt").is_err());
    assert_eq!(UnlockedVault::open(&p, "neu").unwrap().data.sessions.len(), 1);
    assert_eq!(UnlockedVault::open(&bak, "neu").unwrap().data.sessions.len(), 1);
    // and the in-memory vault keeps working with the new key
    v.data.sessions.push(session("b"));
    v.save().unwrap();
    assert_eq!(UnlockedVault::open(&p, "neu").unwrap().data.sessions.len(), 2);
}

// Windows-Semantik: das Read-only-Attribut verhindert dort das Ersetzen per Rename; unter Unix zaehlt nur das Verzeichnis-Schreibrecht.
#[cfg(windows)]
#[test]
fn save_failure_keeps_original() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let original = fs::read(&p).unwrap();
    let mut perm = fs::metadata(&p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&p, perm.clone()).unwrap();

    v.data.sessions.push(session("a"));
    let res = v.save();

    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&p, perm).unwrap();
    assert!(matches!(res, Err(VaultError::Io(_))), "{res:?}");
    assert_eq!(fs::read(&p).unwrap(), original);
    assert!(!files_in(dir.path()).iter().any(|f| f.contains(".tmp-")), "{:?}", files_in(dir.path()));
}

/// Stellt die Schreibrechte eines Verzeichnisses auch bei fehlgeschlagener Assertion wieder her.
#[cfg(unix)]
struct DirPerm(PathBuf);
#[cfg(unix)]
impl Drop for DirPerm {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

// Unix-Gegenstueck: Das Speichern scheitert, weil das Verzeichnis nicht beschreibbar ist (0o555).
#[cfg(unix)]
#[test]
fn save_failure_keeps_original_unix() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let original = fs::read(&p).unwrap();
    let _guard = DirPerm(dir.path().to_path_buf());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(dir.path().join("probe"), b"x").is_ok() {
        eprintln!("skipping: directory permissions are not enforced (running as root?)");
        return;
    }

    v.data.sessions.push(session("a"));
    let res = v.save();

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(res, Err(VaultError::Io(_))), "{res:?}");
    assert_eq!(fs::read(&p).unwrap(), original);
    assert!(!files_in(dir.path()).iter().any(|f| f.contains(".tmp-")), "{:?}", files_in(dir.path()));
}

#[test]
fn change_password_with_readonly_bak_never_leaves_old_password_usable() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    v.save().unwrap();
    let bak = dir.path().join("test.rmvault.bak");
    let mut perm = fs::metadata(&bak).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&bak, perm).unwrap();

    let res = v.change_password("neu", kdf());

    if let Ok(m) = fs::metadata(&bak) {
        let mut perm = m.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        fs::set_permissions(&bak, perm).unwrap();
    }
    match res {
        // .bak was re-encrypted or removed
        Ok(()) => assert!(UnlockedVault::open(&bak, "alt").is_err()),
        Err(VaultError::BackupNotRotated) => {}
        other => panic!("{other:?}"),
    }
    assert!(UnlockedVault::open(&p, "neu").is_ok());
}

/// OneDrive/AV holding the `.bak` open: neither rewrite nor delete is possible.
#[cfg(windows)]
#[test]
fn change_password_with_locked_bak_keeps_memory_consistent() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    v.save().unwrap();
    let bak = dir.path().join("test.rmvault.bak");
    let holder = fs::OpenOptions::new().read(true).share_mode(0).open(&bak).unwrap();

    let res = v.change_password("neu", kdf());
    drop(holder);

    assert!(matches!(res, Err(VaultError::BackupNotRotated)), "{res:?}");
    // main file already uses the new password ...
    assert!(UnlockedVault::open(&p, "neu").is_ok());
    // ... and the in-memory vault knows it: no false conflict, copies use the new key
    v.data.sessions.push(session("b"));
    v.save().unwrap();
    let copy = dir.path().join("copy.rmvault");
    v.save_as_copy(&copy).unwrap();
    assert!(UnlockedVault::open(&copy, "neu").is_ok());
}

#[test]
fn save_after_file_deleted_reports_missing_and_copy_works() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    fs::remove_file(&p).unwrap();
    assert!(matches!(v.save(), Err(VaultError::Missing)));
    let copy = dir.path().join("copy.rmvault");
    v.save_as_copy(&copy).unwrap();
    assert_eq!(UnlockedVault::open(&copy, "pw").unwrap().data.sessions.len(), 1);
}

#[test]
fn save_as_copy_refuses_existing_target() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    assert!(v.save_as_copy(&p).is_err());
}

#[test]
fn stale_lock_and_tmp_do_not_block_open() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    fs::write(lockfile::lock_path(&p), "X\n1\n").unwrap();
    let tmp = dir.path().join("test.rmvault.tmp-deadbeef");
    fs::write(&tmp, b"garbage").unwrap();
    let f = fs::File::options().write(true).open(&tmp).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(2 * 3600)).unwrap();
    drop(f);

    UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(lockfile::read(&p), Some(LockHolder { host: "X".into(), pid: 1 }));
    assert!(!tmp.exists());
}

#[test]
fn lockfile_write_read_remove() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    assert_eq!(lockfile::read(&p), None);
    lockfile::write(&p).unwrap();
    let h = lockfile::read(&p).unwrap();
    assert_eq!(h.pid, std::process::id());
    assert!(!h.host.is_empty());
    lockfile::remove(&p);
    assert_eq!(lockfile::read(&p), None);
}

#[test]
fn roundtrip_2000_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    for i in 0..2000 {
        v.data.sessions.push(session(&format!("s{i}")));
    }
    v.save().unwrap();
    let back = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(back.data.sessions.len(), 2000);
    assert_eq!(back.data.sessions[1999].name, "s1999");
}

#[test]
fn export_backup_opens_with_same_password() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    v.save().unwrap();
    let dest = dir.path().join("backup.rmvault");
    v.export_backup(&dest).unwrap();
    assert_eq!(UnlockedVault::open(&dest, "pw").unwrap().data.sessions.len(), 1);
}

fn credential(name: &str, pw: &str) -> Credential {
    Credential {
        id: Uuid::new_v4(),
        name: name.into(),
        username: "admin".into(),
        password: Secret::new(pw.into()),
        notes: String::new(),
        modified_ms: 0,
    }
}

fn version_byte(p: &Path) -> u16 {
    let b = fs::read(p).unwrap();
    u16::from_le_bytes([b[8], b[9]])
}

#[test]
fn credentials_switch_the_file_to_v2_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    assert_eq!(version_byte(&p), 1);
    v.data.credentials.push(credential("Domain-Admin", "geheim"));
    v.save().unwrap();
    assert_eq!(version_byte(&p), 2);
    let mut again = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(again.data.credentials[0].name, "Domain-Admin");
    again.data.credentials.clear();
    again.save().unwrap();
    assert_eq!(version_byte(&p), 1);
    assert!(UnlockedVault::open(&p, "pw").unwrap().data.credentials.is_empty());
}

#[test]
fn a_session_referring_to_a_credential_also_needs_v2() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut s = session("web");
    s.auth = Auth::Credential { id: Uuid::new_v4() };
    v.data.sessions.push(s);
    v.save().unwrap();
    assert_eq!(version_byte(&p), 2);
    let back = UnlockedVault::open(&p, "pw").unwrap();
    assert!(matches!(back.data.sessions[0].auth, Auth::Credential { .. }));
}

#[test]
fn change_password_keeps_both_versions_openable() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    v.change_password("neu", kdf()).unwrap();
    assert_eq!(version_byte(&p), 2);
    v.data.credentials.clear();
    v.save().unwrap();
    assert_eq!(version_byte(&p), 1);
    assert!(UnlockedVault::open(&p, "neu").is_ok());
    assert!(UnlockedVault::open(&p, "alt").is_err());
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    assert_eq!(version_byte(&p), 2);
    assert!(UnlockedVault::open(&p, "neu").is_ok());
    assert!(UnlockedVault::open(&p, "alt").is_err());
}

#[test]
fn tampered_version_byte_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    let mut b = fs::read(&p).unwrap();
    b[8] = 1;
    fs::write(&p, &b).unwrap();
    assert!(UnlockedVault::open(&p, "pw").is_err(), "downgraded header must not open");
}

#[test]
fn recovery_copy_shares_key_across_version_switches() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let copy = dir.path().join("copy.rmvault");
    v.save_as_copy(&copy).unwrap();
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    let reopened = UnlockedVault::open(&p, "pw").unwrap();
    assert!(reopened.shares_key_with(&copy));
}
