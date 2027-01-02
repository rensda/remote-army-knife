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
        modified_by: None,
    }
}

fn vault_path(dir: &Path) -> PathBuf {
    dir.join("test.rmvault")
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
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
fn create_with_a_vault_id_is_a_team_vault_from_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let id = Uuid::new_v4();
    let v = UnlockedVault::create_with(&p, "pw", kdf(), VaultData { vault_id: Some(id), ..VaultData::default() }).unwrap();
    assert_eq!(v.data.vault_id, Some(id));
    let b = fs::read(&p).unwrap();
    assert_eq!(u16::from_le_bytes([b[8], b[9]]), 4, "format version 4");
    assert_eq!(files_in(dir.path()), ["test.rmvault"], "written once, no .bak");
    assert_eq!(UnlockedVault::open(&p, "pw").unwrap().data.vault_id, Some(id));
}

#[test]
fn base_is_the_state_last_read_or_written() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.data.sessions.push(session("a"));
    assert!(v.base().sessions.is_empty(), "an unsaved change is not in the base");
    v.save().unwrap();
    assert_eq!(v.base().sessions.len(), 1);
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

/// Every write puts a new file in the vault's place: it keeps what the user set, and the `.bak`
/// holds the same secrets.
#[cfg(unix)]
#[test]
fn the_vault_and_its_bak_keep_the_permissions_of_the_vault() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let bak = dir.path().join("test.rmvault.bak");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    for set in [0o600, 0o660, 0o644] {
        fs::set_permissions(&p, fs::Permissions::from_mode(set)).unwrap();
        v.data.sessions.push(session("a"));
        v.save().unwrap();
        assert_eq!((mode(&p), mode(&bak)), (set, set), "save, {set:o}");
        v.change_password("neu", kdf()).unwrap();
        assert_eq!((mode(&p), mode(&bak)), (set, set), "new password, {set:o}");
        UnlockedVault::rekey_file(&bak, "neu", "alt", kdf()).unwrap();
        assert_eq!(mode(&bak), set, "copy, {set:o}");
    }
    let recovery = dir.path().join("recovery.rmvault");
    v.save_recovery_copy(&recovery).unwrap();
    assert_eq!(mode(&recovery), 0o600);
    UnlockedVault::open(&recovery, "neu").unwrap();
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
    assert_eq!(lockfile::read(&p), Some(LockHolder { host: "X".into(), pid: 1, at: None }));
    assert!(!tmp.exists());
}

/// Only beside a vault: a link in the vault's place may lead to any file of this PC.
#[cfg(unix)]
#[test]
fn old_tmp_files_beside_a_file_that_is_no_vault_stay() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("report.txt");
    fs::write(&report, b"my report").unwrap();
    let draft = dir.path().join("report.txt.tmp-draft");
    fs::write(&draft, b"my draft").unwrap();
    let f = fs::File::options().write(true).open(&draft).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(2 * 3600)).unwrap();
    drop(f);
    let link = vault_path(dir.path());
    std::os::unix::fs::symlink(&report, &link).unwrap();

    assert!(UnlockedVault::open(&link, "pw").is_err());
    assert!(draft.exists());
}

#[test]
fn lockfile_write_read_remove() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    assert_eq!(lockfile::read(&p), None);
    lockfile::write(&p, "PC-01").unwrap();
    let h = lockfile::read(&p).unwrap();
    assert_eq!(h.pid, std::process::id());
    assert_eq!(h.host, "PC-01");
    lockfile::remove(&p, "PC-02");
    assert!(lockfile::read(&p).is_some(), "another computer's lock stays");
    lockfile::remove(&p, "PC-01");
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
        modified_by: None,
    }
}

fn version_byte(p: &Path) -> u16 {
    let b = fs::read(p).unwrap();
    u16::from_le_bytes([b[8], b[9]])
}

#[test]
fn credentials_come_and_go_at_format_4() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    assert_eq!(version_byte(&p), 4);
    v.data.credentials.push(credential("Domain-Admin", "geheim"));
    v.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    let mut again = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(again.data.credentials[0].name, "Domain-Admin");
    again.data.credentials.clear();
    again.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    assert!(UnlockedVault::open(&p, "pw").unwrap().data.credentials.is_empty());
}

#[test]
fn a_session_referring_to_a_credential_is_written_at_format_4() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut s = session("web");
    s.auth = Auth::Credential { id: Uuid::new_v4() };
    v.data.sessions.push(s);
    v.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    let back = UnlockedVault::open(&p, "pw").unwrap();
    assert!(matches!(back.data.sessions[0].auth, Auth::Credential { .. }));
}

#[test]
fn change_password_keeps_the_vault_openable() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "alt", kdf()).unwrap();
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    v.change_password("neu", kdf()).unwrap();
    assert_eq!(version_byte(&p), 4);
    v.data.credentials.clear();
    v.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    assert!(UnlockedVault::open(&p, "neu").is_ok());
    assert!(UnlockedVault::open(&p, "alt").is_err());
    v.data.credentials.push(credential("x", "y"));
    v.save().unwrap();
    assert_eq!(version_byte(&p), 4);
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

// ----- shared team vault: write lock, merging save, refresh ----------------------------

/// A team vault (`vault_id` set, format version 4) with the sessions S1 and S2, written
/// by `setup@pc0`.
fn team_vault(dir: &Path) -> (PathBuf, Uuid, Uuid) {
    let p = vault_path(dir);
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    v.set_writer("setup@pc0".into());
    v.data.vault_id = Some(Uuid::new_v4());
    let (s1, s2) = (session("s1"), session("s2"));
    let ids = (s1.id, s2.id);
    v.data.sessions.extend([s1, s2]);
    v.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    (p, ids.0, ids.1)
}

fn opened_by(p: &Path, who: &str) -> UnlockedVault {
    let mut v = UnlockedVault::open(p, "pw").unwrap();
    v.set_writer(who.into());
    v
}

fn find(data: &VaultData, id: Uuid) -> &Session {
    data.sessions.iter().find(|s| s.id == id).unwrap()
}

fn find_mut(v: &mut UnlockedVault, id: Uuid) -> &mut Session {
    v.data.sessions.iter_mut().find(|s| s.id == id).unwrap()
}

fn on_disk(p: &Path, password: &str) -> VaultData {
    UnlockedVault::open(p, password).unwrap().data
}

#[test]
fn two_writers_on_different_sessions_both_survive() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).host = "from-a.example".into();
    find_mut(&mut b, s2).host = "from-b.example".into();

    assert_eq!(a.save().unwrap(), SaveOutcome::default(), "nothing to merge for the first writer");
    let out = b.save().unwrap();

    assert_eq!(out.merged_from.as_deref(), Some("a@pc1"));
    assert!(out.restored.is_empty());
    let d = on_disk(&p, "pw");
    assert_eq!(find(&d, s1).host, "from-a.example");
    assert_eq!(find(&d, s2).host, "from-b.example");
    assert_eq!(find(&b.data, s1).host, "from-a.example", "B's memory holds the merged state");
    assert!(!writelock::writing_path(&p).exists(), "the write lock is released");
}

#[test]
fn same_session_changed_twice_is_a_merge_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    find_mut(&mut b, s1).name = "from-b".into();
    a.save().unwrap();

    let conflicts = match b.save() {
        Err(VaultError::MergeConflict(c)) => c,
        other => panic!("{other:?}"),
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!((conflicts[0].kind, conflicts[0].key.as_str()), (RecordKind::Session, s1.to_string().as_str()));
    assert_eq!(conflicts[0].theirs_by.as_deref(), Some("a@pc1"));
    assert_eq!(find(&b.data, s1).name, "from-b", "B's own change stays in memory");
    assert_eq!(find(&on_disk(&p, "pw"), s1).name, "from-a", "nothing written");

    let picks = Picks::from([((RecordKind::Session, s1.to_string()), Side::Theirs)]);
    b.save_with(&picks).unwrap();
    assert_eq!(find(&on_disk(&p, "pw"), s1).name, "from-a");
    assert_eq!(find(&b.data, s1).name, "from-a");
}

#[test]
fn conflict_with_a_deletion_names_the_last_writer() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    a.data.sessions.retain(|s| s.id != s1);
    a.save().unwrap();
    find_mut(&mut b, s1).name = "kept".into();

    match b.save() {
        Err(VaultError::MergeConflict(c)) => {
            assert_eq!((c[0].mine, c[0].theirs), (ChangeKind::Modified, ChangeKind::Deleted));
            assert_eq!(c[0].theirs_by.as_deref(), Some("a@pc1"), "taken from the file's last writer");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn legacy_vault_without_id_still_reports_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    a.data.sessions.push(session("from-a"));
    a.save().unwrap();
    b.data.sessions.push(session("from-b"));

    assert!(matches!(b.save(), Err(VaultError::Conflict)));
    let d = on_disk(&p, "pw");
    assert_eq!(d.sessions.len(), 1);
    assert_eq!(d.sessions[0].name, "from-a");
    assert_eq!(version_byte(&p), 4, "written as format 4");
}

#[test]
fn legacy_change_on_a_file_a_colleague_converted_is_merged() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut setup = UnlockedVault::create(&p, "pw", kdf()).unwrap(); // no `vault_id`: a personal vault, not yet a team vault
    let (s1, s2) = (session("s1"), session("s2"));
    let (id1, id2) = (s1.id, s2.id);
    setup.data.sessions.extend([s1, s2]);
    setup.save().unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut c = opened_by(&p, "c@pc3");
    // Rollout day: A converts the vault (with a change); C, who said "Nein", still has the
    // old vault in memory and changes another session.
    let team_id = Uuid::new_v4();
    a.data.vault_id = Some(team_id);
    find_mut(&mut a, id1).host = "from-a.example".into();
    a.save().unwrap();
    assert_eq!(version_byte(&p), 4);
    find_mut(&mut c, id2).host = "from-c.example".into();

    let out = c.save().unwrap();

    assert_eq!(out.merged_from.as_deref(), Some("a@pc1"));
    assert_eq!(c.data.vault_id, Some(team_id), "C's vault is the team vault now");
    let d = on_disk(&p, "pw");
    assert_eq!(d.vault_id, Some(team_id));
    assert_eq!(find(&d, id1).host, "from-a.example");
    assert_eq!(find(&d, id2).host, "from-c.example");
    assert_eq!(version_byte(&p), 4, "still a team vault");
}

#[test]
fn password_changed_elsewhere_is_reported_for_a_personal_vault_too() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut setup = UnlockedVault::create(&p, "pw", kdf()).unwrap(); // no `vault_id`
    setup.data.sessions.push(session("s1"));
    setup.save().unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    a.change_password("neu", kdf()).unwrap();
    b.data.sessions.push(session("from-b"));

    assert!(matches!(b.save(), Err(VaultError::PasswordChanged)), "not the 1.1 conflict");
    b.reopen("neu").unwrap();
    b.save().unwrap();
    assert!(on_disk(&p, "neu").sessions.iter().any(|s| s.name == "from-b"), "B's change is in");
}

#[test]
fn change_password_records_the_last_writer() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    a.change_password("neu", kdf()).unwrap();
    let w = on_disk(&p, "neu").last_writer.expect("last_writer set");
    assert_eq!(w.who, "a@pc1");
    let audit = on_disk(&p, "neu").audit;
    assert_eq!(audit.last().unwrap().at_ms, w.at_ms, "same time as the audit entry");
}

#[test]
fn password_changed_elsewhere_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).host = "from-a.example".into();
    a.save().unwrap();
    a.change_password("neu", kdf()).unwrap();
    find_mut(&mut b, s2).host = "from-b.example".into();

    assert!(matches!(b.save(), Err(VaultError::PasswordChanged)));
    let (bytes, stamp) = probe(&p);
    assert!(matches!(b.refresh_from(&bytes, stamp), Err(VaultError::PasswordChanged)), "even with a pending change");
    assert!(matches!(b.reopen("pw"), Err(VaultError::WrongPasswordOrCorrupt)));
    assert!(matches!(b.save(), Err(VaultError::PasswordChanged)), "a wrong password changes nothing");

    b.reopen("neu").unwrap();
    assert_eq!(find(&b.data, s1).host, "from-a.example", "the colleague's state is visible");
    b.save().unwrap();
    let d = on_disk(&p, "neu");
    assert_eq!(find(&d, s1).host, "from-a.example");
    assert_eq!(find(&d, s2).host, "from-b.example", "B's change is in");
    assert!(UnlockedVault::open(&p, "pw").is_err());
}

#[test]
fn reopen_with_a_conflicting_change_is_resolved_by_save_with() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    a.save().unwrap();
    a.change_password("neu", kdf()).unwrap();
    find_mut(&mut b, s1).name = "from-b".into();

    match b.reopen("neu") {
        Err(VaultError::MergeConflict(c)) => assert_eq!(c[0].theirs_by.as_deref(), Some("a@pc1")),
        other => panic!("{other:?}"),
    }
    assert_eq!(find(&b.data, s1).name, "from-b");
    let picks = Picks::from([((RecordKind::Session, s1.to_string()), Side::Mine)]);
    b.save_with(&picks).unwrap();
    assert_eq!(find(&on_disk(&p, "neu"), s1).name, "from-b", "written with the new key");
}

/// After a reopen without an own change nothing waits to be saved: the poll goes on taking
/// over what colleagues save.
#[test]
fn refresh_from_goes_on_after_a_reopen_with_the_new_password() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    // Two entries for one host, as another program may write them: a merge keeps one of them.
    let mut a = opened_by(&p, "a@pc1");
    a.data.known_hosts = vec![known_host("sw1.example"), known_host("SW1.example")];
    a.save().unwrap();
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "with-the-old-password".into();
    a.save().unwrap();
    a.change_password("neu", kdf()).unwrap();
    let (bytes, stamp) = probe(&p);
    assert!(matches!(b.refresh_from(&bytes, stamp), Err(VaultError::PasswordChanged)));

    b.reopen("neu").unwrap();
    assert_eq!(find(&b.data, s1).name, "with-the-old-password");
    assert_eq!(b.data, on_disk(&p, "neu"), "the file's state, its last writer included");
    assert!(!b.has_own_change());

    find_mut(&mut a, s2).name = "with-the-new-password".into();
    a.save().unwrap();
    let (bytes, stamp) = probe(&p);
    match b.refresh_from(&bytes, stamp).unwrap() {
        Refreshed::Updated { by: Some(w) } => assert_eq!(w.who, "a@pc1"),
        other => panic!("{other:?}"),
    }
    assert_eq!(find(&b.data, s2).name, "with-the-new-password");
}

/// The own change waiting at the reopen is the same as the colleague's: nothing is left to save.
#[test]
fn reopen_with_the_same_change_as_the_colleague_leaves_no_own_change() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    for v in [&mut a, &mut b] {
        find_mut(v, s1).name = "same".into();
    }
    a.save().unwrap();
    a.change_password("neu", kdf()).unwrap();
    b.reopen("neu").unwrap();
    assert!(!b.has_own_change());

    // A change of its own still waits, and the poll keeps it.
    find_mut(&mut b, s2).name = "own".into();
    a.save().unwrap();
    let (bytes, stamp) = probe(&p);
    assert_eq!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Unchanged);
    assert_eq!(find(&b.data, s2).name, "own");
}

/// What the background poll does: stamp, then read.
fn probe(p: &Path) -> (Vec<u8>, FileStamp) {
    let stamp = file_stamp(p).unwrap();
    (fs::read(p).unwrap(), stamp)
}

fn revision_of(p: &Path) -> u64 {
    u64::from_le_bytes(fs::read(p).unwrap()[127..135].try_into().unwrap())
}

#[test]
fn refresh_from_takes_the_other_writers_state() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "renamed".into();
    a.save().unwrap();
    let (bytes, stamp) = probe(&p);

    match b.refresh_from(&bytes, stamp).unwrap() {
        Refreshed::Updated { by: Some(w) } => assert_eq!(w.who, "a@pc1"),
        other => panic!("{other:?}"),
    }
    assert_eq!(find(&b.data, s1).name, "renamed");
    assert_eq!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Unchanged, "same file again: nothing new");

    // The refreshed state is B's new base: the next save needs no merge.
    find_mut(&mut b, s2).name = "also".into();
    assert_eq!(b.save().unwrap().merged_from, None);
    let d = on_disk(&p, "pw");
    assert_eq!((find(&d, s1).name.as_str(), find(&d, s2).name.as_str()), ("renamed", "also"));
}

#[test]
fn refresh_from_ignores_bytes_older_than_own_save() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    a.save().unwrap();
    // B's poll reads A's file, but B's own save finishes before the refresh is applied.
    let (old, old_stamp) = probe(&p);
    find_mut(&mut b, s2).name = "from-b".into();
    b.save().unwrap();
    let saved_rev = revision_of(&p);

    assert_eq!(b.refresh_from(&old, old_stamp).unwrap(), Refreshed::Unchanged);
    assert_eq!(find(&b.data, s2).name, "from-b", "own change stays");
    assert_eq!(find(&b.data, s1).name, "from-a");
    assert_eq!(b.stamp(), Some(file_stamp(&p).unwrap()), "the older stamp is not taken");
    b.save().unwrap();
    assert_eq!(revision_of(&p), saved_rev + 1, "revision did not go back");

    // Same after an own password change: old-key bytes are no `PasswordChanged`.
    let (old, old_stamp) = probe(&p);
    b.change_password("neu", kdf()).unwrap();
    assert_eq!(b.refresh_from(&old, old_stamp).unwrap(), Refreshed::Unchanged);
    find_mut(&mut b, s2).name = "after".into();
    b.save().unwrap();
    assert_eq!(find(&on_disk(&p, "neu"), s2).name, "after");
}

#[test]
fn refresh_from_keeps_a_pending_own_change() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    a.save().unwrap();
    find_mut(&mut b, s2).name = "pending".into();
    let before = b.stamp();
    let (bytes, stamp) = probe(&p);

    assert_eq!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Unchanged);
    assert_eq!(find(&b.data, s2).name, "pending");
    assert_eq!(find(&b.data, s1).name, "s1", "nothing taken over");
    assert_eq!(b.stamp(), before);
    b.save().unwrap();
    let d = on_disk(&p, "pw");
    assert_eq!((find(&d, s1).name.as_str(), find(&d, s2).name.as_str()), ("from-a", "pending"));
}

#[test]
fn refresh_from_reports_update_without_last_writer() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut b = opened_by(&p, "b@pc2");
    // A file from a writer that records no `last_writer` (RAK 1.1): same key, next revision.
    let mut a = opened_by(&p, "a@pc1");
    a.save().unwrap();
    a.data.sessions.push(session("from-1.1"));
    a.data.last_writer = None;
    let copy = dir.path().join("as-1.1.rmvault");
    a.save_as_copy(&copy).unwrap();
    let (bytes, stamp) = probe(&copy);

    assert_eq!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Updated { by: None });
    assert_eq!(b.data.sessions[0].name, "from-1.1");
}

#[test]
fn refresh_from_stores_the_stamp() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "x".into();
    a.save().unwrap();
    let (bytes, stamp) = probe(&p);
    assert!(matches!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Updated { .. }));
    assert_eq!(b.stamp(), Some(stamp));

    // Touched but the same content: the new stamp is the current one.
    let f = fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
    drop(f);
    let (same, touched) = probe(&p);
    assert_ne!(touched, stamp);
    assert_eq!(b.refresh_from(&same, touched).unwrap(), Refreshed::Unchanged);
    assert_eq!(b.stamp(), Some(touched));
}

#[test]
fn modified_by_is_stamped_only_on_changed_records() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).name = "changed".into();
    let s3 = session("s3");
    a.data.sessions.push(s3.clone());
    a.save().unwrap();

    let d = on_disk(&p, "pw");
    assert_eq!(find(&d, s1).modified_by.as_deref(), Some("a@pc1"));
    assert_eq!(find(&d, s3.id).modified_by.as_deref(), Some("a@pc1"), "new records count as changed");
    assert_eq!(find(&d, s2).modified_by.as_deref(), Some("setup@pc0"), "untouched: still its author");
    let w = d.last_writer.unwrap();
    assert_eq!(w.who, "a@pc1");
    assert!(w.at_ms > 0);

    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut b, s2).name = "by-b".into();
    b.save().unwrap();
    let d = on_disk(&p, "pw");
    assert_eq!(find(&d, s1).modified_by.as_deref(), Some("a@pc1"), "untouched records keep their author");
    assert_eq!(find(&d, s2).modified_by.as_deref(), Some("b@pc2"));
    assert_eq!(d.last_writer.unwrap().who, "b@pc2");
}

#[test]
fn writer_defaults_to_question_mark() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut v = UnlockedVault::open(&p, "pw").unwrap();
    find_mut(&mut v, s1).name = "x".into();
    v.save().unwrap();
    let d = on_disk(&p, "pw");
    assert_eq!(find(&d, s1).modified_by.as_deref(), Some("?"));
    assert_eq!(d.last_writer.unwrap().who, "?");
}

#[test]
fn save_and_change_password_wait_for_the_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (p, _, _) = team_vault(dir.path());
    let mut v = opened_by(&p, "a@pc1");
    for change_password in [false, true] {
        let held = writelock::acquire(&p, "b@pc2", Duration::ZERO).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let t = std::time::Instant::now();
        if change_password {
            v.change_password("neu", kdf()).unwrap();
        } else {
            v.save().unwrap();
        }
        assert!(t.elapsed() >= Duration::from_millis(250), "waited for the lock ({:?})", t.elapsed());
        release.join().unwrap();
    }
    assert!(UnlockedVault::open(&p, "neu").is_ok());
}

#[test]
fn stamp_follows_own_reads_and_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let b = opened_by(&p, "b@pc2");
    assert_eq!(a.stamp(), Some(file_stamp(&p).unwrap()));
    find_mut(&mut a, s1).name = "x".into();
    a.save().unwrap();
    assert_eq!(a.stamp(), Some(file_stamp(&p).unwrap()));
    assert_ne!(b.stamp(), Some(file_stamp(&p).unwrap()), "B sees that the file changed");
}

// ----- high-water mark: a file put back to an older state (plan 10, H1) ----------------

fn known_host(host: &str) -> KnownHost {
    KnownHost {
        id: Uuid::new_v4(),
        host: host.into(),
        port: 22,
        kind: TrustKind::SshHostKey,
        algorithm: "ssh-ed25519".into(),
        fingerprint_sha256: "SHA256:x".into(),
        added_ms: 1,
        modified_by: None,
    }
}

#[test]
fn older_file_is_refused_on_refresh_save_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let older = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut b, s1).name = "from-b".into();
    b.save().unwrap();
    let (bytes, stamp) = probe(&p);
    assert!(matches!(a.refresh_from(&bytes, stamp).unwrap(), Refreshed::Updated { .. }));
    let mark = revision_of(&p);
    assert_eq!(a.floor().revision, mark);

    // B puts the older copy back over the file.
    fs::write(&p, &older).unwrap();
    let file = revision_of(&p);
    assert!(file < mark);
    let (bytes, stamp) = probe(&p);
    match a.refresh_from(&bytes, stamp) {
        Err(VaultError::RolledBack { file: f, mark: m, other_key: false }) => assert_eq!((f, m), (file, mark)),
        other => panic!("{other:?}"),
    }
    assert_eq!(find(&a.data, s1).name, "from-b", "nothing taken over");

    find_mut(&mut a, s2).name = "from-a".into();
    assert!(matches!(a.save(), Err(VaultError::RolledBack { other_key: false, .. })));
    assert_eq!(fs::read(&p).unwrap(), older, "nothing written");
    assert!(!writelock::writing_path(&p).exists(), "the write lock is released");
    assert!(matches!(a.reopen("pw"), Err(VaultError::RolledBack { other_key: false, .. })));
    assert_eq!(fs::read(&p).unwrap(), older, "nothing written");
    assert_eq!(find(&a.data, s2).name, "from-a", "the own change stays in memory");
    assert_eq!(a.floor().revision, mark, "the floor stays");
    assert_eq!(VaultError::RolledBack { file, mark, other_key: false }.code(), "vault.rolled_back");
}

#[test]
fn same_revision_other_key_is_a_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    // A copy gets another master password: it ends at the revision A's next save writes.
    let copy = dir.path().join("copy.rmvault");
    fs::copy(&p, &copy).unwrap();
    UnlockedVault::open(&copy, "pw").unwrap().change_password("neu", kdf()).unwrap();
    find_mut(&mut a, s1).name = "x".into();
    a.save().unwrap();
    assert_eq!(revision_of(&copy), revision_of(&p));
    let mark = revision_of(&p);
    fs::copy(&copy, &p).unwrap();

    let (bytes, stamp) = probe(&p);
    match a.refresh_from(&bytes, stamp) {
        Err(VaultError::RolledBack { file, mark: m, other_key: true }) => assert_eq!((file, m), (mark, mark)),
        other => panic!("{other:?}"),
    }
    assert!(matches!(a.save(), Err(VaultError::RolledBack { other_key: true, .. })));
    assert!(matches!(a.reopen("neu"), Err(VaultError::RolledBack { other_key: true, .. })), "not even tried");

    // From the header alone, without any key: what the open-time check uses.
    let floor = a.floor();
    let theirs = peek(&fs::read(&p).unwrap()).unwrap();
    assert_eq!(theirs.revision, mark);
    assert_ne!(theirs.key, floor.key);
    assert!(floor.refuses(&theirs));
    assert!(!floor.refuses(&floor));
    let r = UnlockedVault::open_above(&p, "neu", Some(floor), Some(theirs.revision));
    assert!(matches!(r, Err(VaultError::RolledBack { other_key: true, .. })), "never with another key");
    assert!(UnlockedVault::open_above(&p, "neu", None, None).is_ok(), "first contact: nothing is checked");
    // Which floor applies may depend on the file.
    let own = |file: &Floor| if *file == theirs { None } else { panic!("{file:?}") };
    assert!(UnlockedVault::open_above_by(&p, "neu", own, None).is_ok());
}

#[test]
fn stale_bytes_no_longer_on_disk_are_not_a_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let older = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).name = "saved".into();
    a.save().unwrap();
    // A poll read the older file, then our save landed in the same mtime tick (a share with
    // a coarse clock): its stamp is that of the file now on disk.
    let now = file_stamp(&p).unwrap();
    assert_eq!(a.refresh_from(&older, now).unwrap(), Refreshed::Unchanged);
    assert_eq!(find(&a.data, s1).name, "saved");

    // Still on disk as read: a rollback.
    fs::write(&p, &older).unwrap();
    let (bytes, stamp) = probe(&p);
    assert!(matches!(a.refresh_from(&bytes, stamp), Err(VaultError::RolledBack { .. })));
}

#[test]
fn accept_older_opens_exactly_the_confirmed_revision() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let oldest = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).name = "one".into();
    a.save().unwrap();
    let older = fs::read(&p).unwrap();
    find_mut(&mut a, s1).name = "two".into();
    a.save().unwrap();
    let floor = a.floor();
    fs::write(&p, &oldest).unwrap();
    let confirmed = peek(&oldest).unwrap().revision;
    // Swapped for another older file after the user confirmed: refused with its values.
    fs::write(&p, &older).unwrap();
    match UnlockedVault::open_above(&p, "pw", Some(floor), Some(confirmed)) {
        Err(VaultError::RolledBack { file, mark, other_key: false }) => assert_eq!((file, mark), (confirmed + 1, floor.revision)),
        other => panic!("{other:?}"),
    }
    let v = UnlockedVault::open_above(&p, "pw", Some(floor), Some(confirmed + 1)).unwrap();
    assert_eq!(find(&v.data, s1).name, "one");
}

#[test]
fn a_floor_from_before_counts_until_the_vault_is_above_it() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let own = a.floor();
    assert_eq!(own, peek(&fs::read(&p).unwrap()).unwrap(), "without a floor: the state read");
    let seen = Floor { revision: own.revision + 5, ..own };
    a.set_floor(Some(seen));
    assert_eq!(a.floor(), seen);
    find_mut(&mut a, s1).name = "x".into();
    let before = fs::read(&p).unwrap();
    match a.save() {
        Err(VaultError::RolledBack { file, mark, other_key: false }) => assert_eq!((file, mark), (own.revision, seen.revision)),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&p).unwrap(), before);
    a.write_back().unwrap();
    assert_eq!(revision_of(&p), seen.revision + 1);
    assert_eq!(a.floor().revision, seen.revision + 1, "its own state is above the old floor now");
    a.set_floor(None);
    assert_eq!(a.floor().revision, seen.revision + 1);
}

#[test]
fn key_fingerprint_covers_salt_and_kdf_parameters() {
    let a = key_fingerprint(&[1; 32], &KdfParams::MIN);
    assert_eq!(a, key_fingerprint(&[1; 32], &KdfParams::MIN));
    assert_ne!(a, key_fingerprint(&[2; 32], &KdfParams::MIN));
    assert_ne!(a, key_fingerprint(&[1; 32], &KdfParams { t_cost: 4, ..KdfParams::MIN }));
}

#[test]
fn write_back_puts_own_state_above_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let older = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "saved".into();
    a.save().unwrap();
    let mark = a.floor().revision;
    let (bytes, stamp) = probe(&p);
    b.refresh_from(&bytes, stamp).unwrap();
    let bak = fs::read(rm_vault::store::bak_path(&p)).unwrap();

    fs::write(&p, &older).unwrap();
    find_mut(&mut a, s2).name = "pending".into();
    assert!(matches!(a.save(), Err(VaultError::RolledBack { .. })));
    a.write_back().unwrap();

    assert_eq!(revision_of(&p), mark + 1);
    assert_eq!(a.floor().revision, mark + 1);
    let d = on_disk(&p, "pw");
    assert_eq!((find(&d, s1).name.as_str(), find(&d, s2).name.as_str()), ("saved", "pending"));
    assert_eq!(find(&d, s2).modified_by.as_deref(), Some("a@pc1"));
    assert_eq!(fs::read(rm_vault::store::bak_path(&p)).unwrap(), bak, "the older file does not become the .bak");
    assert!(!writelock::writing_path(&p).exists());
    // A colleague takes it over as the newest state.
    let (bytes, stamp) = probe(&p);
    assert!(matches!(b.refresh_from(&bytes, stamp).unwrap(), Refreshed::Updated { .. }));
    assert_eq!(find(&b.data, s2).name, "pending");

    // An older file opened on purpose (same key) is written back above the floor.
    fs::write(&p, &older).unwrap();
    let floor = a.floor();
    assert!(matches!(UnlockedVault::open_above(&p, "pw", Some(floor), None), Err(VaultError::RolledBack { .. })));
    let mut c = UnlockedVault::open_above(&p, "pw", Some(floor), Some(peek(&older).unwrap().revision)).unwrap();
    assert_eq!(c.floor(), floor, "the floor it was opened with");
    assert_eq!(find(&c.data, s1).name, "s1");
    c.write_back().unwrap();
    assert_eq!(revision_of(&p), mark + 2);
    assert_eq!(find(&on_disk(&p, "pw"), s1).name, "s1", "the older state is the newest now");
}

#[test]
fn write_back_after_a_colleague_wrote_back_merges() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let older = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "saved".into();
    a.save().unwrap();
    let (bytes, stamp) = probe(&p);
    b.refresh_from(&bytes, stamp).unwrap();
    fs::write(&p, &older).unwrap();
    // Both see the rollback with a change of their own; B writes back first.
    find_mut(&mut a, s1).name = "from-a".into();
    find_mut(&mut b, s2).name = "from-b".into();
    b.write_back().unwrap();
    let after_b = revision_of(&p);

    a.write_back().unwrap();

    assert_eq!(revision_of(&p), after_b + 1);
    let d = on_disk(&p, "pw");
    assert_eq!((find(&d, s1).name.as_str(), find(&d, s2).name.as_str()), ("from-a", "from-b"), "B's state is not lost");
}

#[test]
fn replace_content_keeps_the_vault_id() {
    let dir = tempfile::tempdir().unwrap();
    let (p, _, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let id = a.data.vault_id;
    let folder = Folder {
        id: Uuid::new_v4(),
        parent: None,
        name: "aus-sicherung".into(),
        modified_ms: 1,
        modified_by: None,
        icon: None,
        color: None,
    };
    let backup = VaultData {
        vault_id: Some(Uuid::new_v4()),
        folders: vec![folder],
        sessions: vec![session("from-backup")],
        credentials: vec![credential("c", "geheim")],
        known_hosts: vec![known_host("web01")],
        ..VaultData::default()
    };

    a.replace_content(backup, 1);

    assert_eq!(a.data.vault_id, id);
    let names: Vec<&str> = a.data.sessions.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["from-backup"]);
    assert_eq!((a.data.folders.len(), a.data.credentials.len(), a.data.known_hosts.len()), (1, 1, 1));
    a.save().unwrap();
    let d = on_disk(&p, "pw");
    assert_eq!(d.vault_id, id);
    assert_eq!(d.sessions[0].name, "from-backup");
    assert_eq!(d.known_hosts[0].host, "web01");
    assert_eq!(version_byte(&p), 4);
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
    let key = |p: &Path| rm_vault::peek_file(p, rm_vault::plain_file::Link::Follow).unwrap().unwrap().key;
    assert_eq!((key(&copy), key(&p)), (reopened.key_fingerprint(), reopened.key_fingerprint()));
}

// ----- audit log: entries at write time (plan 13, task 3) ------------------------------

use rm_vault::audit::{self as al, AuditAction, AuditEntry, AuditKind, AuditPolicy, ChainStatus, FieldChange, PendingEntry};

/// The entries `who` wrote, in order.
fn entries_by<'a>(d: &'a VaultData, who: &str) -> Vec<&'a AuditEntry> {
    d.audit.iter().filter(|e| e.who == who).collect()
}

fn assert_linear(log: &[AuditEntry]) {
    assert_eq!(al::verify(log, None), ChainStatus::Ok);
    let seqs: Vec<u64> = log.iter().map(|e| e.seq).collect();
    let want: Vec<u64> = (1..=log.len() as u64).collect();
    assert_eq!(seqs, want, "seqs 1..n without gaps");
}

fn event(action: AuditAction, note: Option<&str>) -> PendingEntry {
    PendingEntry { action, kind: AuditKind::Vault, record: None, name: String::new(), fields: vec![], note: note.map(Into::into) }
}

#[test]
fn own_edit_becomes_one_changed_entry_with_fields() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).host = "10.0.0.1".into();
    a.save().unwrap();
    find_mut(&mut a, s1).host = "10.0.0.2".into();
    a.save().unwrap();

    let d = on_disk(&p, "pw");
    let mine = entries_by(&d, "a@pc1");
    assert_eq!(mine.len(), 2, "{mine:?}");
    let e = mine[1];
    assert_eq!((e.action, e.kind, e.record), (AuditAction::Changed, AuditKind::Session, Some(s1)));
    assert_eq!(e.name, "s1");
    assert_eq!(
        e.fields,
        vec![FieldChange { field: "host".into(), old: Some("10.0.0.1".into()), new: Some("10.0.0.2".into()), secret: false }]
    );
    assert_eq!(e.at_ms, d.last_writer.as_ref().unwrap().at_ms, "same time as last_writer");
    assert_eq!(e.note, None);
    // the setup's two new sessions are logged as created by setup@pc0
    let setup = entries_by(&d, "setup@pc0");
    assert_eq!(setup.iter().map(|e| e.action).collect::<Vec<_>>(), [AuditAction::Created, AuditAction::Created]);
    assert_linear(&d.audit);
}

#[test]
fn password_change_is_logged_without_value() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).auth = Auth::Password { password: Secret::new("Canary-pw-4711".into()) };
    let c = credential("central", "Canary-cred-0815");
    let cid = c.id;
    a.data.credentials.push(c);
    a.save().unwrap();
    a.data.credentials[0].password = Secret::new("Canary-cred-0816".into());
    find_mut(&mut a, s1).auth =
        Auth::Key { private_key: Secret::new("Canary-key-1".into()), passphrase: Some(Secret::new("Canary-pp-1".into())) };
    a.save().unwrap();

    let d = on_disk(&p, "pw");
    let mine = entries_by(&d, "a@pc1");
    let dump = format!("{:?}", d.audit);
    for canary in ["Canary-pw-4711", "Canary-cred-0815", "Canary-cred-0816", "Canary-key-1", "Canary-pp-1"] {
        assert!(!dump.contains(canary), "{canary} leaked: {dump}");
    }
    let first_session = mine.iter().find(|e| e.record == Some(s1)).unwrap();
    assert_eq!(first_session.fields, vec![FieldChange::secret("password")], "pw -> other pw: only 'changed'");
    let cred_created = mine.iter().find(|e| e.record == Some(cid)).unwrap();
    assert_eq!((cred_created.action, cred_created.kind), (AuditAction::Created, AuditKind::Credential));
    let cred_changed = mine.iter().rev().find(|e| e.record == Some(cid)).unwrap();
    assert_eq!(cred_changed.action, AuditAction::Changed);
    assert_eq!(cred_changed.fields, vec![FieldChange::secret("password")]);
    let key = mine.iter().rev().find(|e| e.record == Some(s1)).unwrap();
    assert!(key.fields.contains(&FieldChange::secret("privateKey")), "{:?}", key.fields);
    assert!(key.fields.contains(&FieldChange::secret("passphrase")), "{:?}", key.fields);
    assert!(key.fields.contains(&FieldChange {
        field: "auth".into(),
        old: Some("password".into()),
        new: Some("key".into()),
        secret: false
    }));
    assert!(d.audit.iter().flat_map(|e| &e.fields).filter(|f| f.secret).all(|f| f.old.is_none() && f.new.is_none()));
}

#[test]
fn conflict_picked_theirs_writes_no_entry() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    find_mut(&mut b, s1).name = "from-b".into();
    a.save().unwrap();
    assert!(matches!(b.save(), Err(VaultError::MergeConflict(_))));
    let picks = Picks::from([((RecordKind::Session, s1.to_string()), Side::Theirs)]);
    b.save_with(&picks).unwrap();

    let d = on_disk(&p, "pw");
    assert!(entries_by(&d, "b@pc2").is_empty(), "{:?}", d.audit);
    assert_eq!(entries_by(&d, "a@pc1").len(), 1);
    assert_linear(&d.audit);

    // picking "mine" logs it
    find_mut(&mut a, s1).name = "a-again".into();
    find_mut(&mut b, s1).name = "b-again".into();
    a.save().unwrap();
    let picks = Picks::from([((RecordKind::Session, s1.to_string()), Side::Mine)]);
    b.save_with(&picks).unwrap();
    let d = on_disk(&p, "pw");
    let by_b = entries_by(&d, "b@pc2");
    assert_eq!(by_b.len(), 1);
    assert_eq!(by_b[0].fields[0].new.as_deref(), Some("b-again"));
}

#[test]
fn merged_colleague_change_is_not_logged_by_me() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).host = "from-a.example".into();
    find_mut(&mut b, s2).host = "from-b.example".into();
    a.save().unwrap();
    b.save().unwrap();

    let d = on_disk(&p, "pw");
    let by_a = entries_by(&d, "a@pc1");
    let by_b = entries_by(&d, "b@pc2");
    assert_eq!(by_a.iter().map(|e| e.record).collect::<Vec<_>>(), [Some(s1)]);
    assert_eq!(by_b.iter().map(|e| e.record).collect::<Vec<_>>(), [Some(s2)], "A's change is not logged again by B");
    assert_linear(&d.audit);
}

#[test]
fn concurrent_saves_keep_one_linear_chain() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    for round in 0..3 {
        find_mut(&mut a, s1).host = format!("a{round}.example");
        find_mut(&mut b, s2).host = format!("b{round}.example");
        a.save().unwrap();
        b.save().unwrap();
    }
    let d = on_disk(&p, "pw");
    assert_linear(&d.audit);
    assert_eq!(d.audit.len(), 2 + 6);
    for e in &d.audit {
        let want = match e.record {
            Some(id) if id == s1 && e.action == AuditAction::Changed => "a@pc1",
            Some(id) if id == s2 && e.action == AuditAction::Changed => "b@pc2",
            _ => "setup@pc0",
        };
        assert_eq!(e.who, want, "{e:?}");
    }
    assert_eq!(b.data.audit, d.audit, "memory in step with the file");
}

#[test]
fn restore_keeps_the_newer_audit_chain() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let backup = on_disk(&p, "pw");
    let mut a = opened_by(&p, "a@pc1");
    for i in 0..3 {
        find_mut(&mut a, s1).host = format!("h{i}.example");
        a.save().unwrap();
    }
    let before = on_disk(&p, "pw").audit;
    assert!(backup.audit.len() < before.len());

    a.replace_content(backup, 7);
    a.save().unwrap();

    let d = on_disk(&p, "pw");
    assert_linear(&d.audit);
    assert_eq!(&d.audit[..before.len()], &before[..], "the newer chain is kept, not the backup's");
    let restored = d.audit.iter().find(|e| e.action == AuditAction::Restored).unwrap();
    assert_eq!((restored.kind, restored.note.as_deref(), restored.who.as_str()), (AuditKind::Vault, Some("7"), "a@pc1"));
    assert!(restored.fields.is_empty());
    // the restored host shows up as an own change
    let back = d.audit.iter().rev().find(|e| e.record == Some(s1)).unwrap();
    assert_eq!(back.fields[0].new.as_deref(), Some("s1.example"));
}

#[test]
fn note_applies_to_one_write_only() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let s3 = session("s3");
    a.set_change_note(Some("import".into()), [s1, s3.id].into());
    find_mut(&mut a, s1).host = "one.example".into();
    a.data.sessions.push(s3);
    a.push_event(event(AuditAction::Imported, Some("1 new, 1 changed")));
    a.save().unwrap();
    find_mut(&mut a, s2).host = "two.example".into();
    a.save().unwrap();

    let d = on_disk(&p, "pw");
    let mine = entries_by(&d, "a@pc1");
    assert_eq!(
        mine.iter().map(|e| (e.action, e.note.as_deref())).collect::<Vec<_>>(),
        [
            (AuditAction::Changed, Some("import")),
            (AuditAction::Created, Some("import")),
            (AuditAction::Imported, Some("1 new, 1 changed")),
            (AuditAction::Changed, None),
        ],
        "the note and the event belong to one write only"
    );
}

#[test]
fn note_applies_only_to_the_named_records() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    a.set_change_note(Some("import".into()), [s1].into());
    find_mut(&mut a, s1).host = "one.example".into();
    // a change by hand in the same write: no note
    find_mut(&mut a, s2).host = "two.example".into();
    a.push_event(event(AuditAction::Imported, None));
    assert!(a.has_pending_events());
    a.save().unwrap();
    assert!(!a.has_pending_events());
    let d = on_disk(&p, "pw");
    let notes: Vec<(Option<Uuid>, Option<&str>)> =
        entries_by(&d, "a@pc1").iter().filter(|e| e.action == AuditAction::Changed).map(|e| (e.record, e.note.as_deref())).collect();
    assert_eq!(notes, [(Some(s1), Some("import")), (Some(s2), None)]);
    // `None` clears it before any write
    a.set_change_note(Some("import".into()), [s1].into());
    a.set_change_note(None, Default::default());
    find_mut(&mut a, s1).host = "three.example".into();
    a.save().unwrap();
    let d = on_disk(&p, "pw");
    assert_eq!(entries_by(&d, "a@pc1").last().unwrap().note, None);
}

#[test]
fn pending_events_wait_for_a_successful_write() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut a, s1).name = "from-a".into();
    a.save().unwrap();
    find_mut(&mut b, s1).name = "from-b".into();
    b.set_change_note(Some("import".into()), [s1].into());
    b.push_event(event(AuditAction::Imported, None));
    assert!(matches!(b.save(), Err(VaultError::MergeConflict(_))));
    assert!(b.data.audit.iter().all(|e| e.who != "b@pc2"), "nothing chained in memory");
    let picks = Picks::from([((RecordKind::Session, s1.to_string()), Side::Mine)]);
    b.save_with(&picks).unwrap();
    let d = on_disk(&p, "pw");
    let by_b = entries_by(&d, "b@pc2");
    assert_eq!(
        by_b.iter().map(|e| (e.action, e.note.as_deref())).collect::<Vec<_>>(),
        [(AuditAction::Changed, Some("import")), (AuditAction::Imported, None)]
    );
    assert_linear(&d.audit);
}

#[test]
fn prune_runs_on_save_and_logs_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let policy = AuditPolicy { max_age_days: 730, max_entries: 2_000, modified_ms: 1, modified_by: None };
    let (p, s1) = team_vault_with_log(dir.path(), 1_999, "b@pc2", now_ms() - 86_400_000, 1, policy);
    let mut a = opened_by(&p, "a@pc1");
    for i in 0..2 {
        find_mut(&mut a, s1).host = format!("h{i}.example");
        a.save().unwrap();
    }
    let d = on_disk(&p, "pw");
    assert_eq!(d.audit.len(), 1_801, "down to 90 % of the limit + the Pruned entry");
    let last = d.audit.last().unwrap();
    assert_eq!((last.action, last.kind, last.who.as_str()), (AuditAction::Pruned, AuditKind::Vault, "a@pc1"));
    let anchor = last.fields.iter().find(|f| f.field == "anchor_seq").unwrap().new.clone().unwrap();
    assert_eq!(anchor.parse::<u64>().unwrap() + 1, d.audit[0].seq, "the first kept entry follows the anchor");
    assert_eq!(al::verify(&d.audit, None), ChainStatus::Ok);
    assert_eq!(a.data.audit, d.audit);
}

#[test]
fn policy_conflict_reported_as_record() {
    let dir = tempfile::tempdir().unwrap();
    let (p, _, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    a.data.audit_policy = Some(AuditPolicy { max_age_days: 365, ..AuditPolicy::default() });
    b.data.audit_policy = Some(AuditPolicy { max_age_days: 400, ..AuditPolicy::default() });
    a.save().unwrap();
    assert_eq!(on_disk(&p, "pw").audit_policy.unwrap().modified_by.as_deref(), Some("a@pc1"), "stamped like a record");
    let conflicts = match b.save() {
        Err(VaultError::MergeConflict(c)) => c,
        other => panic!("{other:?}"),
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!((conflicts[0].kind, conflicts[0].key.as_str()), (RecordKind::AuditPolicy, "policy"));
    assert_eq!(conflicts[0].theirs_by.as_deref(), Some("a@pc1"));
    let picks = Picks::from([((RecordKind::AuditPolicy, "policy".to_string()), Side::Mine)]);
    b.save_with(&picks).unwrap();
    assert_eq!(on_disk(&p, "pw").audit_policy.unwrap().max_age_days, 400);

    // only one side changed it: taken over without a conflict
    let mut c = opened_by(&p, "c@pc3");
    let mut d = opened_by(&p, "d@pc4");
    c.data.audit_policy.as_mut().unwrap().max_entries = 2_000;
    c.save().unwrap();
    d.data.sessions.push(session("new"));
    d.save().unwrap();
    assert_eq!(on_disk(&p, "pw").audit_policy.unwrap().max_entries, 2_000);
}

#[test]
fn password_change_and_write_back_are_logged() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let older = fs::read(&p).unwrap();
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).name = "saved".into();
    a.save().unwrap();
    fs::write(&p, &older).unwrap();
    find_mut(&mut a, s2).name = "pending".into();
    assert!(matches!(a.save(), Err(VaultError::RolledBack { .. })));
    a.write_back().unwrap();

    let d = on_disk(&p, "pw");
    assert_linear(&d.audit);
    let mine = entries_by(&d, "a@pc1");
    assert_eq!(
        mine.iter().map(|e| (e.action, e.record)).collect::<Vec<_>>(),
        [(AuditAction::Changed, Some(s1)), (AuditAction::Changed, Some(s2)), (AuditAction::WrittenBack, None)],
        "the in-memory log is kept, the older file's is not"
    );

    a.change_password("neu", kdf()).unwrap();
    let d = on_disk(&p, "neu");
    assert_linear(&d.audit);
    let last = d.audit.last().unwrap();
    assert_eq!((last.action, last.kind, last.who.as_str()), (AuditAction::PasswordChanged, AuditKind::Vault, "a@pc1"));
    assert!(last.fields.is_empty() && last.note.is_none(), "no value of any kind: {last:?}");
    assert!(!format!("{:?}", d.audit).contains("neu"));
    assert_eq!(a.data.audit, d.audit);
    let bak = UnlockedVault::open(&rm_vault::store::bak_path(&p), "neu").unwrap();
    assert_eq!(bak.data.audit, d.audit, "the .bak holds the same log");
}

#[test]
fn failed_password_change_logs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, s2) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    let mut b = opened_by(&p, "b@pc2");
    find_mut(&mut b, s1).name = "from-b".into();
    b.save().unwrap();
    assert!(matches!(a.change_password("neu", kdf()), Err(VaultError::Conflict)));
    find_mut(&mut a, s2).host = "x.example".into();
    a.save().unwrap();
    let d = on_disk(&p, "pw");
    assert!(d.audit.iter().all(|e| e.action != AuditAction::PasswordChanged), "{:?}", d.audit);
}

#[test]
fn favourite_toggle_is_not_logged() {
    let dir = tempfile::tempdir().unwrap();
    let (p, s1, _) = team_vault(dir.path());
    let mut a = opened_by(&p, "a@pc1");
    find_mut(&mut a, s1).favorite = true;
    a.save().unwrap();
    assert!(entries_by(&on_disk(&p, "pw"), "a@pc1").is_empty());
}

/// Measurement for the docs (plan 13): file size and save time of a vault with a full
/// audit log. Run explicitly: `cargo test -p rm-vault --release --test store audit_size_and_save_time -- --ignored --nocapture`
#[test]
#[ignore]
fn audit_size_and_save_time() {
    use rm_vault::audit::{chain, AuditAction, AuditKind, FieldChange, PendingEntry};
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut data = VaultData::default();
    for i in 0..2_000 {
        data.sessions.push(session(&format!("server-{i:04}")));
    }
    let start = now_ms() - 5 * 86_400_000;
    let mut log = Vec::new();
    for i in 0..50_000u64 {
        let pending = PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: Some(Uuid::new_v4()),
            name: format!("server-{:04}", i % 2_000),
            fields: vec![
                FieldChange {
                    field: "host".into(),
                    old: Some(format!("old-{i}.example")),
                    new: Some(format!("new-{i}.example")),
                    secret: false,
                },
                FieldChange::secret("password"),
            ],
            note: None,
        };
        chain(&mut log, vec![pending], "user@PC", start + i as i64);
    }
    data.audit = log;
    let mut v = UnlockedVault::create_with(&p, "pw", KdfParams::DEFAULT, data).unwrap();
    let t = std::time::Instant::now();
    v.data.sessions[0].notes = "first".into();
    v.save().unwrap();
    let first = t.elapsed();
    let size = fs::metadata(&p).unwrap().len();
    let count = UnlockedVault::open(&p, "pw").unwrap().data.audit.len();
    assert!(count >= 50_000, "audit log was shrunk: {count}");
    let mut times = Vec::new();
    for i in 0..5 {
        v.data.sessions[0].notes = format!("change {i}");
        let t = std::time::Instant::now();
        v.save().unwrap();
        times.push(t.elapsed());
    }
    let max = times.iter().max().unwrap();
    println!("AUDIT-MEASURE: audit_entries_on_disk={count} sessions=2000 file_bytes={size} ({:.2} MiB) first_save={first:?} later_saves={times:?} max={max:?}", size as f64 / 1_048_576.0);
    assert!(*max < Duration::from_secs(2) && first < Duration::from_secs(2), "a save takes more than 2 s");
}

/// A team vault whose log holds `n` entries by `who`, the i-th at `start + i * step` ms.
fn team_vault_with_log(dir: &Path, n: u64, who: &str, start: i64, step: i64, policy: AuditPolicy) -> (PathBuf, Uuid) {
    let p = vault_path(dir);
    let s1 = session("s1");
    let id = s1.id;
    let mut log = Vec::new();
    for i in 0..n {
        let pending = PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: Some(id),
            name: "s1".into(),
            fields: vec![],
            note: None,
        };
        al::chain(&mut log, vec![pending], who, start + i as i64 * step);
    }
    let data = VaultData {
        vault_id: Some(Uuid::new_v4()),
        sessions: vec![s1],
        audit: log,
        audit_policy: Some(policy),
        ..VaultData::default()
    };
    UnlockedVault::create_with(&p, "pw", kdf(), data).unwrap();
    (p, id)
}

#[test]
fn saves_at_the_cap_prune_in_batches() {
    // I2: at the limit, a save used to add one Pruned entry each time. 50 saves at the cap
    // now leave at most one, and the log never drops below MIN_ENTRIES.
    let dir = tempfile::tempdir().unwrap();
    let policy = AuditPolicy { max_age_days: 730, max_entries: al::MIN_ENTRIES, modified_ms: 1, modified_by: None };
    let n = u64::from(al::MIN_ENTRIES) + 99;
    let (p, s1) = team_vault_with_log(dir.path(), n, "b@pc2", now_ms() - 86_400_000, 1, policy);
    let mut a = opened_by(&p, "a@pc1");
    for i in 0..50 {
        find_mut(&mut a, s1).host = format!("h{i}.example");
        a.save().unwrap();
    }
    let d = on_disk(&p, "pw");
    let pruned = d.audit.iter().filter(|e| e.action == AuditAction::Pruned).count();
    assert!(pruned <= 1, "{pruned} Pruned entries after 50 saves at the cap");
    assert!(pruned * 100 <= d.audit.len(), "Pruned entries are a small share");
    assert!(d.audit.len() >= al::MIN_ENTRIES as usize);
    assert_eq!(al::verify(&d.audit, None), ChainStatus::Ok);
}

#[test]
fn a_clock_ahead_of_the_log_does_not_wipe_it() {
    // I3: the team's log ends five years before this PC's clock (a PC whose clock is years
    // ahead sees exactly this). Its saves must not prune the history by age.
    let dir = tempfile::tempdir().unwrap();
    let year = 365 * 86_400_000i64;
    let policy = AuditPolicy::default();
    let n = 3_000u64;
    let start = now_ms() - 6 * year;
    let (p, s1) = team_vault_with_log(dir.path(), n, "b@pc2", start, year / n as i64, policy);
    let mut a = opened_by(&p, "a@pc1");
    for i in 0..2 {
        find_mut(&mut a, s1).host = format!("h{i}.example");
        a.save().unwrap();
    }
    let d = on_disk(&p, "pw");
    assert_eq!(d.audit.len(), n as usize + 2, "nothing pruned by age");
    assert!(d.audit.iter().all(|e| e.action != AuditAction::Pruned));
    assert_eq!(d.audit[0].seq, 1);
}

#[test]
fn format_5_vault_reopens_and_keeps_fields() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut serial = session("console");
    serial.protocol = Protocol::Serial;
    serial.host = String::new();
    serial.port = 0;
    let line = SerialLine {
        baud: 115_200,
        data_bits: 7,
        parity: Parity::Even,
        stop_bits: 2,
        flow: FlowControl::RtsCts,
        line_end: LineEnd::CrLf,
        local_echo: true,
    };
    serial.options.serial = Some(line.clone());
    let mut vm = session("vm");
    vm.protocol = Protocol::HyperV;
    vm.port = 2179;
    vm.options.hyperv_vm = Some("Win11 Test".into());
    v.data.sessions.push(serial.clone());
    v.data.sessions.push(vm.clone());
    v.save().unwrap();
    assert_eq!(v.file_version(), 5);
    let back = UnlockedVault::open(&p, "pw").unwrap();
    assert_eq!(back.file_version(), 5);
    assert_eq!(back.data.sessions, v.data.sessions);
    assert_eq!(back.data.sessions[1].options.hyperv_vm.as_deref(), Some("Win11 Test"));
    assert_eq!(back.data.sessions[0].options.serial, Some(line));
}

#[test]
fn format_drops_back_to_4_when_the_last_serial_session_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let p = vault_path(dir.path());
    let mut v = UnlockedVault::create(&p, "pw", kdf()).unwrap();
    let mut s = session("console");
    s.protocol = Protocol::Serial;
    v.data.sessions.push(s);
    v.save().unwrap();
    assert_eq!(v.file_version(), 5);
    v.data.sessions.clear();
    v.save().unwrap();
    assert_eq!(v.file_version(), 4);
}
