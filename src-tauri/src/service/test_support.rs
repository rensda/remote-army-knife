//! Fixtures shared by the service tests.

use super::*;
use rm_vault::Side;
use std::fs;

pub(super) struct Fixture {
    pub(super) _dir: tempfile::TempDir,
    pub(super) data_dir: PathBuf,
    pub(super) vault_dir: PathBuf,
    pub(super) svc: VaultService,
}

pub(super) fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let vault_dir = dir.path().join("vaults");
    fs::create_dir_all(&vault_dir).unwrap();
    let svc = VaultService::new(data_dir.clone(), Some(KdfParams::MIN));
    Fixture { _dir: dir, data_dir, vault_dir, svc }
}

impl Fixture {
    pub(super) fn path(&self) -> PathBuf {
        self.vault_dir.join("main.rmvault")
    }
}

/// A vault as RAK 1.1 left it (no `vault_id`), opened by the service; the user declined
/// the team upgrade (as after "Nein"), so it saves like 1.1 until it is opened again.
pub(super) fn unlocked() -> Fixture {
    let mut f = fixture();
    UnlockedVault::create(&f.path(), "master", KdfParams::MIN).unwrap();
    f.svc.vault_open(&f.path(), "master").unwrap();
    f.svc.upgrade_declined = true;
    f
}

/// A vault created by this version: a team vault (format version 3) from the start.
pub(super) fn team() -> Fixture {
    let mut f = fixture();
    f.svc.vault_create(&f.path(), "master").unwrap();
    f
}

/// `f`'s vault (made with `unlocked()`) opened again: the upgrade question comes back.
pub(super) fn reopened(f: &mut Fixture) {
    f.svc.vault_lock();
    f.svc.vault_open(&f.path(), "master").unwrap();
}

/// `f`'s vault file by way of a linked folder: like a mapped drive, the path the user opens and
/// the one it resolves to differ.
#[cfg(unix)]
pub(super) fn linked(f: &Fixture) -> PathBuf {
    let dir = f.vault_dir.with_file_name("linked");
    std::os::unix::fs::symlink(&f.vault_dir, &dir).unwrap();
    dir.join("main.rmvault")
}

/// The user's link or drive letter `drive` leads to the folder `to` from now on.
#[cfg(unix)]
pub(crate) fn points_to(drive: &Path, to: &Path) {
    let _ = fs::remove_file(drive);
    std::os::unix::fs::symlink(to, drive).unwrap();
}

/// Somebody puts the vault file `file` in place of `f`'s own, as a link to it.
#[cfg(unix)]
pub(super) fn replaced_by_a_link(f: &Fixture, file: &Path) {
    let link = f.vault_dir.join("link");
    std::os::unix::fs::symlink(file, &link).unwrap();
    fs::rename(&link, f.path()).unwrap();
}

/// A copy of `file` below `dir` that can be opened by the path returned, but not resolved: each link
/// on the way is short, the path they lead to is longer than Linux tells (`ENAMETOOLONG`).
#[cfg(target_os = "linux")]
pub(super) fn without_a_real_path(dir: &Path, file: &Path) -> PathBuf {
    let far = vec!["a".repeat(250); 8].join("/");
    let mut at = dir.join("deep");
    for _ in 0..3 {
        fs::create_dir_all(at.join(&far)).unwrap();
        std::os::unix::fs::symlink(&far, at.join("next")).unwrap();
        at.push("next");
    }
    at.push("copy.rmvault");
    fs::copy(file, &at).unwrap();
    assert!(fs::canonicalize(&at).is_err());
    at
}

/// The settings as RAK 1.9.4 kept them: by the resolved name of each file alone.
#[cfg(unix)]
pub(super) fn known_by_resolved_name_only(svc: &mut VaultService, given: &Path) {
    let given = given.to_string_lossy();
    let other = |k: &String| crate::settings::path_of(k) != given;
    let s = &mut svc.settings;
    let before = (s.marks.len(), s.audit_marks.len(), s.binding_baseline.len());
    s.marks.retain(|k, _| other(k));
    s.audit_marks.retain(|k, _| other(k));
    s.audit_acks.retain(|k, _| other(k));
    s.binding_baseline.retain(other);
    s.insecure_acks_read.clear();
    s.key_pins.retain(|k, _| other(k));
    s.biometric.retain(|k, _| other(k));
    assert_eq!((s.marks.len(), s.audit_marks.len(), s.binding_baseline.len()), (before.0 - 1, before.1 - 1, before.2 - 1));
    s.save(&svc.data_dir).unwrap();
}

/// A colleague's RAK (other PC: its own data folder) on the same vault file.
pub(super) fn colleague(f: &Fixture) -> VaultService {
    let mut svc = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
    svc.vault_open(&f.path(), "master").unwrap();
    svc
}

/// Format version in the file header (bytes 8..10).
pub(super) fn format_version(p: &Path) -> u16 {
    let b = fs::read(p).unwrap();
    u16::from_le_bytes([b[8], b[9]])
}

pub(super) fn input(name: &str, protocol: Protocol, auth: AuthInput) -> SessionInput {
    SessionInput {
        id: None,
        folder_id: None,
        name: name.into(),
        protocol,
        host: "host.example".into(),
        port: protocol.default_port(),
        username: Some("admin".into()),
        favorite: false,
        notes: "my notes".into(),
        auth,
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    }
}

/// `i` as a change of the existing session `id`.
pub(super) fn edited(mut i: SessionInput, id: &str) -> SessionInput {
    i.id = Some(id.into());
    i
}

/// What the editor shows of session `id` when it opens now, as the page sends it back.
pub(super) fn shown_now(svc: &VaultService, id: &str) -> Option<ShownSession> {
    Some(serde_json::from_value(serde_json::to_value(svc.session_get(id).unwrap()).unwrap()).unwrap())
}

/// The address the "unencrypted" warning names for session `id` now.
pub(super) fn address_of(svc: &VaultService, id: &str) -> AddressDto {
    let s = svc.session_get(id).unwrap().summary;
    AddressDto::new(&s.host, s.port, None)
}

pub(super) fn ssh(name: &str) -> SessionInput {
    input(name, Protocol::Ssh, keep(AuthKind::None))
}

pub(super) fn pick(id: &str, side: Side) -> PickDto {
    PickDto { kind: RecordKind::Session, key: id.into(), side }
}

pub(super) fn pw(p: &str) -> AuthInput {
    AuthInput { kind: AuthKind::Password, password: Some(p.into()), private_key: None, passphrase: None, credential_id: None }
}

pub(super) fn keep(kind: AuthKind) -> AuthInput {
    AuthInput { kind, password: None, private_key: None, passphrase: None, credential_id: None }
}

pub(super) const VM_A: &str = "0a1b2c3d-0000-4000-8000-000000000001";

pub(super) fn hyperv(name: &str, vm: Option<&str>) -> SessionInput {
    let mut i = input(name, Protocol::HyperV, keep(AuthKind::None));
    i.options.hyperv_vm = vm.map(Into::into);
    i
}

pub(super) fn serial_input(name: &str, auth: AuthInput) -> SessionInput {
    SessionInput { host: String::new(), port: 0, username: None, ..input(name, Protocol::Serial, auth) }
}

/// Run `f` as if while the next key is derived on this thread: right after the derivation,
/// before the service lock is taken again.
pub(super) fn while_next_derivation(f: impl FnOnce() + 'static) {
    WHILE_DERIVING.with(|w| w.borrow_mut().push(Box::new(f)));
}

pub(super) type Shared = std::sync::Arc<std::sync::Mutex<VaultService>>;

/// `f`'s service behind a lock, as the app holds it; with the vault's path.
pub(super) fn shared(f: Fixture) -> (Shared, PathBuf, tempfile::TempDir) {
    let path = f.path();
    (std::sync::Arc::new(std::sync::Mutex::new(f.svc)), path, f._dir)
}

/// While the next key is derived: the service lock is free, and the vault is (not) open.
pub(super) fn probe(svc: &Shared, unlocked: bool) {
    let s = svc.clone();
    while_next_derivation(move || {
        let svc = s.try_lock().expect("the service lock is free while the key is derived");
        assert_eq!(svc.vault_status().unlocked, unlocked);
    });
}

pub(super) fn cred_input(name: &str, user: &str, pw: Option<&str>) -> CredentialInput {
    CredentialInput {
        id: None,
        name: name.into(),
        username: user.into(),
        password: pw.map(String::from),
        notes: String::new(),
        allow_duplicate: false,
        base_modified_ms: None,
        overwrite: false,
    }
}

pub(super) fn saved(r: CredentialSaveResult) -> String {
    match r {
        CredentialSaveResult::Saved { id } => id,
        other => panic!("expected Saved, got {other:?}"),
    }
}

pub(super) fn via(cred: &str) -> AuthInput {
    AuthInput { kind: AuthKind::Credential, password: None, private_key: None, passphrase: None, credential_id: Some(cred.into()) }
}

pub(super) fn session_via(f: &mut Fixture, name: &str, protocol: Protocol, cred: &str) -> String {
    let mut i = input(name, protocol, via(cred));
    i.username = Some("ignored".into());
    f.svc.session_save(i).unwrap()
}

pub(super) fn stamp_of(f: &Fixture) -> FileStamp {
    rm_vault::file_stamp(&f.path()).unwrap()
}

/// Lets the time of files move on: it goes in steps (16 ms on Windows), and small vaults all
/// have the same size, so the poll takes two states written within one step for the same.
pub(crate) fn next_file_time() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}

/// What the background poll does: stamp, read, hand over.
pub(super) fn poll(svc: &mut VaultService, p: &Path) -> RefreshOutcome {
    let stamp = rm_vault::file_stamp(p).unwrap();
    let bytes = fs::read(p).unwrap();
    svc.apply_refresh(&bytes, stamp).unwrap()
}

pub(super) fn revision(p: &Path) -> u64 {
    rm_vault::peek(&fs::read(p).unwrap()).unwrap().revision
}

/// The mark this PC keeps for the file at `p`.
pub(super) fn mark_of(svc: &VaultService, p: &Path) -> Option<u64> {
    let key = rm_vault::peek(&fs::read(p).unwrap()).unwrap().key;
    svc.settings_get().marks_of(&VaultNames::resolve(p).unwrap()).floor_for(&key).map(|m| m.revision)
}

pub(super) fn names(svc: &VaultService) -> Vec<String> {
    let mut n: Vec<String> = svc.tree().unwrap().sessions.into_iter().map(|s| s.name).collect();
    n.sort();
    n
}

/// "Aus Sicherung wiederherstellen" with the user's confirmation.
pub(super) fn restore(svc: &mut VaultService, backup: &Path, password: &str) -> Res<()> {
    svc.vault_restore_pick(backup, password)?;
    svc.vault_restore_confirm()
}

pub(super) fn names_on_disk(p: &Path) -> Vec<String> {
    let mut n: Vec<String> = UnlockedVault::open(p, "master").unwrap().data.sessions.into_iter().map(|s| s.name).collect();
    n.sort();
    n
}

/// `svc` takes over what the file holds now, as the background poll does.
pub(super) fn take_over(svc: &mut VaultService, p: &Path) {
    let out = poll(svc, p);
    assert!(matches!(out, RefreshOutcome::Updated { .. }), "{out:?}");
}

impl Fixture {
    /// This PC's RAK takes over the file ([`take_over`]).
    pub(super) fn take_over(&mut self) {
        let p = self.path();
        take_over(&mut self.svc, &p);
    }
}

/// A colleague's RAK (other PC) writing as `kollege@pc2`.
pub(super) fn kollege(f: &Fixture) -> VaultService {
    let mut b = colleague(f);
    b.vault_mut().unwrap().set_writer("kollege@pc2".into());
    b
}

/// The `session.target_unconfirmed` a call ended in.
pub(super) fn question<T>(r: Res<T>) -> TargetChange {
    let Err(e) = r else { panic!("went ahead without asking") };
    assert_eq!(e.code, "session.target_unconfirmed", "{e:?}");
    *e.target.expect("by, old, new, token")
}

/// A target as a test reads it: `user@host:port`, ` (Eintrag name)`, ` via tunnel [user@host:port]`.
pub(super) fn shown(t: &TargetDto) -> String {
    let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
    let mut s = match &t.username {
        Some(u) => format!("{u}@{host}:{}", t.port),
        None => format!("{host}:{}", t.port),
    };
    if t.secret_kind == SecretKind::Credential {
        s.push_str(&format!(" (Eintrag {})", t.secret_name.as_deref().unwrap_or("?")));
    }
    if let Some(n) = &t.tunnel_name {
        s.push_str(&format!(" via {n}"));
    }
    if let Some(j) = &t.tunnel_target {
        s.push_str(&format!(" [{}@{}:{}]", j.username.as_deref().unwrap_or(""), j.host, j.port));
    }
    s
}

/// `(by, old, new)` of a `session.target_unconfirmed`, the targets as [`shown`].
pub(super) fn asked<T>(r: Res<T>) -> (String, Option<String>, String) {
    let t = question(r);
    assert_eq!(t.token.len(), 64, "a token always comes along");
    (t.by, t.old.as_ref().map(shown), shown(&t.new))
}

/// `i` pointing at `host`, logging in as `user`.
pub(super) fn at(mut i: SessionInput, host: &str, user: &str) -> SessionInput {
    i.host = host.into();
    i.username = Some(user.into());
    i
}

/// Deletes known host `id` as the user does: RAK's own question, then a yes.
pub(super) fn delete_known_host(svc: &mut VaultService, id: &str) -> Res<()> {
    let shown = svc.known_host_question(id)?;
    svc.known_host_delete(&shown)
}

pub(super) fn sid(id: &str) -> Uuid {
    parse_id(id).unwrap()
}

pub(super) fn file_log(f: &Fixture) -> Vec<rm_vault::audit::AuditEntry> {
    UnlockedVault::open(&f.path(), "master").unwrap().data.audit
}

pub(super) fn field<'a>(e: &'a rm_vault::audit::AuditEntry, name: &str) -> Option<&'a str> {
    e.fields.iter().find(|x| x.field == name).and_then(|x| x.new.as_deref())
}
