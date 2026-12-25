//! Turning biometric unlock on and off, and unlocking with it (spec 21). Prompts never run
//! while the service is locked: each step takes the lock only for its own short part.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rm_vault::{Floor, VaultError};
use serde::Serialize;

use super::blob::{self, Blob, MAX_DATA};
use super::{credential_name, reason, Availability, BioError, BiometricProvider, Enrollment, Method};
use crate::dto::{CommandError, OpenResult};
use crate::service::{BiometricTarget, VaultService};
use crate::settings::{path_of, Settings, VaultNames};

type Res<T> = Result<T, CommandError>;

/// What the UI shows: the method (none: the option is hidden), whether it can be used now,
/// and whether the vault in question is enrolled on this PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricStatus {
    pub method: Option<Method>,
    pub availability: Availability,
    pub enrolled: bool,
}

fn lock(svc: &Mutex<VaultService>) -> MutexGuard<'_, VaultService> {
    svc.lock().unwrap_or_else(|e| e.into_inner())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The enrolment of the vault file `names`: the one under its resolved name, else one under another
/// name. Not one that is also kept under a name this file does not have: that is another vault's,
/// to which the user's own link or drive letter led before.
fn enrollment_for<'a>(s: &'a Settings, names: &VaultNames) -> Option<&'a Enrollment> {
    let kept = |name: &str| s.biometric.iter().find(|(k, _)| path_of(k) == name).map(|(_, e)| e);
    let anothers = |e: &Enrollment| s.biometric.iter().any(|(k, o)| o.id == e.id && !names.has(path_of(k)));
    kept(names.resolved()).or_else(|| names.iter().filter_map(kept).find(|e| !anothers(e)))
}

/// Take every enrolment of the vault file `names` out of the settings, each under all names it is
/// kept (opened through a drive letter, turned off through the share).
fn take_for(s: &mut Settings, names: &VaultNames) -> Vec<Enrollment> {
    let mut gone = Vec::new();
    while let Some(e) = enrollment_for(s, names).cloned() {
        s.biometric.retain(|_, o| o.id != e.id);
        gone.push(e);
    }
    gone
}

fn blob_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.bin"))
}

/// Delete the blobs and platform credentials of enrolments already taken out of the
/// settings. Errors are logged only: what is left can no longer unlock anything the
/// settings point to.
fn cleanup(bio: &dyn BiometricProvider, dir: &Path, gone: &[Enrollment]) {
    for e in gone {
        // Only names we made ourselves: never a path from a hand-edited file.
        if unhex::<16>(&e.id).is_none() {
            continue;
        }
        match fs::remove_file(blob_path(dir, &e.id)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!(kind = %err.kind(), "biometric blob not removed"),
        }
        if let Err(err) = bio.remove(&credential_name(&e.id)) {
            tracing::warn!(?err, "biometric credential not removed");
        }
    }
}

/// Remove the enrolments of the vault file `names` from the settings (and write them).
fn forget(svc: &mut VaultService, names: &VaultNames) -> Vec<Enrollment> {
    forget_by(svc, |s| take_for(s, names))
}

fn forget_by(svc: &mut VaultService, take: impl FnOnce(&mut Settings) -> Vec<Enrollment>) -> Vec<Enrollment> {
    let (gone, saved) = svc.biometric_update(take);
    if let Err(e) = saved {
        tracing::warn!(kind = %e.kind(), "settings not written after removing a biometric enrolment");
    }
    gone
}

fn bio_error(e: BioError) -> CommandError {
    CommandError::new(match e {
        BioError::Canceled => "biometric.canceled",
        BioError::Locked => "biometric.locked",
        BioError::Gone => "biometric.invalid",
        BioError::Unsupported => "biometric.unsupported",
        BioError::Failed(why) => {
            tracing::warn!(%why, "biometric prompt failed");
            "biometric.failed"
        }
    })
}

/// Write `bytes` to `path` through a temp file, readable by this user only.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let result = (|| {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn vault_name(path: &Path) -> String {
    path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The status for the vault file at `path`, or for the open vault without one.
pub fn status(svc: &Mutex<VaultService>, bio: &dyn BiometricProvider, path: Option<&Path>) -> BiometricStatus {
    let Some(method) = bio.method() else {
        return BiometricStatus { method: None, availability: Availability::Unsupported, enrolled: false };
    };
    let named = path.map(|p| VaultNames::resolve(p).unwrap_or_else(|_| VaultNames::given(p)));
    let enrolled = {
        let s = lock(svc);
        let names = named.or_else(|| s.biometric_target().ok().map(|t| t.names));
        names.is_some_and(|n| enrollment_for(&s.settings_get(), &n).is_some())
    };
    BiometricStatus { method: Some(method), availability: bio.availability(), enrolled }
}

/// Turn biometric unlock on for the open vault: `password` must be its master password
/// (checked here, against the vault's key). One prompt. Replaces an earlier enrolment of the
/// same file.
pub fn enroll(svc: &Mutex<VaultService>, bio: &dyn BiometricProvider, password: &str, lang: &str) -> Res<()> {
    let method = bio.method().ok_or_else(|| CommandError::new("biometric.unsupported"))?;
    let (BiometricTarget { path, vault_id, names, check }, dir) = {
        let s = lock(svc);
        (s.biometric_target()?, s.biometric_dir())
    };
    // Argon2id: as slow as an unlock, so without the service lock.
    let unlock_key = check.unlock_key(password).map_err(CommandError::from)?;
    let print = check.fingerprint();
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| CommandError::new("biometric.failed"))?;
    let id_hex = hex(&id);
    let name = credential_name(&id_hex);
    let enrolled = bio.enroll(&name, &reason(lang, true, &vault_name(&path))).map_err(bio_error)?;
    let undo = |e: &str| {
        let _ = bio.remove(&name);
        let _ = fs::remove_file(blob_path(&dir, &id_hex));
        CommandError::new(e)
    };
    if enrolled.data.len() > MAX_DATA {
        return Err(undo("biometric.failed"));
    }
    let bytes = blob::seal(method, &id, &print, &enrolled.data, &enrolled.secret, &unlock_key);
    if fs::create_dir_all(&dir).and_then(|()| write_private(&blob_path(&dir, &id_hex), &bytes)).is_err() {
        return Err(undo("vault.io"));
    }
    let replaced = {
        let mut s = lock(svc);
        // Still the vault, and the key, the password was checked against?
        let same = s.biometric_target().is_ok_and(|t| t.vault_id == vault_id && t.names == names && t.check.fingerprint() == print);
        if !same {
            drop(s);
            return Err(undo("biometric.vault_changed"));
        }
        let entry = Enrollment { id: id_hex.clone(), method, key: hex(&print), created_ms: rm_vault::now_ms() };
        let before = s.settings_get().biometric;
        let (replaced, saved) = s.biometric_update(|st| {
            let old = take_for(st, &names);
            st.biometric.extend(names.mark_keys(vault_id).into_iter().map(|key| (key, entry.clone())));
            old
        });
        if saved.is_err() {
            // Not kept: the settings in memory as they were, so nothing points to the new blob.
            let _ = s.biometric_update(|st| st.biometric = before);
            drop(s);
            return Err(undo("vault.io"));
        }
        replaced
    };
    cleanup(bio, &dir, &replaced);
    Ok(())
}

/// Turn biometric unlock off for the open vault: the enrolment, its blob and its platform
/// credential go. Needs no password (it only takes a way in away).
pub fn disable(svc: &Mutex<VaultService>, bio: &dyn BiometricProvider) -> Res<()> {
    let (gone, dir) = {
        let mut s = lock(svc);
        let names = s.biometric_target()?.names;
        (forget(&mut s, &names), s.biometric_dir())
    };
    cleanup(bio, &dir, &gone);
    Ok(())
}

/// After the open vault's key may have changed (own password change, or a colleague's taken
/// over, also by an unlock or reload with the new password): an enrolment made for the earlier
/// key goes. Returns whether one went.
pub fn drop_stale(svc: &Mutex<VaultService>, bio: &dyn BiometricProvider) -> bool {
    let (gone, dir) = {
        let mut s = lock(svc);
        let Ok(BiometricTarget { names, check, .. }) = s.biometric_target() else { return false };
        let stale = enrollment_for(&s.settings_get(), &names).is_some_and(|e| e.key != hex(&check.fingerprint()));
        if !stale {
            return false;
        }
        (forget(&mut s, &names), s.biometric_dir())
    };
    cleanup(bio, &dir, &gone);
    !gone.is_empty()
}

/// This PC forgets the vault file at `path` ([`VaultService::vault_forget_mark`]), its enrolment
/// included: without a mark, nothing would tell a file with a retired key from the one now (see
/// [`prepare`]). The enrolment goes first, so it is never left without a mark. So does another
/// vault's that is kept under one of the names (the user's drive letter led there before).
pub fn forget_mark(svc: &Mutex<VaultService>, bio: &dyn BiometricProvider, path: &Path) -> Res<()> {
    let names = VaultNames::resolve(path).map_err(VaultError::Io)?;
    let (gone, dir, forgotten) = {
        let mut s = lock(svc);
        let gone = forget_by(&mut s, |st| names.each().flat_map(|n| take_for(st, &n)).collect());
        (gone, s.biometric_dir(), s.forget_marks(&names))
    };
    cleanup(bio, &dir, &gone);
    forgotten
}

/// Unlock step 1, under the service lock: everything that can be told without a prompt.
enum Prepared {
    Ready {
        record: Enrollment,
        blob: Blob,
    },
    /// The enrolment no longer fits and was taken out of the settings: clean up, then `code`.
    Gone {
        gone: Vec<Enrollment>,
        code: &'static str,
    },
}

fn prepare(s: &mut VaultService, path: &Path, names: &VaultNames) -> Res<Prepared> {
    let settings = s.settings_get();
    // The open would refuse it anyway: no prompt for nothing.
    if settings.settings_reset.is_some() {
        return Err(CommandError::new("vault.settings_reset_unconfirmed"));
    }
    let Some(record) = enrollment_for(&settings, names) else {
        return Err(CommandError::new("biometric.not_enrolled"));
    };
    let record = record.clone();
    let bytes = rm_vault::read_vault_file(path)?;
    let file = rm_vault::peek(&bytes)?;
    // Rollback protection first, as with the password: told from the header alone.
    let mark = settings.marks_of(names).floor_for(&file);
    Floor::check(mark, &file)?;
    // Another key than this PC saw last, at a higher revision (or so far below that the mark does
    // not count): the password changed since, or the enrolment is for a retired one and the file
    // was made with it.
    if mark.is_some_and(|m| m.key != file.key) {
        return Ok(Prepared::Gone { gone: forget(s, names), code: "biometric.stale" });
    }
    let enrolled_key = unhex::<32>(&record.key);
    if enrolled_key != Some(file.key) {
        // The master password changed since (here or by a colleague).
        return Ok(Prepared::Gone { gone: forget(s, names), code: "biometric.stale" });
    }
    let blob = fs::read(blob_path(&s.biometric_dir(), &record.id)).ok().and_then(|b| Blob::parse(&b).ok());
    let fits = |b: &Blob| Some(b.id) == unhex::<16>(&record.id) && b.key == file.key && b.method == record.method;
    match blob {
        Some(b) if fits(&b) => Ok(Prepared::Ready { record, blob: b }),
        // Missing, damaged, or another enrolment's: it cannot work.
        _ => Ok(Prepared::Gone { gone: forget(s, names), code: "biometric.invalid" }),
    }
}

/// Unlock the vault file at `path` with the user's presence. `before_open` runs right before
/// the vault is opened (the app forgets the secrets of the previous one there and takes its
/// unlock gate, held until the open is done). Errors:
/// `biometric.not_enrolled`, `.stale` (the master password changed: enrolment removed),
/// `.invalid` (blob or credential broken: removed), `.canceled`, `.locked`, `.failed`
/// (enrolment kept), or the vault errors of the password path (`vault.rolled_back`, ...).
pub fn unlock<G>(
    svc: &Mutex<VaultService>,
    bio: &dyn BiometricProvider,
    path: &Path,
    lang: &str,
    before_open: impl FnOnce() -> G,
) -> Res<OpenResult> {
    let resolve = || VaultNames::resolve_patiently(path).map_err(VaultError::Io);
    let names = resolve()?;
    let (prepared, dir) = {
        let mut s = lock(svc);
        (prepare(&mut s, path, &names)?, s.biometric_dir())
    };
    let (record, blob) = match prepared {
        Prepared::Ready { record, blob } => (record, blob),
        Prepared::Gone { gone, code } => {
            cleanup(bio, &dir, &gone);
            return Err(CommandError::new(code));
        }
    };
    let gone = |code: &'static str| {
        let removed = forget(&mut lock(svc), &names);
        cleanup(bio, &dir, &removed);
        CommandError::new(code)
    };
    let secret = match bio.unlock(&credential_name(&record.id), &blob.data, &reason(lang, false, &vault_name(path))) {
        Ok(s) => s,
        Err(BioError::Gone) => return Err(gone("biometric.invalid")),
        Err(e) => return Err(bio_error(e)),
    };
    // Windows: another signature (the Hello key was replaced) gives another wrapping key.
    let Ok(key) = blob.open(&secret) else { return Err(gone("biometric.invalid")) };
    drop(secret);
    let _gate = before_open();
    // Turned off (or turned on again) while the prompt was open, or the path leads to another
    // file by now: not this enrolment any more.
    let now = resolve()?;
    if enrollment_for(&lock(svc).settings_get(), &now).is_none_or(|e| e.id != record.id) {
        return Err(CommandError::new("biometric.not_enrolled"));
    }
    // The password's open path: settings reset, back-off, mark, epoch, lock file, audit.
    match VaultService::open_with_key_outside(|| lock(svc), path, Ok(now), &key) {
        Ok(r) => Ok(r),
        // The file got another key between the check and now.
        Err(e) if e.code == "vault.wrong_password" => Err(gone("biometric.stale")),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rm_vault::{KdfParams, UnlockedVault};

    use super::*;
    use crate::biometric::fake::Fake;

    struct T {
        _dir: tempfile::TempDir,
        path: PathBuf,
        svc: Mutex<VaultService>,
        fake: Arc<Fake>,
    }

    fn names(p: &Path) -> VaultNames {
        VaultNames::resolve(p).unwrap()
    }

    impl T {
        fn new() -> T {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("team.rmvault");
            let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
            svc.vault_create(&path, "master").unwrap();
            T { _dir: dir, path, svc: Mutex::new(svc), fake: Arc::new(Fake::default()) }
        }

        fn bio(&self) -> &dyn BiometricProvider {
            &self.fake
        }

        fn enroll(&self) {
            enroll(&self.svc, self.bio(), "master", "de").unwrap();
        }

        fn lock_vault(&self) {
            lock(&self.svc).vault_lock();
        }

        fn unlock(&self) -> Res<OpenResult> {
            unlock(&self.svc, self.bio(), &self.path, "en", || ())
        }

        fn enrolled(&self) -> bool {
            status(&self.svc, self.bio(), Some(&self.path)).enrolled
        }

        fn blobs(&self) -> usize {
            fs::read_dir(lock(&self.svc).biometric_dir()).map(|d| d.count()).unwrap_or(0)
        }

        fn blob_file(&self) -> PathBuf {
            let s = lock(&self.svc);
            let e = enrollment_for(&s.settings_get(), &names(&self.path)).cloned().unwrap();
            blob_path(&s.biometric_dir(), &e.id)
        }
    }

    #[test]
    fn enrol_then_unlock_without_the_password() {
        let t = T::new();
        assert!(!t.enrolled());
        t.enroll();
        assert!(t.enrolled());
        assert_eq!(t.fake.names().len(), 1);
        assert_eq!(t.blobs(), 1);
        assert!(t.fake.prompts.lock().unwrap()[0].contains("das Entsperren des Tresors „team“ einrichten"));
        t.lock_vault();
        let mut forgot = false;
        let r = unlock(&t.svc, t.bio(), &t.path, "en", || forgot = true).unwrap();
        assert!(forgot, "the previous vault's secrets are forgotten first");
        assert!(r.status.unlocked);
        assert!(t.fake.prompts.lock().unwrap()[1].contains("unlock the vault “team”"));
        // Survives a restart: a new service reading the same settings.
        t.lock_vault();
        let data = lock(&t.svc).biometric_dir().parent().unwrap().to_path_buf();
        let fresh = Mutex::new(VaultService::new(data, Some(KdfParams::MIN)));
        assert!(unlock(&fresh, t.bio(), &t.path, "en", || {}).unwrap().status.unlocked);
    }

    #[test]
    fn enrolment_needs_the_right_password_and_an_open_vault() {
        let t = T::new();
        let e = enroll(&t.svc, t.bio(), "wrong", "en").unwrap_err();
        assert_eq!(e.code, "vault.wrong_password");
        assert!(t.fake.prompts.lock().unwrap().is_empty(), "no prompt before the password is checked");
        t.lock_vault();
        assert_eq!(enroll(&t.svc, t.bio(), "master", "en").unwrap_err().code, "vault.locked");
        assert!(!t.enrolled());
        assert_eq!(t.blobs(), 0);
    }

    #[test]
    fn nothing_secret_in_the_settings() {
        let t = T::new();
        t.enroll();
        let data = lock(&t.svc).biometric_dir().parent().unwrap().to_path_buf();
        let json = fs::read_to_string(data.join("settings.json")).unwrap();
        assert!(json.contains("\"biometric\""));
        assert!(!json.contains("master"));
        let key = t.svc.lock().unwrap().biometric_target().unwrap().check.unlock_key("master").unwrap();
        assert!(!json.contains(&hex(key.expose())));
        let blob = fs::read(t.blob_file()).unwrap();
        assert!(!blob.windows(32).any(|w| w == key.expose()), "the key is never on disk in the clear");
    }

    #[test]
    fn a_cancelled_prompt_keeps_the_enrolment() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        t.fake.fail_next(BioError::Canceled);
        assert_eq!(t.unlock().unwrap_err().code, "biometric.canceled");
        t.fake.fail_next(BioError::Locked);
        assert_eq!(t.unlock().unwrap_err().code, "biometric.locked");
        t.fake.fail_next(BioError::Failed("x".into()));
        assert_eq!(t.unlock().unwrap_err().code, "biometric.failed");
        assert!(t.enrolled());
        assert!(t.unlock().is_ok());
    }

    #[test]
    fn a_cancelled_enrolment_leaves_nothing() {
        let t = T::new();
        t.fake.fail_next(BioError::Canceled);
        assert_eq!(enroll(&t.svc, t.bio(), "master", "en").unwrap_err().code, "biometric.canceled");
        assert!(!t.enrolled());
        assert_eq!(t.blobs(), 0);
    }

    #[test]
    fn a_password_change_here_drops_the_enrolment() {
        let t = T::new();
        t.enroll();
        lock(&t.svc).vault_change_password("master", "new master").unwrap();
        assert!(drop_stale(&t.svc, t.bio()));
        assert!(!t.enrolled());
        assert!(t.fake.names().is_empty(), "the platform credential is deleted");
        assert_eq!(t.blobs(), 0);
        assert!(!drop_stale(&t.svc, t.bio()));
    }

    #[test]
    fn a_colleagues_password_change_is_detected_before_any_prompt() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        // A colleague (another PC) changes the master password.
        let mut theirs = UnlockedVault::open(&t.path, "master").unwrap();
        theirs.change_password("their new password", KdfParams::MIN).unwrap();
        let prompts = t.fake.prompts.lock().unwrap().len();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.stale");
        assert_eq!(t.fake.prompts.lock().unwrap().len(), prompts, "no prompt for a key that cannot fit");
        assert!(!t.enrolled());
        assert!(t.fake.names().is_empty());
        assert_eq!(t.blobs(), 0);
        assert_eq!(t.unlock().unwrap_err().code, "biometric.not_enrolled");
        // The password still works as always.
        assert!(lock(&t.svc).vault_open(&t.path, "their new password").is_ok());
    }

    #[test]
    fn disabling_removes_credential_blob_and_entry() {
        let t = T::new();
        t.enroll();
        disable(&t.svc, t.bio()).unwrap();
        assert!(!t.enrolled());
        assert!(t.fake.names().is_empty());
        assert_eq!(t.blobs(), 0);
        t.lock_vault();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.not_enrolled");
    }

    #[test]
    fn enrolling_again_replaces_the_earlier_one() {
        let t = T::new();
        t.enroll();
        t.enroll();
        assert_eq!(t.fake.names().len(), 1);
        assert_eq!(t.blobs(), 1);
        t.lock_vault();
        assert!(t.unlock().is_ok());
    }

    #[test]
    fn a_tampered_blob_is_removed_and_the_password_still_works() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        let p = t.blob_file();
        let mut b = fs::read(&p).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        fs::write(&p, b).unwrap();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.invalid");
        assert!(!t.enrolled());
        assert!(t.fake.names().is_empty());
        assert!(lock(&t.svc).vault_open(&t.path, "master").is_ok());
    }

    #[test]
    fn a_blob_of_another_vault_does_not_open_this_one() {
        let a = T::new();
        a.enroll();
        // A second vault on the same PC (same data folder), enrolled too.
        let other = a.path.with_file_name("other.rmvault");
        lock(&a.svc).vault_create(&other, "other").unwrap();
        enroll(&a.svc, a.bio(), "other", "en").unwrap();
        a.lock_vault();
        // Put the other vault's blob where this vault's is expected.
        let s = lock(&a.svc);
        let settings = s.settings_get();
        let mine = enrollment_for(&settings, &names(&a.path)).unwrap();
        let theirs = enrollment_for(&settings, &names(&other)).unwrap();
        let dir = s.biometric_dir();
        drop(s);
        fs::copy(blob_path(&dir, &theirs.id), blob_path(&dir, &mine.id)).unwrap();
        assert_eq!(a.unlock().unwrap_err().code, "biometric.invalid");
        assert!(!a.enrolled());
        // The other vault keeps its own.
        assert!(unlock(&a.svc, a.bio(), &other, "en", || {}).is_ok());
    }

    #[test]
    fn a_replaced_platform_credential_is_invalid() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        // Windows Hello reset and the key made again: another secret under the same name.
        for v in t.fake.credentials.lock().unwrap().values_mut() {
            v[0] ^= 1;
        }
        assert_eq!(t.unlock().unwrap_err().code, "biometric.invalid");
        assert!(!t.enrolled());
        // A deleted one likewise.
        t.enroll_after_unlock();
        t.lock_vault();
        t.fake.credentials.lock().unwrap().clear();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.invalid");
        assert!(!t.enrolled());
    }

    impl T {
        fn enroll_after_unlock(&self) {
            lock(&self.svc).vault_open(&self.path, "master").unwrap();
            self.enroll();
        }
    }

    #[test]
    fn a_rolled_back_file_is_refused_before_any_prompt() {
        let t = T::new();
        let old = fs::read(&t.path).unwrap();
        lock(&t.svc).folder_save(None, None, "x".into(), None, None).unwrap();
        t.enroll();
        t.lock_vault();
        fs::write(&t.path, &old).unwrap();
        let e = t.unlock().unwrap_err();
        assert_eq!(e.code, "vault.rolled_back");
        assert_eq!(e.other_key, Some(false));
        assert!(t.fake.prompts.lock().unwrap().len() == 1, "only the enrolment prompted");
        assert!(t.enrolled(), "a rollback does not touch the enrolment");
    }

    #[test]
    fn a_revision_no_vault_gets_to_is_refused_before_any_prompt() {
        for password in ["master", "other"] {
            let t = T::new();
            t.enroll();
            t.lock_vault();
            // With another key, too: that is no news about the master password.
            if password == "other" {
                UnlockedVault::rekey_file(&t.path, "master", password, KdfParams::MIN).unwrap();
            }
            UnlockedVault::set_revision_of(&t.path, password, 1 << 40).unwrap();
            assert_eq!(t.unlock().unwrap_err().code, "vault.corrupt", "{password}");
            assert_eq!(t.fake.prompts.lock().unwrap().len(), 1, "only the enrolment prompted: {password}");
            assert!(t.enrolled(), "{password}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_file_is_refused_like_the_older_file() {
        use std::os::unix::fs::symlink;
        for (through_a_linked_folder, while_prompting) in [(false, false), (true, false), (false, true), (true, true)] {
            let case = format!("linked: {through_a_linked_folder}, while prompting: {while_prompting}");
            let mut t = T::new();
            let (file, older) = (t.path.clone(), t.path.with_file_name("older.rmvault"));
            fs::copy(&file, &older).unwrap();
            if through_a_linked_folder {
                let dir = t._dir.path().join("linked");
                symlink(t._dir.path(), &dir).unwrap();
                t.path = dir.join("team.rmvault");
                lock(&t.svc).vault_open(&t.path, "master").unwrap();
            }
            lock(&t.svc).folder_save(None, None, "x".into(), None, None).unwrap();
            t.enroll();
            t.lock_vault();
            let exchange = || {
                fs::remove_file(&file).unwrap();
                symlink(&older, &file).unwrap();
            };
            if !while_prompting {
                exchange();
            }
            // `before_open` runs right after the prompt.
            let e = unlock(&t.svc, t.bio(), &t.path, "en", || while_prompting.then(exchange)).unwrap_err();
            assert_eq!(e.code, "vault.rolled_back", "{case}");
            assert!(t.enrolled(), "{case}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_enrolment_goes_under_every_name_of_the_file() {
        use std::os::unix::fs::symlink;
        for (enrolled_through_link, forget_the_mark) in [(false, false), (true, false), (true, true)] {
            let case = format!("{enrolled_through_link}, {forget_the_mark}");
            let mut t = T::new();
            let dir = t._dir.path().join("linked");
            symlink(t._dir.path(), &dir).unwrap();
            let (file, link) = (t.path.clone(), dir.join("team.rmvault"));
            t.path = link.clone();
            if enrolled_through_link {
                lock(&t.svc).vault_open(&link, "master").unwrap();
            }
            t.enroll();
            assert!(t.enrolled(), "found by the resolved name, as RAK 1.9.4 kept it: {case}");
            t.lock_vault();
            assert!(t.unlock().is_ok(), "{case}");
            // Turned off for the file opened by its other name.
            if forget_the_mark {
                t.lock_vault();
                forget_mark(&t.svc, t.bio(), &file).unwrap();
            } else {
                lock(&t.svc).vault_open(&file, "master").unwrap();
                disable(&t.svc, t.bio()).unwrap();
            }
            assert!(!t.enrolled(), "{case}");
            assert!(lock(&t.svc).settings_get().biometric.is_empty(), "{case}");
            assert!(t.fake.names().is_empty(), "{case}");
            assert_eq!(t.blobs(), 0, "{case}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_drive_letter_may_change_between_two_enrolled_vaults() {
        use crate::service::test_support::points_to;
        let mut t = T::new();
        let [z, a, b] = ["z", "a", "b"].map(|d| t._dir.path().join(d));
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        t.path = z.join("team.rmvault");
        // B is opened there first and has more revisions than A: its enrolment, too, is only found
        // where the letter leads to it.
        for (site, password, folders) in [(&b, "masterb", 3), (&a, "master", 0)] {
            points_to(&z, site);
            let mut other = VaultService::new(t._dir.path().join(format!("data-{password}")), Some(KdfParams::MIN));
            other.vault_create(&t.path, password).unwrap();
            for i in 0..folders {
                other.folder_save(None, None, i.to_string(), None, None).unwrap();
            }
            other.vault_lock();
            lock(&t.svc).vault_open(&site.join("team.rmvault"), password).unwrap();
        }
        let expect = |site: &Path, known: bool| {
            t.lock_vault();
            points_to(&z, site);
            assert_eq!(t.enrolled(), known, "{site:?}");
            assert_eq!(t.unlock().map(|_| ()).map_err(|e| e.code), if known { Ok(()) } else { Err("biometric.not_enrolled".into()) });
        };
        lock(&t.svc).vault_open(&t.path, "master").unwrap();
        t.enroll();
        expect(&a, true);
        expect(&b, false);
        // Opened with its password: the enrolment for A is not this vault's, so not a stale one.
        lock(&t.svc).vault_open(&t.path, "masterb").unwrap();
        assert!(!drop_stale(&t.svc, t.bio()));
        enroll(&t.svc, t.bio(), "masterb", "de").unwrap();
        assert_eq!(t.fake.names().len(), 2);
        for _ in 0..2 {
            expect(&a, true);
            expect(&b, true);
        }
        // Turned off for B alone, by its own path.
        t.lock_vault();
        lock(&t.svc).vault_open(&b.join("team.rmvault"), "masterb").unwrap();
        disable(&t.svc, t.bio()).unwrap();
        expect(&b, false);
        expect(&a, true);
        // "Forget the stored state" where the letter leads to B: A's mark there goes, so does its
        // enrolment.
        t.lock_vault();
        points_to(&z, &b);
        forget_mark(&t.svc, t.bio(), &t.path).unwrap();
        assert!(t.fake.names().is_empty());
        assert_eq!(t.blobs(), 0);
    }

    #[test]
    fn a_settings_reset_is_acknowledged_first_and_refused_before_any_prompt() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        // A mark entry that does not read: the protection was lost, the enrolment was not.
        let data = lock(&t.svc).biometric_dir().parent().unwrap().to_path_buf();
        let file = data.join("settings.json");
        let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        json["marks"]["broken"] = serde_json::json!(5);
        fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();
        let fresh = Mutex::new(VaultService::new(data, Some(KdfParams::MIN)));
        assert!(lock(&fresh).settings_get().settings_reset.is_some());
        let e = unlock(&fresh, t.bio(), &t.path, "en", || ()).unwrap_err();
        assert_eq!(e.code, "vault.settings_reset_unconfirmed");
        assert_eq!(t.fake.prompts.lock().unwrap().len(), 1, "only the enrolment prompted");
        lock(&fresh).settings_reset_acknowledge();
        assert!(unlock(&fresh, t.bio(), &t.path, "en", || ()).unwrap().status.unlocked);
    }

    #[test]
    fn failed_key_opens_count_like_wrong_passwords() {
        // The back-off is the password path's: a biometric unlock passes through it.
        let t = T::new();
        t.enroll();
        t.lock_vault();
        assert!(lock(&t.svc).vault_open(&t.path, "nope").is_err());
        assert_eq!(lock(&t.svc).failed_attempts(), 1);
        assert!(t.unlock().is_ok());
        assert_eq!(lock(&t.svc).failed_attempts(), 0);
    }

    #[test]
    fn unsupported_platform_hides_everything() {
        let t = T::new();
        let none = super::super::Unsupported;
        assert_eq!(
            status(&t.svc, &none, None),
            BiometricStatus { method: None, availability: Availability::Unsupported, enrolled: false }
        );
        assert_eq!(enroll(&t.svc, &none, "master", "en").unwrap_err().code, "biometric.unsupported");
    }

    #[test]
    fn status_of_the_open_vault() {
        let t = T::new();
        assert!(!status(&t.svc, t.bio(), None).enrolled);
        t.enroll();
        let s = status(&t.svc, t.bio(), None);
        assert_eq!((s.method, s.availability, s.enrolled), (Some(Method::WindowsHello), Availability::Available, true));
    }

    #[test]
    fn settings_from_the_ui_cannot_add_or_drop_enrolments() {
        let t = T::new();
        t.enroll();
        let mut from_ui = lock(&t.svc).settings_get();
        from_ui.biometric.clear();
        lock(&t.svc).settings_set(from_ui).unwrap();
        assert!(t.enrolled());
    }

    /// A colleague changes the master password; the file from before, saved on with the retired
    /// one until its revision is above the genuine file's.
    fn planted_with_the_retired_password(t: &T) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old.rmvault");
        fs::copy(&t.path, &old).unwrap();
        let mut theirs = UnlockedVault::open(&t.path, "master").unwrap();
        theirs.change_password("their new password", KdfParams::MIN).unwrap();
        let mut forger = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        forger.vault_open(&old, "master").unwrap();
        for i in 0..5 {
            forger.folder_save(None, None, format!("planted {i}"), None, None).unwrap();
        }
        let planted = fs::read(&old).unwrap();
        assert!(rm_vault::peek(&planted).unwrap().revision > theirs.floor().revision);
        planted
    }

    #[test]
    fn a_file_with_a_retired_password_is_stale_once_the_new_one_was_typed() {
        // Enrolled before the colleague's change, then unlocked by typing the new password: the
        // enrolment for the retired key must not open a file someone puts there with it. Nor where
        // the mark does not count for that file, because the vault had a far higher revision.
        for raised in [false, true] {
            let t = T::new();
            t.enroll();
            t.lock_vault();
            let planted = planted_with_the_retired_password(&t);
            if raised {
                UnlockedVault::set_revision_of(&t.path, "their new password", 1 << 32).unwrap();
            }
            lock(&t.svc).vault_open(&t.path, "their new password").unwrap();
            t.lock_vault();
            fs::write(&t.path, &planted).unwrap();
            assert_eq!(lock(&t.svc).vault_open(&t.path, "their new password").unwrap_err().code, "vault.wrong_password");
            assert_eq!(t.unlock().unwrap_err().code, "biometric.stale", "raised: {raised}");
            assert_eq!(t.fake.prompts.lock().unwrap().len(), 1, "only the enrolment prompted");
            assert!(!t.enrolled());
            assert!(t.fake.names().is_empty());
            assert_eq!(t.blobs(), 0);
        }
    }

    #[test]
    fn the_new_password_drops_the_enrolment_typed_or_on_reload() {
        for reload in [false, true] {
            let t = T::new();
            t.enroll();
            if !reload {
                t.lock_vault();
            }
            let mut theirs = UnlockedVault::open(&t.path, "master").unwrap();
            theirs.change_password("their new password", KdfParams::MIN).unwrap();
            if reload {
                lock(&t.svc).vault_reload("their new password").unwrap();
            } else {
                lock(&t.svc).vault_open(&t.path, "their new password").unwrap();
            }
            assert!(drop_stale(&t.svc, t.bio()), "reload: {reload}");
            assert!(!t.enrolled());
            assert!(t.fake.names().is_empty());
            // Turned on again it works for the new key, also after a colleague's next save.
            enroll(&t.svc, t.bio(), "their new password", "en").unwrap();
            t.lock_vault();
            theirs.save().unwrap();
            assert!(t.unlock().is_ok(), "reload: {reload}");
            assert!(!drop_stale(&t.svc, t.bio()));
        }
    }

    #[test]
    fn forgetting_the_mark_turns_biometric_unlock_off() {
        // The vault was made anew with another password (elsewhere): its revision is low, so
        // even the unchanged old file is above the mark the new one gets.
        let t = T::new();
        lock(&t.svc).folder_save(None, None, "x".into(), None, None).unwrap();
        t.enroll();
        t.lock_vault();
        let old = fs::read(&t.path).unwrap();
        fs::remove_file(&t.path).unwrap();
        UnlockedVault::create(&t.path, "another", KdfParams::MIN).unwrap();
        assert_eq!(lock(&t.svc).vault_open(&t.path, "another").unwrap_err().code, "vault.rolled_back");
        forget_mark(&t.svc, t.bio(), &t.path).unwrap();
        assert!(!t.enrolled());
        assert!(t.fake.names().is_empty(), "the platform credential is deleted");
        assert_eq!(t.blobs(), 0);
        lock(&t.svc).vault_open(&t.path, "another").unwrap();
        t.lock_vault();
        fs::write(&t.path, &old).unwrap();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.not_enrolled");
    }

    #[test]
    fn a_new_vault_at_the_same_path_is_stale() {
        let t = T::new();
        t.enroll();
        t.lock_vault();
        fs::remove_file(&t.path).unwrap();
        lock(&t.svc).vault_create(&t.path, "another").unwrap();
        t.lock_vault();
        assert_eq!(t.unlock().unwrap_err().code, "biometric.stale");
    }
}
