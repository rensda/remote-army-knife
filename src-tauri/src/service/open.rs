//! Vault lifecycle: status, create, open, recovery copies, lock, password change, export.

use super::*;

impl VaultService {
    pub fn vault_status(&self) -> VaultStatus {
        match &self.vault {
            Some(v) => VaultStatus {
                unlocked: true,
                path: Some(v.path().to_string_lossy().into_owned()),
                name: v.path().file_stem().map(|s| s.to_string_lossy().into_owned()),
                recovery: self.recovery_path(),
                unsaved: self.unsaved,
                audit_warning: self.audit_warning.clone(),
                settings_reset: self.settings.settings_reset.clone(),
            },
            None => VaultStatus {
                unlocked: false,
                path: None,
                name: None,
                recovery: self.recovery_path(),
                unsaved: false,
                audit_warning: None,
                settings_reset: self.settings.settings_reset.clone(),
            },
        }
    }

    /// The user saw that the settings could not be read and their protection was reset
    /// ([`Settings::settings_reset`]): vaults open again, each one this PC has no mark for as
    /// a first contact. Kept in the settings, if they can be written.
    pub fn settings_reset_acknowledge(&mut self) {
        if self.settings.settings_reset.take().is_some() {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    pub fn vault_create(&mut self, path: &Path, password: &str) -> Res<VaultStatus> {
        self.vault_lock();
        // A team vault from the start: nobody with an older RAK has used it yet.
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        let v = UnlockedVault::create_with(path, password, self.kdf(), data)?;
        let _ = lockfile::write(v.file(), lock_host());
        self.install(v);
        self.failed_attempts = 0;
        // A new file: the marks of whatever lay at this path before do not apply to it, nor
        // what this PC confirmed there.
        let names = VaultNames::resolve(path).unwrap_or_else(|_| VaultNames::given(path));
        for name in names.iter() {
            self.settings.forget_marks_of_path(name);
            self.settings.forget_legacy_baseline(name);
        }
        self.mark_names = Some(names);
        self.raise_mark();
        self.adopt_bindings();
        self.adopt_insecure_acks();
        // The new vault knows no keys yet; those of an earlier vault at this path are not its own.
        for scope in self.pin_scopes() {
            self.settings.key_pins.remove(&scope);
        }
        self.check_audit();
        self.remember(path);
        Ok(self.vault_status())
    }

    /// Open the vault file at `path`. Is it below this PC's high-water mark for that file,
    /// `vault.rolled_back` (`file`, `mark`, `otherKey`) is told from its header before the
    /// password is tried; see [`Self::vault_open_accept_older`]. Without a mark (first
    /// contact) nothing is checked and the mark is created.
    pub fn vault_open(&mut self, path: &Path, password: &str) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, password, None)
    }

    /// The user chose to take over a file below the mark (`vault.rolled_back` with
    /// `otherKey: false`) at revision `expected_revision`, the `file` they confirmed: it is
    /// opened and at once written back above the mark (current key, revision mark + 1), so
    /// the other PCs take it as the newest state. A file below the mark at another revision
    /// (put there since) or with another key (an earlier master password) is refused with
    /// `vault.rolled_back` and its values now. Should the write-back fail, the vault is not
    /// left open.
    pub fn vault_open_accept_older(&mut self, path: &Path, password: &str, expected_revision: u64) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, password, Some(expected_revision))
    }

    /// [`Self::vault_open`] (`accept_revision`: [`Self::vault_open_accept_older`]) with the
    /// service behind `svc`: the back-off delay and the key derivation run without its lock
    /// (see [`unlock_outside`]). The current vault is locked first. Attempts must not overlap
    /// (the caller serialises them), so each one waits the back-off of the failures before it.
    ///
    /// A recovery copy in this PC's own data folder opens at any revision the first time: RAK 1.9.5
    /// and older gave it that of the vault, also a raised one. A mark of the file still counts (a
    /// link there may lead to the vault), and the mark made then is the copy's own
    /// ([`mark_key`](crate::settings::mark_key)).
    pub fn open_outside<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        password: &str,
        accept_revision: Option<u64>,
    ) -> Res<OpenResult> {
        let own_copy = path.parent() == Some(svc().recovery_dir().as_path());
        let open = |marks: &FileMarks| {
            let floor = |file: &Floor| marks.floor_for(file).or(own_copy.then_some(*file));
            UnlockedVault::open_above_by(path, password, floor, accept_revision)
        };
        Self::open_outside_by(svc, path, VaultNames::resolve_patiently(path), accept_revision, open)
    }

    /// The way of every open of the file at `path`, whose names are `names`: `open` reads and
    /// decrypts it, checked against the mark that applies to it ([`FileMarks::floor_for`]). The
    /// names are resolved without the service lock (on a share this may take a moment), and again
    /// after the read: a file that became another one meanwhile is checked against the marks of
    /// that one.
    pub(super) fn open_outside_by<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        names: std::io::Result<VaultNames>,
        accept_revision: Option<u64>,
        open: impl Fn(&FileMarks) -> Result<UnlockedVault, VaultError>,
    ) -> Res<OpenResult> {
        let names = RefCell::new(names);
        unlock_outside(
            svc,
            |s| s.open_begin(&names.borrow()),
            |plan| {
                std::thread::sleep(plan.delay);
                let opened = open(&plan.marks);
                // Any other failure ends the open: whatever lies there now, nothing is taken from it.
                if matches!(opened, Ok(_) | Err(VaultError::RolledBack { .. })) {
                    *names.borrow_mut() = VaultNames::resolve_patiently(path);
                }
                opened
            },
            |s, plan, opened| s.open_finish(path, &names.borrow(), accept_revision, plan, opened),
        )
    }

    fn open_begin(&mut self, names: &std::io::Result<VaultNames>) -> Res<OpenPlan> {
        self.vault_lock();
        // Without its marks and confirmed targets this PC would take the file and its targets
        // as they are, without a word: the user acknowledges that first.
        if self.settings.settings_reset.is_some() {
            return Err(CommandError::new("vault.settings_reset_unconfirmed"));
        }
        let names = match names {
            Ok(names) => names.clone(),
            Err(e) => return Err(VaultError::Io(e.kind().into()).into()),
        };
        let (marks, delay) = (self.settings.marks_of(&names), backoff(self.failed_attempts));
        Ok(OpenPlan { names, marks, delay, epoch: self.epoch })
    }

    /// Install the vault opened without the lock, if the service still holds no vault, the file
    /// still has the names it had before it was read (`names`: those now) and its marks are still
    /// those it was checked against. A wrong password counts in any case.
    fn open_finish(
        &mut self,
        path: &Path,
        names: &std::io::Result<VaultNames>,
        accept_revision: Option<u64>,
        plan: OpenPlan,
        opened: Result<UnlockedVault, VaultError>,
    ) -> Unlocked<OpenResult> {
        let v = match opened {
            // Told from the header: no password was tried.
            Err(VaultError::RolledBack { .. }) | Ok(_) if self.epoch != plan.epoch => {
                // Locked meanwhile (nothing is installed), or another vault was opened or created
                // meanwhile (it stays).
                return Unlocked::Done(Err(CommandError::new("vault.changed_meanwhile")));
            }
            // The path leads to another file since the marks were looked up, or a mark was raised
            // or forgotten meanwhile: the file is checked against them again.
            Err(VaultError::RolledBack { .. }) | Ok(_)
                if names.as_ref().ok() != Some(&plan.names) || self.settings.marks_of(&plan.names) != plan.marks =>
            {
                return Unlocked::Again;
            }
            Err(e @ VaultError::RolledBack { .. }) => return Unlocked::Done(Err(e.into())),
            Err(e) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                return Unlocked::Done(Err(e.into()));
            }
            Ok(v) => v,
        };
        self.failed_attempts = 0;
        self.mark_names = Some(plan.marks.names_for(&v.key_fingerprint()));
        let lock_holder = lock_notice(v.file(), rm_vault::now_ms(), crate::platform::process_alive);
        let _ = lockfile::write(v.file(), lock_host());
        self.install(v);
        self.raise_mark();
        self.adopt_bindings();
        self.adopt_insecure_acks();
        self.check_audit();
        if self.settings.pending_recovery.as_deref() == Some(path) {
            self.settings.pending_recovery = None;
        }
        self.remember(path);
        let opened = OpenResult { status: self.vault_status(), lock_holder };
        if accept_revision.is_none() {
            return Unlocked::Done(Ok(opened));
        }
        if let Err((e, _)) = self.write_with(|v| v.write_back()) {
            self.unsaved = false; // the file's own state: nothing to keep in a recovery copy
            self.vault_lock();
            return Unlocked::Done(Err(e));
        }
        Unlocked::Done(Ok(OpenResult { status: self.vault_status(), ..opened }))
    }

    /// What a reload, reopen or password change of the open vault derives its key against.
    pub(super) fn key_plan(&self) -> Res<KeyPlan> {
        let v = self.vault()?;
        Ok(KeyPlan { path: v.file().to_path_buf(), floor: v.floor(), key: v.key_fingerprint(), epoch: self.epoch })
    }

    /// After a derivation without the lock for `plan`: `Some` to stop with, when the vault it
    /// began with was locked (`vault.locked`) or replaced (`vault.changed_meanwhile`) meanwhile.
    pub(super) fn key_plan_gone(&self, plan: &KeyPlan) -> Option<CommandError> {
        match &self.vault {
            _ if self.epoch == plan.epoch => None,
            None => Some(CommandError::locked()),
            Some(_) => Some(CommandError::new("vault.changed_meanwhile")),
        }
    }

    fn recovery_path(&self) -> Option<String> {
        self.settings.pending_recovery.as_ref().filter(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
    }

    fn recovery_dir(&self) -> PathBuf {
        self.data_dir.join("recovery")
    }

    /// The user saw the recovery notice and does not want it any more (the copy stays).
    pub fn recovery_dismiss(&mut self) {
        if self.settings.pending_recovery.take().is_some() {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// A free name `<stem>-<secs>[-n].rmvault` in `dir`.
    fn recovery_name(dir: &Path, stem: &str) -> PathBuf {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        (0u32..)
            .map(|n| if n == 0 { format!("{stem}-{secs}.rmvault") } else { format!("{stem}-{secs}-{n}.rmvault") })
            .map(|name| dir.join(name))
            .find(|p| !p.exists())
            .expect("one of 2^32 numbered names is unused")
    }

    /// Whether a save converted the vault file to format 4 since the last call.
    pub fn take_format_raised(&mut self) -> bool {
        std::mem::take(&mut self.format_raised)
    }

    /// Forget the decrypted vault (the data key is wiped on drop). Changes that could not
    /// be saved are kept first in `<data dir>/recovery/<name>-<time>.rmvault`, encrypted
    /// like the vault itself, instead of being lost silently.
    pub fn vault_lock(&mut self) {
        self.copy_bindings_by_name();
        self.rolled_back = false;
        self.upgrade_declined = false;
        self.upgrade_pending = false;
        self.format4_pending = false;
        self.format4_accepted = false;
        self.format_raised = false;
        self.audit_warning = None;
        self.conflicts.clear();
        self.deletes_in_conflict.clear();
        self.restored.clear();
        self.mark_names = None;
        self.picked_backup = None;
        self.bound_scope = None;
        self.import_pending = None;
        // Also without a vault: an open deriving its key right now must not install it afterwards.
        self.epoch = self.epoch.wrapping_add(1);
        self.unlocked.store(false, Ordering::SeqCst);
        if let Some(v) = self.vault.take() {
            if std::mem::take(&mut self.unsaved) {
                // The data folder first; if that fails, next to the vault itself.
                let dirs = [self.recovery_dir(), v.path().parent().map(Path::to_path_buf).unwrap_or_default()];
                let saved = dirs.iter().find_map(|dir| {
                    let dest = Self::recovery_name(dir, &copy_name(v.path()));
                    (std::fs::create_dir_all(dir).is_ok() && v.save_recovery_copy(&dest).is_ok()).then_some(dest)
                });
                if let Some(dest) = saved {
                    self.settings.pending_recovery = Some(dest);
                    let _ = self.settings.save(&self.data_dir);
                }
            }
            let file = v.file().to_path_buf();
            // Before the share is asked again: a slow one must not keep the vault in memory.
            drop(v);
            lockfile::remove(&file, lock_host());
        }
    }

    pub fn vault_change_password(&mut self, old: &str, new: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::change_password_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), old, new)
    }

    /// [`Self::vault_change_password`] with the service behind `svc`: checking the old
    /// password, calibrating and deriving the new key, and re-encrypting the recovery copies
    /// run without its lock (see [`unlock_outside`]). `vault.backup_not_rotated`,
    /// `vault.copy_not_rotated` and `vault.backup_and_copy_not_rotated`: the vault has the new
    /// password, but the `.bak`, a recovery copy or both may still open with the old one.
    pub fn change_password_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, old: &str, new: &str) -> Res<()> {
        let rekey = unlock_outside(
            svc,
            |s| s.change_password_begin(),
            |(plan, kdf)| -> Result<(NewKey, KdfParams), VaultError> {
                // The old password is checked against the file; one below the mark is not even tried.
                UnlockedVault::open_above(&plan.path, old, Some(plan.floor), None)?;
                let kdf = kdf.unwrap_or_else(|| KdfParams::calibrate(Duration::from_millis(1000)));
                Ok((NewKey::derive(new, kdf)?, kdf))
            },
            |s, (plan, _), derived| s.change_password_finish(plan, derived),
        )?;
        match (rekey.copies(old, new), rekey.changed) {
            (true, changed) => changed.map_err(Into::into),
            (false, Ok(())) => Err(CommandError::new("vault.copy_not_rotated")),
            (false, Err(_)) => Err(CommandError::new("vault.backup_and_copy_not_rotated")),
        }
    }

    fn change_password_begin(&mut self) -> Res<(KeyPlan, Option<KdfParams>)> {
        self.format4_first()?;
        Ok((self.key_plan()?, self.kdf_override))
    }

    fn change_password_finish(&mut self, plan: KeyPlan, derived: Result<(NewKey, KdfParams), VaultError>) -> Unlocked<Rekey> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        // A colleague's new password was taken over meanwhile: the old one is checked again.
        if self.vault.as_ref().map(UnlockedVault::key_fingerprint) != Some(plan.key) {
            return Unlocked::Again;
        }
        let (key, kdf) = match derived {
            Ok(k) => k,
            Err(e) => return Unlocked::Done(Err(self.vault_error(e))),
        };
        let own = self.recovery_dir();
        let Some(v) = self.vault.as_mut() else { return Unlocked::Done(Err(CommandError::locked())) };
        // Where [`Self::vault_lock`] keeps a copy if it cannot write to the data folder.
        let beside = [Some(v.path()), Some(v.file()), self.settings.pending_recovery.as_deref()];
        let beside = beside.into_iter().flatten().filter_map(Path::parent).filter(|dir| *dir != own);
        let beside = beside.map(Path::to_path_buf).collect();
        let names = [v.path(), v.file()].map(copy_name).to_vec();
        let version_before = v.file_version();
        let changed = v.change_password_to(key);
        let new_key = v.key_fingerprint();
        // Rewriting the file makes it format 4 (also with `vault.backup_not_rotated`).
        self.format_raised |= format_was_raised(version_before, v.file_version());
        // Also after `vault.backup_not_rotated`: the file uses the new key already.
        self.raise_mark();
        match changed {
            Ok(()) => self.check_audit(),
            // The copies are seen to all the same: a later change does not find them again.
            Err(VaultError::BackupNotRotated) => {}
            Err(e) => return Unlocked::Done(Err(self.vault_error(e))),
        }
        Unlocked::Done(Ok(Rekey { old_key: plan.key, new_key, kdf, own, beside, names, changed }))
    }

    pub fn vault_export(&self, dest: &Path) -> Res<()> {
        self.vault()?.export_backup(dest).map_err(Into::into)
    }

    pub fn vault_save_as_copy(&self, dest: &Path) -> Res<()> {
        self.vault()?.save_as_copy(dest).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    #[test]
    fn create_reports_status_and_remembers_vault() {
        let f = unlocked();
        let st = f.svc.vault_status();
        assert!(st.unlocked);
        assert_eq!(st.name.as_deref(), Some("main"));
        assert_eq!(f.svc.settings_get().recent_vaults.len(), 1);
        assert!(lockfile::read(&f.vault_dir.join("main.rmvault")).is_some());
    }

    #[test]
    fn operations_when_locked_return_vault_locked() {
        let mut f = unlocked();
        f.svc.vault_lock();
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(f.svc.tree().unwrap_err().code, "vault.locked");
        assert_eq!(f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err().code, "vault.locked");
        assert!(lockfile::read(&f.vault_dir.join("main.rmvault")).is_none());
    }

    #[test]
    fn opening_second_vault_locks_first() {
        let mut f = unlocked();
        let a = f.vault_dir.join("main.rmvault");
        let b = f.vault_dir.join("second.rmvault");
        f.svc.vault_create(&b, "other").unwrap();
        f.svc.vault_open(&a, "master").unwrap();
        f.svc.vault_open(&b, "other").unwrap();
        assert!(lockfile::read(&a).is_none());
        assert_eq!(f.svc.vault_status().path.as_deref(), Some(b.to_string_lossy().as_ref()));
    }

    /// Lock the vault, put `lock` as its lock file and unlock again: what does unlocking say?
    fn reopen_with_lock(lock: &str) -> (Fixture, Option<LockHolderDto>) {
        let mut f = unlocked();
        let p = f.path();
        f.svc.vault_lock();
        fs::write(lockfile::lock_path(&p), lock).unwrap();
        let h = f.svc.vault_open(&p, "master").unwrap().lock_holder;
        (f, h)
    }

    #[test]
    fn open_reports_a_two_line_lock_as_legacy_with_the_file_time() {
        let mut f = unlocked();
        let p = f.path();
        f.svc.vault_lock();
        fs::write(lockfile::lock_path(&p), "OTHER-PC\n4242\n").unwrap();
        let written = lockfile::modified_ms(&p);
        let h = f.svc.vault_open(&p, "master").unwrap().lock_holder.unwrap();
        assert_eq!((h.host.as_str(), h.pid, h.state, h.at), ("OTHER-PC", 4242, LockState::Legacy, written));
        assert!(written.is_some());
    }

    #[test]
    fn open_reports_a_fresh_foreign_lock_as_open() {
        let (_f, h) = reopen_with_lock(&format!("OTHER-PC\n4242\n{}\n", rm_vault::now_ms()));
        let h = h.unwrap();
        assert_eq!((h.host.as_str(), h.state), ("OTHER-PC", LockState::Open));
        assert!(h.at.is_some());
    }

    #[test]
    fn open_reports_an_old_foreign_lock_as_stale() {
        let at = rm_vault::now_ms() - 20 * 60 * 1000;
        let (_f, h) = reopen_with_lock(&format!("OTHER-PC\n4242\n{at}\n"));
        let h = h.unwrap();
        assert_eq!((h.state, h.at), (LockState::Stale, Some(at)));
    }

    #[test]
    fn open_writes_its_own_lock_with_a_time() {
        let (f, _) = reopen_with_lock("OTHER-PC\n4242\n");
        let h = lockfile::read(&f.path()).unwrap();
        assert_eq!(h.host, lock_host());
        assert!(h.at.is_some());
    }

    #[test]
    fn wrong_password_counts_failures_and_success_resets() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        f.svc.vault_lock();
        assert_eq!(f.svc.vault_open(&p, "wrong").unwrap_err().code, "vault.wrong_password");
        assert_eq!(f.svc.failed_attempts(), 1);
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.failed_attempts(), 0);
    }

    #[test]
    fn keys_are_derived_without_the_service_lock() {
        let (svc, path, dir) = shared(team());
        let lock = || svc.lock().unwrap();
        probe(&svc, true);
        VaultService::reload_outside(lock, "master").unwrap();
        probe(&svc, true);
        VaultService::change_password_outside(lock, "master", "neu").unwrap();
        // An open locks the vault first; the old one is gone while the new one is derived.
        probe(&svc, false);
        VaultService::open_outside(lock, &path, "neu", None).unwrap();
        // A colleague changes the master password; this PC continues with the new one.
        let mut colleague = VaultService::new(dir.path().join("data-colleague"), Some(KdfParams::MIN));
        colleague.vault_open(&path, "neu").unwrap();
        colleague.vault_change_password("neu", "drei").unwrap();
        probe(&svc, true);
        VaultService::reopen_outside(lock, "drei").unwrap();
        WHILE_DERIVING.with(|w| assert!(w.borrow().is_empty(), "every step derived once"));
        lock().session_save(ssh("web")).unwrap();
        assert_eq!(UnlockedVault::open(&path, "drei").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn a_vault_opened_while_the_key_is_derived_stays_open() {
        let (svc, path, dir) = shared(team());
        svc.lock().unwrap().vault_lock();
        let other = dir.path().join("vaults").join("other.rmvault");
        let (s, o) = (svc.clone(), other.clone());
        while_next_derivation(move || {
            s.lock().unwrap().vault_create(&o, "zwei").unwrap();
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "master", None).unwrap_err();
        assert_eq!(e.code, "vault.changed_meanwhile");
        let svc = svc.lock().unwrap();
        assert_eq!(svc.vault_status().path.map(PathBuf::from), Some(other));
        assert_eq!(svc.failed_attempts(), 0);
    }

    #[test]
    fn a_lock_while_an_open_derives_its_key_leaves_the_vault_locked() {
        for with_key in [false, true] {
            let (svc, path, _dir) = shared(team());
            let key = svc.lock().unwrap().biometric_target().unwrap().check.unlock_key("master").unwrap();
            svc.lock().unwrap().vault_lock();
            // The OS session is locked (or the PC suspends) while the key is derived.
            let s = svc.clone();
            while_next_derivation(move || s.lock().unwrap().vault_lock());
            let lock = || svc.lock().unwrap();
            let r = if with_key {
                VaultService::open_with_key_outside(lock, &path, VaultNames::resolve(&path), &key)
            } else {
                VaultService::open_outside(lock, &path, "master", None)
            };
            assert_eq!(r.unwrap_err().code, "vault.changed_meanwhile", "with_key: {with_key}");
            let svc = svc.lock().unwrap();
            assert!(!svc.vault_status().unlocked, "with_key: {with_key}");
            assert_eq!(svc.failed_attempts(), 0, "with_key: {with_key}");
        }
    }

    #[test]
    fn a_mark_raised_while_the_key_is_derived_is_checked_again() {
        let mut f = team();
        let (id, floor) = (f.svc.vault().unwrap().data.vault_id, f.svc.vault().unwrap().floor());
        f.svc.vault_lock();
        let (svc, path, _dir) = shared(f);
        let (s, key) = (svc.clone(), VaultNames::resolve(&path).unwrap().mark_keys(id).remove(0));
        // Another window of this PC saw a newer state of the file meanwhile.
        while_next_derivation(move || {
            s.lock().unwrap().settings.raise_mark(key, Floor { revision: floor.revision + 5, ..floor });
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "master", None).unwrap_err();
        assert_eq!(e.code, "vault.rolled_back");
        let svc = svc.lock().unwrap();
        assert!(!svc.vault_status().unlocked);
        assert_eq!(svc.failed_attempts(), 0, "no password was wrong");
    }

    #[test]
    fn a_save_while_the_new_key_is_derived_is_kept_by_the_password_change() {
        let (svc, path, _dir) = shared(team());
        let s = svc.clone();
        while_next_derivation(move || {
            s.lock().unwrap().session_save(ssh("web")).unwrap();
        });
        VaultService::change_password_outside(|| svc.lock().unwrap(), "master", "neu").unwrap();
        assert_eq!(UnlockedVault::open(&path, "neu").unwrap().data.sessions.len(), 1);
        assert!(UnlockedVault::open(&path, "master").is_err());
    }

    #[test]
    fn a_wrong_password_counts_even_if_another_vault_was_opened_meanwhile() {
        let (svc, path, dir) = shared(team());
        svc.lock().unwrap().vault_lock();
        let (s, o) = (svc.clone(), dir.path().join("vaults").join("other.rmvault"));
        while_next_derivation(move || {
            s.lock().unwrap().vault_create(&o, "zwei").unwrap();
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "falsch", None).unwrap_err();
        assert_eq!(e.code, "vault.wrong_password");
        assert_eq!(svc.lock().unwrap().failed_attempts(), 1);
    }

    #[test]
    fn change_password_requires_old_password() {
        let mut f = unlocked();
        assert_eq!(f.svc.vault_change_password("wrong", "neu").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_change_password("master", "neu").unwrap();
        let p = f.vault_dir.join("main.rmvault");
        assert!(UnlockedVault::open(&p, "neu").is_ok());
    }

    #[test]
    fn conflict_then_save_as_copy_keeps_unsaved_changes() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        // someone else writes the file
        let mut other = UnlockedVault::open(&p, "master").unwrap();
        other.data.folders.push(Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "x".into(),
            modified_ms: 0,
            modified_by: None,
            icon: None,
            color: None,
        });
        other.save().unwrap();
        let err = f.svc.session_save(input("mine", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.conflict");
        let copy = f.vault_dir.join("copy.rmvault");
        f.svc.vault_save_as_copy(&copy).unwrap();
        assert_eq!(UnlockedVault::open(&copy, "master").unwrap().data.sessions[0].name, "mine");
        // reload discards our change and shows theirs
        f.svc.vault_reload("master").unwrap();
        let t = f.svc.tree().unwrap();
        assert!(t.sessions.is_empty());
        assert_eq!(t.folders.len(), 1);
    }

    #[test]
    fn damaged_settings_are_reported_and_a_vault_opens_only_after_acknowledging() {
        let mut f = team();
        let p = f.path();
        f.svc.vault_lock();
        let settings = f.data_dir.join("settings.json");
        let damaged = fs::read(&settings).unwrap()[..20].to_vec();
        fs::write(&settings, &damaged).unwrap();

        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        let reset = svc.vault_status().settings_reset.expect("reported while locked");
        assert_eq!(reset.kind, crate::settings::ResetKind::Damaged);
        assert_eq!(fs::read(reset.copy.as_ref().unwrap()).unwrap(), damaged, "the file as read is kept");
        // The UI's copy of the settings does not end the notice.
        svc.settings_set(svc.settings_get()).unwrap();
        let e = svc.vault_open(&p, "master").unwrap_err();
        assert_eq!(e.code, "vault.settings_reset_unconfirmed");
        assert_eq!(svc.failed_attempts(), 0);
        // A restart before acknowledging shows it again.
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(svc.vault_status().settings_reset, Some(reset));
        svc.settings_reset_acknowledge();
        assert_eq!(svc.vault_status().settings_reset, None);
        svc.vault_open(&p, "master").unwrap();
        assert_eq!(VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN)).vault_status().settings_reset, None);
    }

    #[test]
    fn a_new_vault_can_be_created_before_acknowledging() {
        let f = fixture();
        fs::create_dir_all(&f.data_dir).unwrap();
        fs::write(f.data_dir.join("settings.json"), b"{kaputt").unwrap();
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        svc.vault_create(&f.path(), "master").unwrap();
        assert!(svc.vault_status().settings_reset.is_some(), "the notice stays for the next open");
    }

    fn conflicted() -> Fixture {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        let mut other = UnlockedVault::open(&p, "master").unwrap();
        other.data.folders.push(Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "x".into(),
            modified_ms: 0,
            modified_by: None,
            icon: None,
            color: None,
        });
        other.save().unwrap();
        let err = f.svc.session_save(input("mine", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.conflict");
        f
    }

    #[test]
    fn lock_with_unsaved_conflict_keeps_recovery_copy() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let dir = f.data_dir.join("recovery");
        let files: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].file_name().unwrap().to_string_lossy().starts_with("main-"));
        let v = UnlockedVault::open(&files[0], "master").unwrap();
        assert_eq!(v.data.sessions[0].name, "mine");
        assert_eq!(f.svc.vault_status().recovery.as_deref(), Some(files[0].to_string_lossy().as_ref()));
    }

    fn recovery_files(f: &Fixture) -> Vec<PathBuf> {
        let mut v: Vec<_> = fs::read_dir(f.data_dir.join("recovery")).unwrap().map(|e| e.unwrap().path()).collect();
        v.sort();
        v
    }

    #[test]
    fn change_password_also_rotates_recovery_copies() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        // an unrelated recovery copy (other vault, other key) is left alone
        let other = f.vault_dir.join("other.rmvault");
        UnlockedVault::create(&other, "fremd", KdfParams::MIN).unwrap();
        fs::copy(&other, f.data_dir.join("recovery").join("other-1.rmvault")).unwrap();
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        f.svc.vault_change_password("master", "neu").unwrap();
        assert!(UnlockedVault::open(&copy, "master").is_err(), "old password opens nothing any more");
        assert_eq!(UnlockedVault::open(&copy, "neu").unwrap().data.sessions[0].name, "mine");
        assert!(UnlockedVault::open(&f.data_dir.join("recovery").join("other-1.rmvault"), "fremd").is_ok());
    }

    /// The recovery copies beside `f`'s vault, or beside the path `opened` it was opened by.
    fn copies_beside(opened: &Path) -> Vec<PathBuf> {
        let files = fs::read_dir(opened.parent().unwrap()).unwrap().map(|e| e.unwrap().path());
        files.filter(|p| is_recovery_copy(p)).collect()
    }

    /// Lock `f`'s vault, which has an unsaved change, while the data folder takes no copy. Returns the
    /// copy, which lies beside the vault then.
    fn locked_with_a_copy_beside(f: &mut Fixture, opened: &Path) -> PathBuf {
        let own = f.data_dir.join("recovery");
        fs::write(&own, b"in the way").unwrap();
        f.svc.vault_lock();
        fs::remove_file(&own).unwrap();
        let mut copies = copies_beside(opened);
        assert_eq!(copies.len(), 1, "{copies:?}");
        copies.remove(0)
    }

    fn opens(p: &Path, password: &str) -> bool {
        UnlockedVault::open(p, password).is_ok()
    }

    #[test]
    fn only_recovery_copies_are_named_like_one() {
        for name in ["team-recovery-1766700000", "a-recovery-b-recovery-1-2", "-recovery-1"] {
            assert!(is_recovery_copy(Path::new(&format!("dir/{name}.rmvault"))), "{name}");
            assert!(is_recovery_copy(Path::new(&format!("dir/{name}.rmvault.bak"))), "{name}");
        }
        let others = ["team.rmvault", "team-recovery.rmvault", "team-recovery-.rmvault", "team-recovery-plan.rmvault"];
        for name in others.into_iter().chain(["team-recovery-1.rmvault.lock", "team-recovery-1.txt", "-1.rmvault", ".."]) {
            assert!(!is_recovery_copy(&Path::new("dir").join(name)), "{name}");
        }
    }

    #[test]
    fn a_recovery_copy_beside_the_vault_that_keeps_the_old_password_is_told() {
        // Whether the notice of the copy is still there or not; one that was opened and saved has a .bak.
        for (dismissed, bak_only) in [(false, false), (true, false), (true, true)] {
            let mut f = conflicted();
            let path = f.path();
            let mut copy = locked_with_a_copy_beside(&mut f, &path);
            if dismissed {
                f.svc.recovery_dismiss();
            }
            if bak_only {
                let bak = rm_vault::store::bak_path(&copy);
                fs::rename(&copy, &bak).unwrap();
                copy = bak;
            }
            let before = fs::read(&copy).unwrap();
            f.svc.vault_open(&path, "master").unwrap();
            assert_eq!(f.svc.vault_change_password("master", "neu").unwrap_err().code, "vault.copy_not_rotated");
            assert!(opens(&path, "neu") && !opens(&path, "master"), "the vault itself has the new one");
            assert_eq!(fs::read(&copy).unwrap(), before);
            // As long as it lies there, every later change says so.
            assert_eq!(f.svc.vault_change_password("neu", "drei").unwrap_err().code, "vault.copy_not_rotated");
            fs::remove_file(&copy).unwrap();
            f.svc.vault_change_password("drei", "vier").unwrap();
        }
    }

    /// Somebody left, so a colleague changed the password. This PC did not know the new one yet when it
    /// kept its last changes: whoever left can open the copy.
    #[test]
    fn a_copy_with_a_password_that_a_colleague_took_back_is_told() {
        let mut f = team();
        let path = f.path();
        f.svc.session_save(ssh("web")).unwrap();
        let mut colleague = colleague(&f);
        colleague.vault_change_password("master", "zwei").unwrap();
        next_file_time();
        assert_eq!(f.svc.session_save(ssh("late")).unwrap_err().code, "vault.password_changed");
        let copy = locked_with_a_copy_beside(&mut f, &path);
        assert!(opens(&copy, "master"));
        f.svc.vault_open(&path, "zwei").unwrap();
        assert_eq!(f.svc.vault_change_password("zwei", "drei").unwrap_err().code, "vault.copy_not_rotated");
        colleague.vault_reopen("drei").unwrap();
        assert_eq!(colleague.vault_change_password("drei", "vier").unwrap_err().code, "vault.copy_not_rotated");
    }

    #[test]
    fn only_a_copy_of_the_vault_is_told() {
        let mut f = team();
        // Another vault's copy, and one of this vault that the user made and named.
        UnlockedVault::create(&f.vault_dir.join("other-recovery-1.rmvault"), "fremd", KdfParams::MIN).unwrap();
        fs::copy(f.path(), f.vault_dir.join("my copy.rmvault")).unwrap();
        let named = |n: usize| f.vault_dir.join(format!("x-recovery-{n}.rmvault"));
        // As many as are looked at: that alone is nothing to tell.
        (2..=MAX_COPIES_BESIDE).for_each(|n| fs::write(named(n), "").unwrap());
        f.svc.vault_change_password("master", "neu").unwrap();
        fs::write(named(1), "").unwrap();
        assert_eq!(f.svc.vault_change_password("neu", "drei").unwrap_err().code, "vault.copy_not_rotated");
    }

    #[cfg(unix)]
    #[test]
    fn change_password_finds_the_copies_beside_a_link_to_the_vault() {
        let mut f = unlocked();
        let [(_, link), ..] = own_ways(&f);
        f.svc.vault_lock();
        // Where the copy lies, by which path the vault is open then, and whether that finds the copy: by
        // the vault's own path only the notice still names the folder of the link. A later change goes by
        // the name of the copy, too.
        for (beside, opened, dismissed, told, later) in [
            (&link, &link, true, true, true),
            (&f.path(), &link, true, true, true),
            (&link, &f.path(), false, true, false),
            (&link, &f.path(), true, false, false),
        ] {
            f.svc.vault_open(beside, "master").unwrap();
            f.svc.upgrade_declined = true;
            f.svc.unsaved = true;
            let copy = locked_with_a_copy_beside(&mut f, beside);
            if dismissed {
                f.svc.recovery_dismiss();
            }
            f.svc.vault_open(opened, "master").unwrap();
            f.svc.upgrade_declined = true;
            for (old, new, told) in [("master", "neu", told), ("neu", "drei", later)] {
                let changed = f.svc.vault_change_password(old, new).map_err(|e| e.code);
                let expected = if told { Err("vault.copy_not_rotated".into()) } else { Ok(()) };
                assert_eq!(changed, expected, "{beside:?}, {opened:?}, {new}");
            }
            fs::remove_file(copy).unwrap();
            f.svc.vault_change_password("drei", "master").unwrap();
        }
    }

    /// Whoever can write in the folder of the vault puts something there under the name of a copy.
    #[cfg(unix)]
    #[test]
    fn what_lies_beside_the_vault_does_not_hold_up_a_password_change() {
        let mut f = team();
        let at = |n: u32| f.vault_dir.join(format!("main-recovery-{n}.rmvault"));
        pipe(&at(1));
        fs::create_dir(at(2)).unwrap();
        // The header is that of the vault, but nothing reads 300 MB to find out.
        fs::copy(f.path(), at(3)).unwrap();
        fs::File::options().write(true).open(at(3)).unwrap().set_len(300 << 20).unwrap();
        // A link to a copy of the user's own elsewhere, which keeps its password.
        let private = f.data_dir.join("private.rmvault");
        fs::copy(f.path(), &private).unwrap();
        std::os::unix::fs::symlink(&private, at(4)).unwrap();
        let before = fs::read(&private).unwrap();
        let (f, changed) = at_once(move || {
            let changed = f.svc.vault_change_password("master", "neu");
            (f, changed)
        });
        changed.unwrap();
        assert!(opens(&f.path(), "neu"));
        assert_eq!(fs::read(&private).unwrap(), before);
    }

    /// Another program holds `p` for as long as the result is kept: it does not open without waiting.
    #[cfg(target_os = "linux")]
    fn held(p: &Path) -> fs::File {
        use std::os::fd::AsRawFd;
        let file = fs::File::options().read(true).write(true).open(p).unwrap();
        // The signal that asks for the file back is one that a process ignores by itself. libc lacks this.
        const F_SETSIG: libc::c_int = 10;
        let set = |cmd, arg: libc::c_int| unsafe { libc::fcntl(file.as_raw_fd(), cmd, arg) };
        assert_eq!((set(F_SETSIG, libc::SIGURG), set(libc::F_SETLEASE, libc::F_WRLCK as libc::c_int)), (0, 0));
        file
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_copy_that_cannot_be_read_now_is_told_and_kept() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let own = recovery_files(&f).remove(0);
        let beside = f.vault_dir.join("main-recovery-1.rmvault");
        f.svc.vault_open(&f.path(), "master").unwrap();
        let holder = held(&own);
        assert_eq!(f.svc.vault_change_password("master", "second").unwrap_err().code, "vault.copy_not_rotated");
        drop(holder);
        assert!(opens(&own, "master") && opens(&f.path(), "second"));
        // Of what lies there nothing is known.
        fs::write(&beside, "something").unwrap();
        let holder = held(&beside);
        assert_eq!(f.svc.vault_change_password("second", "third").unwrap_err().code, "vault.copy_not_rotated");
        drop(holder);
        f.svc.vault_change_password("third", "fourth").unwrap();
    }

    /// A former colleague may have put it there before the change. With the new password it could take
    /// the place of the vault, above all if they also raised the vault: an older state does not count as
    /// older then, or not after a few more saves ([`Floor::counts_for`]).
    #[test]
    fn nothing_that_lies_beside_the_vault_gets_the_new_password() {
        for step in [0, (1 << 28) - 1, 1 << 32] {
            let mut f = team();
            f.svc.session_save(ssh("web")).unwrap();
            let mut b = colleague(&f);
            let path = f.path();
            let copy = f.vault_dir.join("main-recovery-1.rmvault");
            fs::copy(&path, &copy).unwrap();
            forge_revision(&path, revision(&path) + step);
            for svc in [&mut f.svc, &mut b] {
                svc.vault_lock();
                svc.vault_open(&path, "master").unwrap();
            }
            let before = fs::read(&copy).unwrap();
            assert_eq!(f.svc.vault_change_password("master", "neu").unwrap_err().code, "vault.copy_not_rotated", "{step}");
            assert_eq!(fs::read(&copy).unwrap(), before, "{step}");
            for n in 0..3 {
                f.svc.session_save(ssh(&format!("s{n}"))).unwrap();
            }
            fs::copy(&copy, &path).unwrap();
            for svc in [&mut f.svc, &mut b] {
                svc.vault_lock();
                assert!(svc.vault_open(&path, "neu").is_err(), "{step}");
            }
        }
    }

    #[test]
    fn the_copies_get_the_new_password_also_if_the_bak_does_not() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        f.svc.vault_open(&f.path(), "master").unwrap();
        // Can be neither replaced nor deleted.
        let bak = rm_vault::store::bak_path(&f.path());
        fs::remove_file(&bak).unwrap();
        fs::create_dir(&bak).unwrap();
        assert_eq!(f.svc.vault_change_password("master", "neu").unwrap_err().code, "vault.backup_not_rotated");
        assert!(!opens(&copy, "master") && opens(&copy, "neu"));
        // Both are told: whoever sees only to the .bak leaves the copy.
        fs::copy(f.path(), f.vault_dir.join("main-recovery-1.rmvault")).unwrap();
        assert_eq!(f.svc.vault_change_password("neu", "drei").unwrap_err().code, "vault.backup_and_copy_not_rotated");
    }

    /// Revisions no vault gets to by its saves, up to those above which nothing is written.
    const RAISED: [u64; 6] = [(1 << 40) + 1, 1 << 50, 1 << 62, (1 << 62) + 5, 1 << 63, u64::MAX];

    /// A locked team vault with a recovery copy at `revision`: RAK 1.9.5 and older wrote it with
    /// that of the vault, while somebody had raised it.
    fn recovery_copy_at(revision: u64) -> (Fixture, PathBuf) {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        colleague(&f).session_save(edited(ssh("theirs"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("mine"), &id)).unwrap_err().code, "vault.merge_conflict");
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        forge_revision(&copy, revision);
        (f, copy)
    }

    #[test]
    fn change_password_keeps_a_recovery_copy_of_any_revision() {
        for revision in RAISED {
            let (mut f, copy) = recovery_copy_at(revision);
            f.svc.vault_open(&f.path(), "master").unwrap();
            f.svc.vault_change_password("master", "new").unwrap();
            assert!(copy.exists(), "{revision}: the user's change is still there");
            assert!(UnlockedVault::open(&copy, "master").is_err(), "{revision}: old password opens nothing any more");
            f.svc.vault_open(&copy, "new").unwrap();
            assert_eq!(names(&f.svc), ["mine"], "{revision}");
            f.svc.session_save(ssh("next")).unwrap();
        }
    }

    #[test]
    fn a_recovery_copy_of_any_revision_opens_and_leaves_the_vault_alone() {
        for revision in RAISED {
            let (f, copy) = recovery_copy_at(revision);
            let seen = remembered(&f.svc, &f.path());
            let elsewhere = f.vault_dir.join("elsewhere.rmvault");
            fs::copy(&copy, &elsewhere).unwrap();
            // After the update.
            let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
            assert_eq!(svc.vault_status().recovery.as_deref(), Some(copy.to_string_lossy().as_ref()), "{revision}");
            for _ in 0..2 {
                svc.vault_open(&copy, "master").unwrap_or_else(|e| panic!("{revision}: {e:?}"));
                assert_eq!(names(&svc), ["mine"], "{revision}");
                assert_eq!(svc.vault_status().recovery, None, "{revision}");
            }
            // Its number stays with the copy: the vault goes on, and is refused with such a number.
            assert_eq!((remembered(&svc, &copy), remembered(&svc, &f.path())), (revision, seen), "{revision}");
            svc.vault_open(&f.path(), "master").unwrap();
            svc.session_save(ssh("next")).unwrap();
            assert_eq!((self::revision(&f.path()), remembered(&svc, &f.path())), (seen + 2, seen + 2), "{revision}");
            colleague(&f).session_save(ssh("db")).unwrap();
            forge_revision(&f.path(), revision);
            for refused in [f.path(), elsewhere] {
                svc.failed_attempts = 0;
                assert_eq!(svc.vault_open(&refused, "master").unwrap_err().code, "vault.corrupt", "{revision}: {refused:?}");
            }
            assert_eq!(remembered(&svc, &f.path()), seen + 2, "{revision}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_among_the_recovery_copies_does_not_bring_the_raised_vault_in() {
        let (mut f, copy) = recovery_copy_at(1 << 50);
        let seen = remembered(&f.svc, &f.path());
        forge_revision(&f.path(), 1 << 50);
        fs::remove_file(&copy).unwrap();
        std::os::unix::fs::symlink(f.path(), &copy).unwrap();
        assert_eq!(f.svc.vault_open(&copy, "master").unwrap_err().code, "vault.corrupt");
        assert_eq!(remembered(&f.svc, &f.path()), seen);
    }

    #[test]
    fn change_password_of_an_open_recovery_copy_keeps_it() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        f.svc.vault_open(&copy, "master").unwrap();
        f.svc.upgrade_declined = true;
        f.svc.session_save(input("next", Protocol::Ssh, keep(AuthKind::None))).unwrap(); // makes its .bak
        f.svc.vault_change_password("master", "new").unwrap();
        for file in [copy.clone(), rm_vault::store::bak_path(&copy)] {
            assert!(UnlockedVault::open(&file, "master").is_err(), "{file:?}");
            assert_eq!(UnlockedVault::open(&file, "new").unwrap().data.sessions.len(), 2, "{file:?}");
        }
        f.svc.session_save(input("last", Protocol::Ssh, keep(AuthKind::None))).unwrap();
    }

    #[test]
    fn recovery_copy_from_a_previous_run_is_reported() {
        let mut f = conflicted();
        f.svc.vault_lock(); // e.g. on app exit
        let copy = recovery_files(&f).remove(0);
        let next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(next_run.vault_status().recovery.as_deref(), Some(copy.to_string_lossy().as_ref()));
    }

    #[test]
    fn opening_or_dismissing_the_recovery_copy_ends_the_notice() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        assert!(f.svc.vault_status().recovery.is_some(), "another vault does not end it");
        f.svc.vault_open(&copy, "master").unwrap();
        assert_eq!(f.svc.vault_status().recovery, None);
        let mut g = conflicted();
        g.svc.vault_lock();
        g.svc.recovery_dismiss();
        assert_eq!(g.svc.vault_status().recovery, None);
        assert_eq!(VaultService::new(g.data_dir.clone(), Some(KdfParams::MIN)).vault_status().recovery, None);
    }

    #[test]
    fn two_recovery_copies_in_the_same_second_both_survive() {
        let mut f = conflicted();
        f.svc.vault_lock();
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        let mut other = UnlockedVault::open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        other.data.folders.clear();
        other.save().unwrap();
        assert!(f.svc.session_save(input("again", Protocol::Ssh, keep(AuthKind::None))).is_err());
        f.svc.vault_lock();
        assert_eq!(recovery_files(&f).len(), 2);
    }

    #[test]
    fn lock_after_saving_or_reloading_writes_no_recovery_copy() {
        let mut f = conflicted();
        f.svc.vault_reload("master").unwrap();
        f.svc.vault_lock();
        let mut g = unlocked();
        g.svc.session_save(input("ok", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        g.svc.vault_lock();
        for d in [f.data_dir.join("recovery"), g.data_dir.join("recovery")] {
            assert!(!d.exists(), "{d:?}");
        }
        assert_eq!(f.svc.vault_status().recovery, None);
    }

    fn file_contains(path: &Path, needle: &[u8]) -> bool {
        fs::read(path).map(|b| b.windows(needle.len()).any(|w| w == needle)).unwrap_or(false)
    }

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out)
                } else {
                    out.push(p)
                }
            }
        }
    }

    #[test]
    fn no_secret_reaches_data_dir() {
        let mut f = unlocked();
        let canary = "Canary-7f3a";
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw(canary))).unwrap();
        f.svc.session_duplicate(&id).unwrap();
        f.svc.vault_change_password("master", "master2").unwrap();
        f.svc.vault_export(&f.vault_dir.join("export.rmvault")).unwrap();
        f.svc.vault_lock();
        f.svc.settings_set(f.svc.settings_get()).unwrap();

        let utf16: Vec<u8> = canary.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut files = Vec::new();
        walk(&f.data_dir, &mut files);
        walk(&f.vault_dir, &mut files);
        assert!(files.len() >= 3, "{files:?}");
        for file in files {
            assert!(!file_contains(&file, canary.as_bytes()), "{file:?}");
            assert!(!file_contains(&file, &utf16), "{file:?}");
        }
    }

    #[test]
    fn new_vault_is_a_team_vault_without_asking() {
        let mut f = fixture();
        f.svc.vault_create(&f.path(), "master").unwrap();
        assert_eq!(format_version(&f.path()), 4, "team vault from the start");
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id.is_some());
        let id = f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 1);
        let bytes = fs::read(f.path()).unwrap();
        f.svc.session_set_favorite(&id, true).unwrap();
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "personal at once");
    }

    #[test]
    fn lock_with_pending_merge_conflict_keeps_a_recovery_copy() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        colleague(&f).session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        f.svc.vault_lock(); // e.g. auto-lock while the conflict dialog is open
        let copy = recovery_files(&f).remove(0);
        assert_eq!(UnlockedVault::open(&copy, "master").unwrap().data.sessions[0].name, "von a");
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].name, "von b");
        assert!(f.svc.vault_conflicts().is_empty(), "forgotten with the vault");
    }

    #[test]
    fn open_refuses_an_older_file_with_the_same_key() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mark = revision(&f.path());
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark));
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        let err = f.svc.vault_open(&f.path(), "master").unwrap_err();
        assert_eq!(err.code, "vault.rolled_back");
        assert_eq!((err.file, err.mark, err.other_key), (Some(revision(&f.path())), Some(mark), Some(false)));
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!((json["file"].as_u64(), json["mark"].as_u64(), json["otherKey"].as_bool()), (err.file, Some(mark), Some(false)));
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(f.svc.failed_attempts(), 0, "no password was tried");
        assert_eq!(fs::read(f.path()).unwrap(), older, "nothing written");
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark), "never lowered");
        // The next run on this PC remembers the mark; a PC that never saw the newer state
        // opens the file (first contact).
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(next_run.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
        assert!(colleague(&f).tree().unwrap().sessions.is_empty());
        // Other errors keep their shape.
        assert_eq!(serde_json::to_value(CommandError::new("vault.busy")).unwrap(), serde_json::json!({ "code": "vault.busy" }));
    }

    #[test]
    fn open_refuses_a_file_with_an_older_password() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        for pw in ["master", "neu-und-lang", "falsch"] {
            let err = f.svc.vault_open(&f.path(), pw).unwrap_err();
            assert_eq!((err.code.as_str(), err.other_key), ("vault.rolled_back", Some(true)), "{pw}");
            let err = f.svc.vault_open_accept_older(&f.path(), pw, revision(&f.path())).unwrap_err();
            assert_eq!((err.code.as_str(), err.other_key), ("vault.rolled_back", Some(true)), "never taken over: {pw}");
        }
        assert_eq!(f.svc.failed_attempts(), 0, "the password was not tried");
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(fs::read(f.path()).unwrap(), older);
    }

    #[test]
    fn accept_older_writes_it_back_above_the_mark() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f); // saw the newer state too
        let mark = revision(&f.path());
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();
        let err = f.svc.vault_open(&f.path(), "master").unwrap_err();
        assert_eq!(err.code, "vault.rolled_back");

        let r = f.svc.vault_open_accept_older(&f.path(), "master", err.file.unwrap()).unwrap();

        assert!(r.status.unlocked && !r.status.unsaved);
        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark + 1));
        assert!(names(&f.svc).is_empty(), "the older state");
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.is_empty());
        // The colleague takes it over as the newest state; this PC opens it again as usual.
        assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }));
        assert!(names(&b).is_empty());
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        // Nothing older on disk: opened and written like a normal save.
        f.svc.vault_lock();
        f.svc.vault_open_accept_older(&f.path(), "master", mark + 1).unwrap();
        assert_eq!(revision(&f.path()), mark + 2);
    }

    #[test]
    fn a_file_with_a_revision_no_vault_gets_to_changes_nothing() {
        for revision in [(1 << 32) + 5, 1 << 40, (1 << 40) + 1, 1 << 62, 1 << 63, (1 << 63) + 1, u64::MAX] {
            let mut f = team();
            let oldest = fs::read(f.path()).unwrap();
            f.svc.session_save(ssh("web")).unwrap();
            let backup = f.vault_dir.join("backup.rmvault");
            f.svc.vault_export(&backup).unwrap();
            let older = fs::read(f.path()).unwrap();
            f.svc.session_save(ssh("db")).unwrap();
            let mut b = kollege(&f); // open all the time
            let mut c = VaultService::new(f.vault_dir.with_file_name("data-c"), Some(KdfParams::MIN)); // off meanwhile
            c.vault_open(&f.path(), "master").unwrap();
            c.vault_lock();
            let mark = remembered(&f.svc, &f.path());
            assert_eq!(mark, 2);
            forge_revision(&f.path(), revision);
            let forged = fs::read(f.path()).unwrap();

            for svc in [&mut f.svc, &mut b] {
                assert_eq!(poll(svc, &f.vault_dir.join("main.rmvault")), RefreshOutcome::Unchanged, "{revision}");
                assert_eq!(svc.session_save(ssh("lost")).unwrap_err().code, "vault.corrupt", "{revision}");
                assert_eq!(names(svc), ["db", "web"], "{revision}");
            }
            assert_eq!(restore(&mut f.svc, &backup, "master").unwrap_err().code, "vault.corrupt", "{revision}");
            assert_eq!(f.svc.vault_reload("master").unwrap_err().code, "vault.corrupt", "{revision}");
            assert_eq!(f.svc.vault_reopen("master").unwrap_err().code, "vault.corrupt", "{revision}");
            f.svc.vault_lock();
            assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.corrupt", "{revision}");
            let r = f.svc.vault_open_accept_older(&f.path(), "master", revision);
            assert_eq!(r.unwrap_err().code, "vault.corrupt", "{revision}");
            assert_eq!([&f.svc, &b, &c].map(|s| remembered(s, &f.path())), [mark; 3], "{revision}: nothing remembered");
            assert_eq!(fs::read(f.path()).unwrap(), forged, "{revision}: nothing written");

            // A good file is put back. It is older than what the PCs saw: one of them takes it over.
            fs::write(f.path(), &older).unwrap();
            next_file_time();
            assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back", "{revision}");
            f.svc.vault_open_accept_older(&f.path(), "master", 1).unwrap();
            assert_eq!(remembered(&f.svc, &f.path()), mark + 1, "{revision}");
            // The others follow, whether they were open or not, also a new one.
            assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }), "{revision}");
            c.vault_open(&f.path(), "master").unwrap();
            let mut d = VaultService::new(f.vault_dir.with_file_name("data-d"), Some(KdfParams::MIN));
            d.vault_open(&f.path(), "master").unwrap();
            for svc in [&mut f.svc, &mut b, &mut c, &mut d] {
                svc.session_save(ssh("next")).unwrap();
            }
            // And an older file is still told from a newer one.
            c.vault_lock();
            fs::write(f.path(), &oldest).unwrap();
            assert_eq!(c.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back", "{revision}");
        }
    }

    #[test]
    fn a_pc_that_missed_a_step_of_the_revision_opens_an_export() {
        // The limit security-model.md names: a step small enough to be taken over, while b is off.
        let mut f = team();
        let mut b = colleague(&f);
        b.vault_lock();
        forge_revision(&f.path(), 1 << 32);
        f.take_over();
        f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(b.vault_open(&f.path(), "master").unwrap_err().code, "vault.corrupt");
        let export = f.vault_dir.join("export.rmvault");
        f.svc.vault_export(&export).unwrap();
        for svc in [&mut b, &mut f.svc] {
            svc.vault_open(&export, "master").unwrap();
            svc.session_save(ssh("next")).unwrap();
        }
        assert!(revision(&export) < 10, "it starts again");
    }

    #[test]
    fn a_pc_that_remembers_a_revision_no_vault_gets_to_takes_the_good_file() {
        // The good file has revision 1. Up to 2^28 above it a file is older: writes could get there.
        let far = 1 + (1 << 28);
        let near_the_end = (1 << 62) - (1 << 40);
        for revision in [
            far,
            far + 1,
            (1 << 32) + 50,
            1 << 41,
            1 << 50,
            1 << 61,
            near_the_end,
            near_the_end + 1,
            (1 << 62) + 5,
            1 << 63,
            u64::MAX,
        ] {
            let mut f = team();
            let older = fs::read(f.path()).unwrap();
            f.svc.session_save(ssh("web")).unwrap();
            let mut b = colleague(&f);
            let mut c = VaultService::new(f.vault_dir.with_file_name("data-c"), Some(KdfParams::MIN)); // off meanwhile
            c.vault_open(&f.path(), "master").unwrap();
            for svc in [&mut f.svc, &mut b, &mut c] {
                svc.vault_lock();
            }
            for svc in [&mut f.svc, &mut b] {
                remember_revision(svc, &f.vault_dir.join("main.rmvault"), revision);
            }
            // Nothing is asked, on no PC, and the next state counts again.
            let mut a = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
            let mut d = VaultService::new(f.vault_dir.with_file_name("data-d"), Some(KdfParams::MIN));
            for svc in [&mut a, &mut b, &mut c, &mut d] {
                svc.vault_open(&f.path(), "master").unwrap_or_else(|e| panic!("{revision}: {e:?}"));
                assert_eq!(svc.vault_status().settings_reset, None, "{revision}");
                assert_eq!(remembered(svc, &f.path()), 1, "{revision}");
            }
            for _ in 0..3 {
                a.session_save(ssh("db")).unwrap();
            }
            for svc in [&mut b, &mut c, &mut d] {
                assert!(matches!(poll(svc, &f.path()), RefreshOutcome::Updated { .. }), "{revision}");
                svc.session_save(ssh("mail")).unwrap();
            }
            take_over(&mut a, &f.path());
            fs::write(f.path(), &older).unwrap();
            for svc in [&mut a, &mut b, &mut c, &mut d] {
                svc.vault_lock();
                assert_eq!(svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back", "{revision}");
            }
        }
    }

    #[test]
    fn a_step_that_only_one_pc_took_over_locks_nobody_out() {
        for step in [1 << 28, (1 << 28) + 1, 1 << 31, 1 << 32] {
            let mut f = team();
            f.svc.session_save(ssh("web")).unwrap();
            let (good, mark) = (fs::read(f.path()).unwrap(), revision(&f.path()));
            let mut c = colleague(&f);
            c.vault_lock(); // off meanwhile
            forge_revision(&f.path(), mark + step);
            f.take_over();
            f.svc.session_save(ssh("db")).unwrap();
            // The good file is back: this PC follows, and says that the change log got shorter.
            next_file_time();
            fs::write(f.path(), &good).unwrap();
            f.take_over();
            assert_eq!(names(&f.svc), ["web"], "{step}");
            assert!(f.svc.vault_status().audit_warning.is_some(), "{step}");
            for _ in 0..3 {
                f.svc.session_save(ssh("next")).unwrap();
            }
            c.vault_open(&f.path(), "master").unwrap();
            f.svc.vault_lock();
            f.svc.vault_open(&f.path(), "master").unwrap();
            let mut new = VaultService::new(f.vault_dir.with_file_name("data-new"), Some(KdfParams::MIN));
            new.vault_open(&f.path(), "master").unwrap();
        }
    }

    #[test]
    fn older_files_taken_over_one_pc_after_the_other_lock_nobody_out() {
        // Several PCs remember steps that count, each a little higher: every one asks and writes above it.
        let mut f = team();
        let mut c = colleague(&f);
        c.vault_lock(); // off all the time
        for _ in 0..10 {
            f.svc.vault_lock();
            let file = revision(&f.path());
            remember_revision(&mut f.svc, &f.vault_dir.join("main.rmvault"), file + (1 << 28) - 1);
            assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
            f.svc.vault_open_accept_older(&f.path(), "master", file).unwrap();
            assert_eq!(revision(&f.path()), file + (1 << 28));
        }
        c.vault_open(&f.path(), "master").unwrap();
        c.session_save(ssh("web")).unwrap();
    }

    #[test]
    fn a_vault_whose_revision_was_raised_before_goes_on_and_can_move() {
        // RAK 1.9.5 and older took the raised file over on both PCs.
        for raised in [1 << 50, (1 << 62) + 5, (1 << 63) - 1] {
            let mut f = team();
            f.svc.session_save(ssh("web")).unwrap();
            let good = fs::read(f.path()).unwrap();
            let mut b = colleague(&f);
            for svc in [&mut f.svc, &mut b] {
                svc.vault_lock();
                remember_revision(svc, &f.vault_dir.join("main.rmvault"), raised);
            }
            forge_revision(&f.path(), raised);
            f.svc.vault_open(&f.path(), "master").unwrap();
            b.vault_open(&f.path(), "master").unwrap();
            if raised < 1 << 62 {
                f.svc.session_save(ssh("db")).unwrap();
                assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }), "{raised}");
                // A backup of it is as high.
                let backup = rm_vault::store::bak_path(&f.path());
                restore(&mut f.svc, &backup, "master").unwrap();
                take_over(&mut b, &f.path());
            } else {
                assert_eq!(b.session_save(ssh("db")).unwrap_err().code, "vault.corrupt", "{raised}: no room to write");
            }
            assert_eq!(names(&b), ["web"], "{raised}");

            // A new PC refuses that file, but opens an export of it, and so does everybody else.
            let mut new = VaultService::new(f.vault_dir.with_file_name("data-new"), Some(KdfParams::MIN));
            assert_eq!(new.vault_open(&f.path(), "master").unwrap_err().code, "vault.corrupt", "{raised}");
            let moved = f.vault_dir.join("moved.rmvault");
            b.vault_export(&moved).unwrap();
            for svc in [&mut new, &mut f.svc, &mut b] {
                svc.vault_open(&moved, "master").unwrap();
                svc.session_save(ssh("next")).unwrap();
            }
            // The other way out: the good file is put back, and every PC goes on with it.
            let path = f.path();
            fs::write(&path, &good).unwrap();
            for svc in [&mut new, &mut f.svc, &mut b] {
                svc.vault_open(&path, "master").unwrap_or_else(|e| panic!("{raised}: {e:?}"));
                svc.session_save(ssh("mail")).unwrap();
            }
        }
    }

    #[test]
    fn a_backup_made_while_the_revision_was_raised_is_restored_into_the_export() {
        for raised in [(1 << 32) + 2, 1 << 50, (1 << 62) + 5, u64::MAX] {
            let mut f = team();
            f.svc.session_save(ssh("web")).unwrap();
            f.svc.vault_lock();
            remember_revision(&mut f.svc, &f.vault_dir.join("main.rmvault"), raised);
            forge_revision(&f.path(), raised);
            f.svc.vault_open(&f.path(), "master").unwrap();
            let nightly = f.vault_dir.join("nightly.rmvault");
            fs::copy(f.path(), &nightly).unwrap();
            let export = f.vault_dir.join("export.rmvault");
            f.svc.vault_export(&export).unwrap();
            f.svc.vault_open(&export, "master").unwrap();
            f.svc.session_save(ssh("db")).unwrap();
            let before = revision(&export);
            restore(&mut f.svc, &nightly, "master").unwrap_or_else(|e| panic!("{raised}: {e:?}"));
            assert_eq!(names_on_disk(&export), ["web"], "{raised}");
            // The number of the backup goes nowhere.
            assert_eq!((revision(&export), mark_of(&f.svc, &export)), (before + 1, Some(before + 1)), "{raised}");
        }
    }

    #[test]
    fn accept_older_refuses_a_different_file_than_confirmed() {
        let mut f = team();
        let oldest = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = revision(&f.path());
        f.svc.vault_lock();
        fs::write(f.path(), &oldest).unwrap();
        let confirmed = f.svc.vault_open(&f.path(), "master").unwrap_err().file.unwrap();
        // Between the confirmation and the call, another older file is put there.
        fs::write(f.path(), &older).unwrap();

        let err = f.svc.vault_open_accept_older(&f.path(), "master", confirmed).unwrap_err();

        assert_eq!(err.code, "vault.rolled_back");
        assert_eq!((err.file, err.mark, err.other_key), (Some(confirmed + 1), Some(mark), Some(false)), "the values now");
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(fs::read(f.path()).unwrap(), older, "nothing written");
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark));
        // Confirmed with what is there now: taken over and written back.
        f.svc.vault_open_accept_older(&f.path(), "master", confirmed + 1).unwrap();
        assert_eq!(names(&f.svc), ["web"]);
        assert_eq!(revision(&f.path()), mark + 1);
    }

    #[test]
    fn forget_mark_lets_an_other_key_file_open() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_lock();
        // IT restores the only copy from a NAS backup taken before the password change.
        fs::write(f.path(), &older).unwrap();
        assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().other_key, Some(true));
        let copy = f.vault_dir.join("kopie.rmvault");
        fs::copy(f.path(), &copy).unwrap();
        f.svc.vault_open(&copy, "master").unwrap(); // a mark of its own
        f.svc.vault_lock();

        let plain = f.path().to_string_lossy().into_owned();
        let spelled = if cfg!(windows) { plain.to_uppercase() } else { plain };
        f.svc.vault_forget_mark(Path::new(&spelled)).unwrap();

        assert_eq!(mark_of(&f.svc, &f.path()), None);
        assert!(mark_of(&f.svc, &copy).is_some(), "other files keep their marks");
        assert_eq!(mark_of(&VaultService::new(f.data_dir.clone(), None), &f.path()), None);
        // First contact: the password is tried, and the new mark is the file's.
        assert_eq!(f.svc.vault_open(&f.path(), "neu-und-lang").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(names(&f.svc), ["web"]);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(revision(&f.path())));
        f.svc.session_save(ssh("mail")).unwrap();
    }

    /// A team vault with a session saved, locked; `older`: a copy from before that, beside it.
    #[cfg(unix)]
    fn with_an_older_copy() -> (Fixture, PathBuf) {
        let mut f = team();
        let older = f.vault_dir.join("older.rmvault");
        fs::copy(f.path(), &older).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.vault_lock();
        (f, older)
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_file_does_not_hide_that_it_is_older() {
        for through_a_linked_folder in [false, true] {
            let (mut f, older) = with_an_older_copy();
            let path = if through_a_linked_folder { linked(&f) } else { f.path() };
            f.svc.vault_open(&path, "master").unwrap();
            f.svc.vault_lock();
            let (genuine, mark) = (fs::read(f.path()).unwrap(), revision(&f.path()));
            replaced_by_a_link(&f, &older);

            let err = f.svc.vault_open(&path, "master").unwrap_err();

            assert_eq!((err.code.as_str(), err.mark), ("vault.rolled_back", Some(mark)), "linked: {through_a_linked_folder}");
            let err = f.svc.vault_open_accept_older(&path, "master", mark).unwrap_err();
            assert_eq!(err.code, "vault.rolled_back", "another revision than the one there");
            fs::remove_file(f.path()).unwrap();
            fs::write(f.path(), genuine).unwrap();
            f.svc.vault_open(&path, "master").unwrap();
            assert_eq!(names(&f.svc), ["web"]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_file_is_noticed_by_a_path_not_used_before() {
        // Known through a linked folder or a link of the user's own to the file, but only as RAK
        // 1.9.4 kept it; or by its own path, and now opened that way for the first time.
        let ways = [(true, true), (true, false), (false, true), (false, false)];
        // The link may also lead to a file that can be opened, but whose path cannot be resolved.
        let links = [
            "plain",
            #[cfg(target_os = "linux")]
            "without a real path",
        ];
        for ((earlier_rak, through_a_linked_folder), link) in ways.into_iter().flat_map(|w| links.map(|l| (w, l))) {
            let (mut f, older) = with_an_older_copy();
            let mark = revision(&f.path());
            let path = if through_a_linked_folder { linked(&f) } else { f.vault_dir.with_file_name("own.rmvault") };
            if !through_a_linked_folder {
                std::os::unix::fs::symlink("vaults/main.rmvault", &path).unwrap();
            }
            if earlier_rak {
                f.svc.vault_open(&path, "master").unwrap();
                f.svc.vault_lock();
                known_by_resolved_name_only(&mut f.svc, &path);
            }
            #[cfg(target_os = "linux")]
            let older = if link == "plain" { older } else { without_a_real_path(&f.vault_dir, &older) };
            replaced_by_a_link(&f, &older);
            let case = format!("earlier RAK: {earlier_rak}, linked folder: {through_a_linked_folder}, link: {link}");
            for _ in 0..2 {
                let err = f.svc.vault_open(&path, "master").expect_err(&case);
                assert_eq!((err.code.as_str(), err.mark), ("vault.rolled_back", Some(mark)), "{case}");
            }
            // The deliberate way out clears that name as well.
            f.svc.vault_forget_mark(&path).unwrap();
            f.svc.vault_open(&path, "master").unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_opened_through_a_link_is_saved_where_the_link_leads() {
        for way in 0..5 {
            let mut f = team();
            let mut b = colleague(&f); // by its own path
            f.svc.vault_lock();
            let (way, path) = own_ways(&f)[way].clone();
            f.svc.vault_open(&path, "master").unwrap();
            let shown = f.svc.vault_status().path.map(PathBuf::from);
            assert_eq!(shown.as_ref(), Some(&path), "{way}: shown and remembered as opened");
            assert_eq!(f.svc.settings_get().recent_vaults[0], path, "{way}");

            // Saved, and noticed by the colleague; and the other way round.
            f.svc.session_save(ssh("web")).unwrap();
            assert_eq!(names_on_disk(&f.path()), ["web"], "{way}");
            take_over(&mut b, &f.path());
            b.session_save(ssh("db")).unwrap();
            let (watched, _) = f.svc.watch_target().unwrap();
            assert!(matches!(poll(&mut f.svc, &watched), RefreshOutcome::Updated { .. }), "{way}");
            assert_eq!(names(&f.svc), ["db", "web"], "{way}");
            // Restored from the .bak beside the vault.
            let bak = f.svc.vault_files()[1].clone();
            restore(&mut f.svc, &bak, "master").unwrap();
            assert_eq!(names_on_disk(&f.path()), ["web"], "{way}");
            // A changed master password holds for the vault itself.
            f.svc.vault_change_password("master", "neu").unwrap();
            assert!(UnlockedVault::open(&f.path(), "master").is_err(), "{way}");
            assert!(UnlockedVault::open(&f.path(), "neu").is_ok(), "{way}");
            // Read again, and with a password the colleague changed.
            f.svc.vault_reload("neu").unwrap();
            f.svc.session_save(ssh("mail")).unwrap();
            b.vault_reopen("neu").unwrap();
            b.vault_change_password("neu", "drei").unwrap();
            f.svc.vault_reopen("drei").unwrap();
            f.svc.session_save(ssh("ftp")).unwrap();
            assert_eq!(f.svc.vault_status().path.map(PathBuf::from).as_ref(), Some(&path), "{way}: still shown as opened");
            assert_eq!(UnlockedVault::open(&f.path(), "drei").unwrap().data.sessions.len(), 3, "{way}");

            // The path itself is as the user made it, and nothing lies beside it.
            let resolved = fs::canonicalize(f.path()).unwrap();
            assert_eq!(fs::canonicalize(&path).unwrap(), resolved, "{way}");
            assert!(fs::symlink_metadata(f.path()).unwrap().is_file(), "{way}");
            if way != "linked folder" {
                assert!(fs::symlink_metadata(&path).unwrap().is_symlink(), "{way}");
                assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 3, "{way}: the three links");
            }
            // Known by every name: the vault opens by its own path, an older file does not.
            f.svc.vault_lock();
            let (older, now) = (fs::read(&bak).unwrap(), revision(&f.path()));
            for p in [&f.path(), &path] {
                f.svc.vault_open(p, "drei").unwrap_or_else(|e| panic!("{way}, {p:?}: {e:?}"));
                assert_eq!(mark_of(&f.svc, p), Some(now), "{way}, {p:?}");
                f.svc.vault_lock();
            }
            fs::write(f.path(), older).unwrap();
            for p in [&f.path(), &path] {
                assert_eq!(f.svc.vault_open(p, "drei").unwrap_err().code, "vault.rolled_back", "{way}, {p:?}");
            }
            // Taken over on purpose, it is written above the mark in the vault itself.
            let older = revision(&f.path());
            f.svc.vault_open_accept_older(&path, "drei", older).unwrap();
            assert_eq!(revision(&f.path()), now + 1, "{way}");
            assert_eq!(fs::canonicalize(&path).unwrap(), resolved, "{way}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_opened_through_a_link_shares_its_lock_files() {
        for way in 0..5 {
            let mut f = team();
            f.svc.vault_lock();
            let (way, path) = own_ways(&f)[way].clone();
            let lock = lockfile::lock_path(&f.path());
            fs::write(&lock, format!("OTHER-PC\n4242\n{}\n", rm_vault::now_ms())).unwrap();
            let r = f.svc.vault_open(&path, "master").unwrap();
            assert_eq!(r.lock_holder.map(|h| h.host).as_deref(), Some("OTHER-PC"), "{way}");
            assert_eq!(lockfile::read(&f.path()).unwrap().host, lock_host(), "{way}: seen by the colleagues");
            // A colleague saving by the vault's own path makes this PC wait.
            let writing = rm_vault::writelock::writing_path(&f.path());
            fs::write(&writing, "b@pc2\n42\n1\n").unwrap();
            assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.busy", "{way}");
            fs::remove_file(&writing).unwrap();
            f.svc.vault_save().unwrap();
            f.svc.vault_lock();
            assert!(!lock.exists(), "{way}");
        }
    }

    /// One drive letter `z` for two sites, each with a `team.rmvault` of its own: A's (password
    /// `master`), opened there, and B's (`masterb`), made by a colleague, with a lower revision.
    #[cfg(unix)]
    fn two_sites() -> (Fixture, PathBuf, [PathBuf; 2]) {
        let mut f = fixture();
        let [z, a, b] = ["z", "a", "b"].map(|d| f.vault_dir.join(d));
        for site in [&a, &b] {
            fs::create_dir(site).unwrap();
        }
        points_to(&z, &a);
        f.svc.vault_create(&z.join("team.rmvault"), "master").unwrap();
        for n in ["a1", "a2", "a3", "a4"] {
            f.svc.session_save(input(n, Protocol::Ssh, pw("x"))).unwrap();
        }
        f.svc.vault_lock();
        let mut other = VaultService::new(f.vault_dir.with_file_name("data-b"), Some(KdfParams::MIN));
        other.vault_create(&b.join("team.rmvault"), "masterb").unwrap();
        other.session_save(input("b1", Protocol::Ssh, pw("y"))).unwrap();
        (f, z, [a, b])
    }

    #[cfg(unix)]
    #[test]
    fn a_drive_letter_may_change_between_two_vaults() {
        for b_known_by_its_own_path in [true, false] {
            let case = format!("B known by its own path: {b_known_by_its_own_path}");
            let (mut f, z, [a, b]) = two_sites();
            let path = z.join("team.rmvault");
            points_to(&z, &b);
            if b_known_by_its_own_path {
                f.svc.vault_open(&b.join("team.rmvault"), "masterb").unwrap();
            } else {
                // Not told from an older state of A. Only the user can say so, and only once.
                assert_eq!(f.svc.vault_open(&path, "masterb").unwrap_err().code, "vault.rolled_back");
                f.svc.vault_forget_mark(&path).unwrap();
                f.svc.vault_open(&path, "masterb").unwrap();
                let b1 = f.svc.tree().unwrap().sessions[0].id.clone();
                let token = question(f.svc.connect_params(&b1, 80, 24, false)).token;
                f.svc.session_confirm_target(&b1, &token).unwrap();
            }
            for round in 0..3 {
                for (site, password, sessions) in [(&a, "master", 4), (&b, "masterb", 1)] {
                    points_to(&z, site);
                    let r = f.svc.vault_open(&path, password).unwrap_or_else(|e| panic!("{case}, {round}, {site:?}: {e:?}"));
                    assert_eq!(r.status.audit_warning, None, "{case}, {round}, {site:?}");
                    let found = f.svc.tree().unwrap().sessions;
                    assert_eq!(found.len(), sessions);
                    assert!(found.iter().all(|s| f.svc.connect_params(&s.id, 80, 24, false).is_ok()), "{case}, {round}, {site:?}");
                    f.svc.vault_lock();
                }
            }
            // Each of them stays protected, by the drive letter as by its own path.
            for (site, password) in [(&a, "master"), (&b, "masterb")] {
                points_to(&z, site);
                let file = site.join("team.rmvault");
                let older = fs::read(&file).unwrap();
                f.svc.vault_open(&path, password).unwrap();
                f.svc.session_save(ssh("new")).unwrap();
                f.svc.vault_lock();
                fs::write(site.join("older.rmvault"), &older).unwrap();
                fs::remove_file(&file).unwrap();
                std::os::unix::fs::symlink(site.join("older.rmvault"), &file).unwrap();
                for p in [&path, &file] {
                    assert_eq!(f.svc.vault_open(p, password).unwrap_err().code, "vault.rolled_back", "{case}, {p:?}");
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_opened_by_its_own_path_once_opens_by_the_shared_drive_letter_again() {
        // The way out team-vault.md names: nothing is forgotten, so Windows Hello stays on.
        let (mut f, z, [a, b]) = two_sites();
        let (path, own) = (z.join("team.rmvault"), b.join("team.rmvault"));
        // B is refused where A was before: never opened on this PC, then with a colleague's new
        // master password.
        for (case, password) in [("not known yet", "masterb"), ("another password", "newer")] {
            if password == "newer" {
                UnlockedVault::rekey_file(&own, "masterb", password, KdfParams::MIN).unwrap();
            }
            points_to(&z, &b);
            assert_eq!(f.svc.vault_open(&path, password).unwrap_err().code, "vault.rolled_back", "{case}");
            f.svc.vault_open(&own, password).unwrap();
            for (site, password) in [(&b, password), (&a, "master"), (&b, password)] {
                points_to(&z, site);
                let r = f.svc.vault_open(&path, password).unwrap_or_else(|e| panic!("{case}, {site:?}: {e:?}"));
                assert_eq!(r.status.audit_warning, None, "{case}, {site:?}");
            }
            f.svc.vault_lock();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_older_file_whose_path_cannot_be_resolved_does_not_open_by_a_shared_drive_letter() {
        // The drive letter was A's first: B's marks are kept at its own place alone.
        let (mut f, z, [_, b]) = two_sites();
        let (path, own) = (z.join("team.rmvault"), b.join("team.rmvault"));
        points_to(&z, &b);
        f.svc.vault_open(&own, "masterb").unwrap();
        for n in ["b2", "b3", "b4", "b5", "b6"] {
            f.svc.session_save(ssh(n)).unwrap();
        }
        let older = f.vault_dir.join("older.rmvault");
        fs::copy(&own, &older).unwrap();
        f.svc.vault_open(&path, "masterb").unwrap();
        f.svc.session_save(ssh("b7")).unwrap();
        f.svc.vault_lock();
        let mark = revision(&own);
        points_to(&own, &without_a_real_path(&b, &older));

        let err = f.svc.vault_open(&path, "masterb").unwrap_err();

        assert_eq!((err.code.as_str(), err.mark), ("vault.rolled_back", Some(mark)));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_that_held_another_vault_before_may_be_the_users_link_now() {
        // As RAK 1.9.4 allowed: the old vault moved away, its path leads to the one used daily.
        let (mut f, _) = with_an_older_copy();
        fs::rename(f.path(), f.vault_dir.join("archive.rmvault")).unwrap();
        let daily = f.vault_dir.join("daily.rmvault");
        f.svc.vault_create(&daily, "other").unwrap();
        f.svc.vault_lock();
        points_to(&f.path(), &daily);
        let r = f.svc.vault_open(&f.path(), "other").unwrap();
        assert_eq!(r.status.audit_warning, None);
        // An older copy that was opened at its own path is still none in place of the first one.
        f.svc.vault_open(&f.vault_dir.join("older.rmvault"), "master").unwrap();
        f.svc.vault_lock();
        points_to(&f.path(), &f.vault_dir.join("older.rmvault"));
        assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
    }

    #[test]
    fn a_file_missing_while_its_name_is_resolved_is_not_read() {
        // It could be there again, as an older one, by the time it is read.
        let mut f = team();
        f.svc.vault_lock();
        let path = f.path();
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let names = VaultNames::resolve(&path);
        assert_eq!(names.as_ref().unwrap_err().kind(), std::io::ErrorKind::NotFound);
        fs::write(&path, bytes).unwrap();
        let (svc, _, _dir) = shared(f);
        let e = VaultService::open_outside_by(|| svc.lock().unwrap(), &path, names, None, |_| panic!("read")).unwrap_err();
        assert_eq!(e.code, "vault.io");
        let mut svc = svc.lock().unwrap();
        assert_eq!(svc.failed_attempts(), 0, "no password was tried");
        svc.vault_open(&path, "master").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_path_leading_to_another_file_by_the_time_it_is_read_is_checked_again() {
        // The user opens the vault through a link for the first time: only its resolved name is
        // known. The link leads to an unknown file while the names are resolved, and to the
        // vault, put back to an older state, when it is read.
        let (f, older) = with_an_older_copy();
        fs::copy(&older, f.path()).unwrap();
        let link = f.vault_dir.join("link.rmvault");
        std::os::unix::fs::symlink(&older, &link).unwrap();
        let (svc, path, _dir) = shared(f);
        let tries = std::cell::Cell::new(0);
        let r = VaultService::open_outside_by(
            || svc.lock().unwrap(),
            &link,
            VaultNames::resolve(&link),
            None,
            |marks| {
                if tries.replace(tries.get() + 1) == 0 {
                    fs::remove_file(&link).unwrap();
                    std::os::unix::fs::symlink(&path, &link).unwrap();
                }
                UnlockedVault::open_above_by(&link, "master", |file| marks.floor_for(file), None)
            },
        );
        assert_eq!(r.unwrap_err().code, "vault.rolled_back");
        assert_eq!(tries.get(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn what_an_earlier_rak_knew_by_the_resolved_name_alone_goes_on() {
        // A vault opened through a linked folder (a mapped drive) with RAK 1.9.4, then with this
        // version: nothing new is asked, and from now on it is known under both names.
        let mut f = team();
        let path = linked(&f);
        f.svc.vault_open(&path, "master").unwrap();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        f.svc.vault_lock();
        let older = fs::read(f.path()).unwrap();
        f.svc.vault_open(&path, "master").unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_lock();
        let (genuine, now) = (fs::read(f.path()).unwrap(), f.svc.settings_get());
        known_by_resolved_name_only(&mut f.svc, &path);

        let mut next = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        fs::write(f.path(), older).unwrap();
        assert_eq!(next.vault_open(&path, "master").unwrap_err().code, "vault.rolled_back");
        fs::write(f.path(), genuine).unwrap();
        let r = next.vault_open(&path, "master").unwrap();
        assert_eq!(r.status.audit_warning, None);
        let params = next.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!(params.confirmed_key.as_deref(), Some("SHA256:echt"));
        let s = Settings::load(&f.data_dir);
        assert_eq!((s.marks, s.audit_marks, s.binding_baseline), (now.marks, now.audit_marks, now.binding_baseline));
        assert_eq!(s.key_pins, now.key_pins);
    }

    #[cfg(unix)]
    #[test]
    fn forgetting_the_stored_state_clears_both_names_of_the_file() {
        // The user's own link leads to another vault now, with a lower revision.
        let (mut f, older) = with_an_older_copy();
        let link = f.vault_dir.join("aktuell.rmvault");
        std::os::unix::fs::symlink(f.path(), &link).unwrap();
        f.svc.vault_open(&link, "master").unwrap();
        assert_eq!(f.svc.vault_forget_mark(&link).unwrap_err().code, "input.invalid", "it is open");
        assert_eq!(f.svc.vault_forget_mark(&f.path()).unwrap_err().code, "input.invalid", "also under its other name");
        f.svc.vault_lock();
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&older, &link).unwrap();
        assert_eq!(f.svc.vault_open(&link, "master").unwrap_err().code, "vault.rolled_back");

        f.svc.vault_forget_mark(&link).unwrap();

        assert_eq!(mark_of(&f.svc, &link), None);
        assert!(mark_of(&f.svc, &f.path()).is_some(), "the first vault keeps its own");
        f.svc.vault_open(&link, "master").unwrap();
        assert!(names(&f.svc).is_empty());
        assert_eq!(f.svc.vault_status().audit_warning, None);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_vault_starts_without_the_marks_of_both_names() {
        let mut f = team();
        let path = linked(&f);
        f.svc.vault_open(&path, "master").unwrap();
        for n in ["a", "b", "c"] {
            f.svc.session_save(ssh(n)).unwrap();
        }
        f.svc.vault_lock();
        fs::remove_file(f.path()).unwrap();
        f.svc.vault_create(&path, "master").unwrap();
        for p in [&path, &fs::canonicalize(f.path()).unwrap()] {
            assert_eq!(mark_of(&f.svc, p), Some(revision(p)), "{p:?}");
            assert_eq!(f.svc.vault_open(p, "master").unwrap().status.audit_warning, None, "{p:?}");
        }
    }

    #[test]
    fn copies_have_their_own_mark() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let team_mark = mark_of(&f.svc, &f.path());
        let export = f.vault_dir.join("export.rmvault");
        let copy = f.vault_dir.join("kopie.rmvault");
        f.svc.vault_export(&export).unwrap();
        f.svc.vault_save_as_copy(&copy).unwrap();
        assert_eq!((mark_of(&f.svc, &export), mark_of(&f.svc, &copy)), (None, None), "written, not seen");

        for c in [&export, &copy] {
            f.svc.vault_open(c, "master").unwrap();
            for n in ["a", "b", "c"] {
                f.svc.session_save(ssh(n)).unwrap();
            }
            assert_eq!(mark_of(&f.svc, c), Some(revision(c)));
            f.svc.vault_lock();
        }

        assert_eq!(mark_of(&f.svc, &f.path()), team_mark, "the team file's mark is untouched");
        assert!(revision(&export) > revision(&f.path()));
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(names(&f.svc), ["web"]);
    }

    #[test]
    fn change_password_reports_the_conversion_to_format_4() {
        // a personal vault below 4 converts silently
        let mut f = fixture();
        UnlockedVault::create_at_version(&f.path(), "master", KdfParams::MIN, VaultData::default(), 3).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(format_version(&f.path()), 3);
        assert!(!f.svc.take_format_raised());
        f.svc.vault_change_password("master", "neues-passwort").unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
    }
}
