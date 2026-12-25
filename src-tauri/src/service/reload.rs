//! Reload, reopen, the poll of the vault file, rollback handling and restoring from a backup.

use super::*;

impl VaultService {
    /// Discard unsaved changes and re-read the file (after a conflict). A file below the mark
    /// is not taken: `vault.rolled_back`, the state in memory stays.
    pub fn vault_reload(&mut self, password: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::reload_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), password)
    }

    /// [`Self::vault_reload`] with the service behind `svc`: the file is opened without its
    /// lock (see [`unlock_outside`]). A save or a state taken over meanwhile reads it again.
    pub fn reload_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, password: &str) -> Res<()> {
        unlock_outside(
            svc,
            |s| s.key_plan(),
            |plan| UnlockedVault::open_above(&plan.path, password, Some(plan.floor), None),
            |s, plan, fresh| s.reload_finish(plan, fresh),
        )
    }

    fn reload_finish(&mut self, plan: KeyPlan, fresh: Result<UnlockedVault, VaultError>) -> Unlocked<()> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        if self.vault.as_ref().map(UnlockedVault::floor) != Some(plan.floor) {
            return Unlocked::Again;
        }
        let fresh = match (fresh, &self.vault) {
            (Ok(fresh), Some(v)) => fresh.in_place_of(v),
            (Ok(_), None) => return Unlocked::Done(Err(CommandError::locked())),
            (Err(e), _) => return Unlocked::Done(Err(self.vault_error(e))),
        };
        self.install(fresh);
        self.unsaved = false;
        self.rolled_back = false;
        self.upgrade_pending = false;
        // The queued events went with the old state: a FormatUpgraded entry is asked for again.
        self.format4_pending = false;
        self.format4_accepted = false;
        self.conflicts.clear();
        self.deletes_in_conflict.clear();
        self.follow_binding_scope();
        self.raise_mark();
        self.check_audit();
        Unlocked::Done(Ok(()))
    }

    /// "Meinen Stand zurückschreiben" after `vault.rolled_back`: the state in memory is
    /// written above the mark with the current key (revision mark + 1), not merged with the
    /// older file. Is the file no longer older (a colleague wrote back first), it is a normal
    /// save that merges with theirs.
    pub fn vault_write_back(&mut self) -> Res<()> {
        self.format4_first()?;
        self.write_with(|v| v.write_back()).map_err(|(e, _)| e)
    }

    /// "Aus Sicherung wiederherstellen", step 1: open the backup file at `backup` with its own
    /// `password` and keep its content until [`Self::vault_restore_confirm`]; nothing changes
    /// yet. Returns what the user confirms: revision, time, last writer, number of sessions.
    /// A backup of another vault (another `vault_id`) is `vault.backup_foreign`; one without
    /// `vault_id` (before the team upgrade) is taken. A previous pick is dropped first, also
    /// when this one fails.
    pub fn vault_restore_pick(&mut self, backup: &Path, password: &str) -> Res<BackupInfo> {
        self.picked_backup = None;
        let own_id = self.team_id()?;
        // At any revision: a backup from before the vault moved to an export of itself can be far
        // above it, and its revision goes nowhere.
        let mut b = UnlockedVault::open_above_by(backup, password, |file| Some(*file), None)?;
        if b.data.vault_id.is_some_and(|id| Some(id) != own_id) {
            return Err(CommandError::new("vault.backup_foreign"));
        }
        let content = std::mem::take(&mut b.data);
        let mtime_ms = std::fs::metadata(backup)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_millis()).ok());
        let info = BackupInfo {
            revision: b.floor().revision,
            saved_at_ms: content.last_writer.as_ref().map(|w| w.at_ms).or(mtime_ms),
            by: content.last_writer.as_ref().map(|w| w.who.clone()),
            sessions: content.sessions.len(),
        };
        self.picked_backup = Some((content, info.revision));
        Ok(info)
    }

    /// The user does not restore the picked backup: its content is dropped (and wiped).
    pub fn vault_restore_cancel(&mut self) {
        self.picked_backup = None;
    }

    /// "Aus Sicherung wiederherstellen", step 2, after the user confirmed what
    /// [`Self::vault_restore_pick`] showed: its content replaces sessions, folders,
    /// credentials and known hosts; the vault keeps its `vault_id` and key. Written under the
    /// write lock with the current key and revision max(mark, file) + 1, so neither an old
    /// revision nor an old password reaches the share and every PC takes it as the newest
    /// state. Without a pick: `input.invalid`.
    pub fn vault_restore_confirm(&mut self) -> Res<()> {
        let own_id = self.team_id()?;
        if self.picked_backup.is_none() {
            return Err(CommandError::invalid());
        }
        // The pick stays: the restore is repeated once the question is answered.
        self.format4_first()?;
        let (content, revision) = self.picked_backup.take().ok_or_else(CommandError::invalid)?;
        if content.vault_id.is_some_and(|id| Some(id) != own_id) {
            return Err(CommandError::new("vault.backup_foreign"));
        }
        let before = self.snapshot()?;
        self.vault_mut()?.replace_content(content, revision);
        self.write_with(|v| v.write_back()).map_err(|(e, kept)| {
            if let (false, Some(v)) = (kept, self.vault.as_mut()) {
                v.data = before;
                // Nothing was restored: the queued `Restored` event goes too.
                v.retract_last_event();
            }
            e
        })
    }

    /// This PC forgets every high-water mark of the vault file at `path` (under any
    /// `vault_id`): the next open is a first contact again, the password is tried and a new
    /// mark is made. The way back when the file there was replaced on purpose by one with
    /// another key (e.g. restored from a NAS backup older than the last password change).
    pub fn vault_forget_mark(&mut self, path: &Path) -> Res<()> {
        self.forget_marks(&VaultNames::resolve(path).map_err(VaultError::Io)?)
    }

    /// [`Self::vault_forget_mark`] of the vault file `names`.
    pub fn forget_marks(&mut self, names: &VaultNames) -> Res<()> {
        if self.mark_names.as_ref().is_some_and(|open| open.iter().any(|n| names.has(n))) {
            // The open vault would raise it again at once.
            return Err(CommandError::invalid());
        }
        for name in names.iter() {
            self.settings.forget_marks_of_path(name);
        }
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
    }

    /// The open vault's file and the files beside it that belong to it: its `.bak`, the
    /// advisory `.lock` and the write lock. An export must never be written over any of them.
    pub fn vault_files(&self) -> Vec<PathBuf> {
        let Some(v) = self.vault.as_ref() else { return Vec::new() };
        let path = v.file();
        vec![path.to_path_buf(), rm_vault::store::bak_path(path), lockfile::lock_path(path), rm_vault::writelock::writing_path(path)]
    }

    /// The open vault's file, for what lies beside it (the lock file to renew, the `.bak`); also
    /// with an unsaved change.
    pub fn lock_target(&self) -> Option<PathBuf> {
        self.vault.as_ref().map(|v| v.file().to_path_buf())
    }

    /// Where the background poll looks: the vault file and the stamp it was last read at.
    /// `None` while locked or while an own change is not saved yet (nothing is taken over),
    /// except after a rollback: then the poll keeps looking until the file is repaired. A file
    /// refused a few times is not read again until it changes: a large one would keep the
    /// network and every PC busy at each poll.
    pub fn watch_target(&self) -> Option<(PathBuf, Option<FileStamp>)> {
        let v = self.vault.as_ref().filter(|_| !self.unsaved || self.rolled_back)?;
        let given_up = self.refused.filter(|(_, reads)| *reads >= REFUSED_READS).map(|(stamp, _)| stamp);
        Some((v.file().to_path_buf(), given_up.or(v.stamp())))
    }

    /// Take over the file's state read by the poll (`bytes` at `stamp`, no lock held while
    /// reading). Checks again that the vault is unlocked and has no unsaved change, as
    /// either may have changed since [`Self::watch_target`]. A damaged or unreadable file (or one
    /// with a revision no vault gets to, [`Floor::check`]) keeps the old state, quietly: it is
    /// probably being written right now. A file below the mark is not taken over; the newer
    /// state in memory then counts as unsaved until the file is back at or above the mark
    /// ([`Self::after_rollback`]).
    pub fn apply_refresh(&mut self, bytes: &[u8], stamp: FileStamp) -> Res<RefreshOutcome> {
        if self.unsaved && !self.rolled_back {
            return Ok(RefreshOutcome::Unchanged);
        }
        let before = self.refused.take();
        let (outcome, refused) = self.refresh(bytes, stamp);
        if refused {
            let reads = before.filter(|(s, _)| *s == stamp).map_or(0, |(_, reads)| reads);
            self.refused = Some((stamp, reads + 1));
        }
        Ok(outcome)
    }

    /// [`Self::apply_refresh`] after its checks. Also returns whether the file is refused:
    /// reading the same state again would lead to nothing else.
    fn refresh(&mut self, bytes: &[u8], stamp: FileStamp) -> (RefreshOutcome, bool) {
        let waiting = self.rolled_back;
        let Some(v) = self.vault.as_mut() else { return (RefreshOutcome::Unchanged, false) };
        // A repair (write-back, restore) is always above the mark. Another state at exactly
        // the mark's revision was saved onto the older file by a PC that never saw the
        // newest one: taking it over would drop this PC's newer state. It waits for the user.
        if waiting && rm_vault::peek(bytes).is_ok_and(|file| file.revision == v.floor().revision) && !v.is_last_read(bytes) {
            return (RefreshOutcome::Unchanged, true);
        }
        match v.refresh_from(bytes, stamp) {
            // After a rollback this happens only without an own change (data == base).
            Ok(Refreshed::Updated { by }) => {
                self.unsaved = false;
                self.rolled_back = false;
                self.follow_binding_scope();
                self.raise_mark();
                self.check_audit();
                (RefreshOutcome::Updated { by: by.map(|w| w.who) }, false)
            }
            Ok(Refreshed::Unchanged) if waiting => self.after_rollback(bytes),
            Ok(Refreshed::Unchanged) => (RefreshOutcome::Unchanged, false),
            Err(VaultError::PasswordChanged) => (RefreshOutcome::PasswordChanged, true),
            Err(VaultError::RolledBack { file, mark, .. }) => {
                self.unsaved = true;
                self.rolled_back = true;
                (RefreshOutcome::RolledBack { file, mark }, true)
            }
            Err(_) => (RefreshOutcome::Unchanged, true),
        }
    }

    /// The poll read `bytes` while this PC waits after a rollback, and nothing was taken
    /// over. Still below the mark (or read while it was being replaced): the wait goes on.
    /// Otherwise the file holds exactly this PC's last state (the wait ends), or this PC
    /// changed something meanwhile: that change is saved onto the file, merged like any
    /// save (it runs under the service lock, once per repair). A conflict waits for the
    /// user as after a failed save; a file put back again, or busy, waits for the next poll.
    /// Returns what [`Self::refresh`] does.
    fn after_rollback(&mut self, bytes: &[u8]) -> (RefreshOutcome, bool) {
        let Some(v) = self.vault.as_ref() else { return (RefreshOutcome::Unchanged, false) };
        if rm_vault::peek(bytes).map_or(true, |file| v.floor().refuses(&file)) {
            return (RefreshOutcome::Unchanged, false);
        }
        if !v.has_own_change() {
            self.unsaved = false;
            self.rolled_back = false;
            self.raise_mark();
            return (RefreshOutcome::Updated { by: None }, false);
        }
        match self.vault_save() {
            Ok(()) => (RefreshOutcome::Updated { by: None }, false),
            Err(e) if Self::needs_the_user(&e.code) => {
                self.rolled_back = false;
                (RefreshOutcome::SaveProblem { code: e.code }, false)
            }
            Err(e) => (RefreshOutcome::Unchanged, !Self::passes_by_itself(&e.code)),
        }
    }

    /// After a repaired rollback, a save error the user has to decide (a conflict, also the
    /// 1.1 one of a vault that stayed personal after "Nein" to the team upgrade: every later
    /// poll would only run into it again; the team-upgrade question) ends the wait; any other
    /// (busy, put back again, a share error) is tried again at the next poll, but not for good
    /// unless it [passes by itself](Self::passes_by_itself).
    fn needs_the_user(code: &str) -> bool {
        matches!(
            code,
            "vault.merge_conflict"
                | "vault.conflict"
                | "vault.upgrade_question"
                | "vault.format4_question"
                | "vault.format5_question"
        )
    }

    /// A save error that has nothing to do with the state of the file: the same file may take
    /// the change at a later poll. After any other (damaged, another key) only a new state helps.
    fn passes_by_itself(code: &str) -> bool {
        matches!(code, "vault.busy" | "vault.io" | "vault.missing")
    }

    /// A colleague changed the master password (`vault.password_changed`): continue with
    /// the new one. An unsaved change is merged onto the file's state and saved; should
    /// that conflict, `vault.merge_conflict` lists the records (`vault_conflicts`). A file
    /// below the mark is refused before the password is tried (`vault.rolled_back`).
    pub fn vault_reopen(&mut self, password: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::reopen_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), password)
    }

    /// [`Self::vault_reopen`] with the service behind `svc`: the file is opened with the new
    /// password without its lock (see [`unlock_outside`]).
    pub fn reopen_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, password: &str) -> Res<()> {
        unlock_outside(
            svc,
            |s| s.key_plan(),
            |plan| open_for_reopen(&plan.path, password, plan.floor),
            |s, plan, fresh| s.reopen_finish(plan, fresh),
        )
    }

    fn reopen_finish(&mut self, plan: KeyPlan, fresh: Result<UnlockedVault, VaultError>) -> Unlocked<()> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        let Some(v) = self.vault.as_mut() else { return Unlocked::Done(Err(CommandError::locked())) };
        if v.floor() != plan.floor {
            return Unlocked::Again;
        }
        let id_before = v.data.vault_id;
        let reopened = fresh.and_then(|fresh| v.reopen_with(fresh));
        v.set_writer(writer_name());
        self.follow_vault_id(id_before);
        if reopened.is_ok() {
            self.refused = None;
            self.follow_binding_scope();
            self.check_audit();
        }
        // The file was checked against the mark (also when the merge conflicts).
        self.raise_mark();
        Unlocked::Done(match reopened {
            Ok(()) if self.unsaved => self.vault_save(),
            Ok(()) => Ok(()),
            Err(VaultError::MergeConflict(c)) => {
                self.conflicts = c;
                self.unsaved = true;
                Err(CommandError::new("vault.merge_conflict"))
            }
            Err(e) => Err(self.vault_error(e)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use rm_vault::Side;
    use std::fs;

    #[test]
    fn lock_target_follows_lock_and_unlock() {
        let mut f = unlocked();
        assert_eq!(f.svc.lock_target(), Some(f.path()));
        f.svc.vault_lock();
        assert_eq!(f.svc.lock_target(), None);
    }

    #[test]
    fn a_save_while_a_reload_derives_its_key_is_read_again() {
        let (svc, _path, _dir) = shared(team());
        let s = svc.clone();
        while_next_derivation(move || {
            s.lock().unwrap().session_save(ssh("web")).unwrap();
        });
        VaultService::reload_outside(|| svc.lock().unwrap(), "master").unwrap();
        assert_eq!(svc.lock().unwrap().tree().unwrap().sessions.len(), 1, "the state after the save");
    }

    #[test]
    fn a_lock_while_the_key_is_derived_wins() {
        for step in ["reload", "reopen", "change_password"] {
            let (svc, _path, _dir) = shared(team());
            let s = svc.clone();
            while_next_derivation(move || s.lock().unwrap().vault_lock());
            let lock = || svc.lock().unwrap();
            let r = match step {
                "reload" => VaultService::reload_outside(lock, "master"),
                "reopen" => VaultService::reopen_outside(lock, "master"),
                _ => VaultService::change_password_outside(lock, "master", "neu"),
            };
            assert_eq!(r.unwrap_err().code, "vault.locked", "{step}");
            assert!(!svc.lock().unwrap().vault_status().unlocked, "{step}");
        }
    }

    #[test]
    fn apply_refresh_reports_the_writer() {
        let mut f = team();
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let out = f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap();
        assert_eq!(out, RefreshOutcome::Updated { by: Some(writer_name()) });
        assert_eq!(f.svc.tree().unwrap().folders.len(), 1);
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
    }

    #[test]
    fn refresh_with_damaged_file_keeps_the_old_state_quietly() {
        let mut f = team();
        f.svc.folder_save(None, None, "Alt".into(), None, None).unwrap();
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let out = f.svc.apply_refresh(&bytes[..bytes.len() / 2], stamp_of(&f)).unwrap();
        assert_eq!(out, RefreshOutcome::Unchanged);
        assert_eq!(f.svc.tree().unwrap().folders.len(), 1);
    }

    #[test]
    fn no_watch_target_while_unsaved_or_locked() {
        let mut f = team();
        let (path, stamp) = f.svc.watch_target().unwrap();
        assert_eq!(path, f.path());
        assert_eq!(stamp, Some(stamp_of(&f)));

        // an own change that cannot be saved stays in memory: nothing is taken over meanwhile
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        f.svc.vault_mut().unwrap().data.folders.push(Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "Mein".into(),
            modified_ms: 0,
            modified_by: None,
            icon: None,
            color: None,
        });
        f.svc.unsaved = true;
        assert!(f.svc.watch_target().is_none());
        let bytes = fs::read(f.path()).unwrap();
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
        assert_eq!(f.svc.vault().unwrap().data.folders.len(), 1);

        f.svc.unsaved = false;
        f.svc.vault_lock();
        assert!(f.svc.watch_target().is_none());
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
    }

    #[test]
    fn password_changed_elsewhere_then_reopen_saves() {
        let mut f = team();
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.change_password("neu", KdfParams::MIN).unwrap();
        drop(other);
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.password_changed");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "kept in memory");
        assert_eq!(f.svc.vault_reopen("master").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_reopen("neu").unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions.len(), 1);
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions.len(), 2);
    }

    #[test]
    fn restore_pick_returns_info_and_changes_nothing() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        let bytes = fs::read(f.path()).unwrap();

        let info = f.svc.vault_restore_pick(&backup, "master").unwrap();

        assert_eq!((info.revision, info.sessions, info.by.clone()), (revision(&backup), 2, Some(writer_name())));
        let written = UnlockedVault::open(&backup, "master").unwrap().data.last_writer.unwrap().at_ms;
        assert_eq!(info.saved_at_ms, Some(written));
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["savedAtMs"].as_i64(), Some(written));
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "nothing written");
        assert_eq!(names(&f.svc), ["db", "mail", "web"], "nothing replaced");
        assert!(!f.svc.vault_status().unsaved);
        // Without a last writer (written by RAK 1.1): the file's time instead.
        let legacy = f.vault_dir.join("alt.rmvault");
        UnlockedVault::create(&legacy, "master", KdfParams::MIN).unwrap();
        let info = f.svc.vault_restore_pick(&legacy, "master").unwrap();
        assert_eq!((info.by, info.sessions), (None, 0));
        let mtime = fs::metadata(&legacy).unwrap().modified().unwrap();
        let ms = mtime.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert_eq!(info.saved_at_ms, Some(ms));
        // A wrong password or another vault's backup: an error, and no pick is kept.
        assert_eq!(f.svc.vault_restore_pick(&backup, "falsch").unwrap_err().code, "vault.wrong_password");
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        let other = f.vault_dir.join("anderer.rmvault");
        let foreign = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&other, "master", KdfParams::MIN, foreign).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        assert_eq!(f.svc.vault_restore_pick(&other, "master").unwrap_err().code, "vault.backup_foreign");
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid", "a new pick drops the old one");
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
    }

    #[test]
    fn restore_confirm_applies_the_picked_backup() {
        let mut f = team();
        f.svc.session_save(ssh("aus-sicherung")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("danach")).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        fs::remove_file(&backup).unwrap(); // what was picked is applied, not what is there now
        let before = revision(&f.path());

        f.svc.vault_restore_confirm().unwrap();

        assert_eq!(names(&f.svc), ["aus-sicherung"]);
        assert_eq!(revision(&f.path()), before + 1);
        let v = UnlockedVault::open(&f.path(), "master").unwrap();
        assert_eq!(v.data.sessions.len(), 1);
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid", "applied once");
        // Cancelled: nothing to confirm any more.
        f.svc.vault_export(&backup).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_restore_cancel();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn restore_confirm_without_pick_is_refused() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
        assert_eq!(names(&f.svc), ["web"]);
        f.svc.vault_lock();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "vault.locked");
        let backup = f.vault_dir.join("main.rmvault");
        assert_eq!(f.svc.vault_restore_pick(&backup, "master").unwrap_err().code, "vault.locked");
    }

    #[test]
    fn lock_drops_the_picked_backup() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        assert_eq!(names(&f.svc), ["db", "web"]);
        // Opening another vault drops it as well.
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_open(&backup, "master").unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn rollback_while_open_is_kept_until_written_back() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mark = revision(&f.path());
        fs::write(f.path(), &older).unwrap();
        let file = revision(&f.path());
        let p = f.path();

        // The poll notices it; the newer state stays in memory and counts as unsaved.
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { file, mark });
        assert!(f.svc.vault_status().unsaved);
        // The poll keeps looking at the file (a colleague may repair it) and reports it again.
        assert!(f.svc.watch_target().is_some());
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { file, mark });
        assert_eq!(names(&f.svc), ["web"]);
        // Saving, reopening, reloading and changing the password are refused, nothing is written.
        let err = f.svc.session_save(ssh("db")).unwrap_err();
        assert_eq!((err.code.as_str(), err.file, err.mark), ("vault.rolled_back", Some(file), Some(mark)));
        assert_eq!(names(&f.svc), ["db", "web"], "kept in memory");
        assert_eq!(f.svc.vault_reopen("master").unwrap_err().code, "vault.rolled_back");
        assert_eq!(f.svc.vault_reload("master").unwrap_err().code, "vault.rolled_back");
        assert_eq!(f.svc.vault_change_password("master", "neu-und-lang").unwrap_err().code, "vault.rolled_back");
        assert_eq!(fs::read(f.path()).unwrap(), older);
        assert_eq!(names(&f.svc), ["db", "web"]);

        f.svc.vault_write_back().unwrap();

        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark + 1));
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 2);
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(f.svc.vault_write_back().map(|_| revision(&f.path())).unwrap(), mark + 3, "nothing older: a save");
    }

    /// Two PCs on the shared file; the file is put back below both marks.
    fn rolled_back_for_both(f: &mut Fixture, b: &mut VaultService, older: &[u8]) {
        let p = f.path();
        next_file_time();
        fs::write(&p, older).unwrap();
        assert!(matches!(poll(b, &p), RefreshOutcome::RolledBack { .. }));
        assert!(matches!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { .. }));
    }

    #[test]
    fn a_pc_that_saw_a_rollback_follows_the_colleagues_write_back() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        let mark = revision(&p);
        rolled_back_for_both(&mut f, &mut b, &older);
        assert!(b.watch_target().is_some(), "B keeps looking at the file while it waits");

        f.svc.vault_write_back().unwrap();

        // B takes the repaired file over, without a message of its own.
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert!(!b.vault_status().unsaved);
        assert_eq!(names(&b), ["db", "web"]);
        assert_eq!(mark_of(&b, &p), Some(mark + 1));
        // ... and A's later saves as well.
        f.svc.session_save(ssh("mail")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&b), ["db", "mail", "web"]);
    }

    #[test]
    fn own_change_made_during_a_rollback_is_merged_once_the_file_is_repaired() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(b.session_save(ssh("mail")).unwrap_err().code, "vault.rolled_back");
        assert_eq!(fs::read(&p).unwrap(), older, "nothing written while the file is older");

        f.svc.vault_write_back().unwrap();
        f.svc.session_save(ssh("smtp")).unwrap();

        // B merges its own change onto the repaired file and writes it.
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert!(!b.vault_status().unsaved);
        assert_eq!(names_on_disk(&p), ["db", "mail", "smtp", "web"]);
        assert_eq!(names(&b), ["db", "mail", "smtp", "web"]);
        assert!(matches!(poll(&mut f.svc, &p), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&f.svc), ["db", "mail", "smtp", "web"]);
    }

    #[test]
    fn a_different_file_at_the_mark_revision_is_not_taken_over_while_waiting() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        // A third PC opens now and never sees the next revision.
        let mut c = VaultService::new(f.vault_dir.with_file_name("data-third"), Some(KdfParams::MIN));
        c.vault_open(&p, "master").unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        let mark = revision(&p);
        fs::write(&p, &older).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::RolledBack { .. }));
        // The third PC saves onto the older file: a different state at B's mark revision.
        c.session_save(ssh("mail")).unwrap();
        assert_eq!(revision(&p), mark);

        // Not a repair (that is always above the mark): B keeps its state and waits.
        assert_eq!(poll(&mut b, &p), RefreshOutcome::Unchanged);
        assert_eq!(names(&b), ["db", "web"]);
        assert!(b.vault_status().unsaved);
        assert!(b.watch_target().is_some());
    }

    #[test]
    fn only_a_conflict_or_the_upgrade_question_ends_the_wait_after_a_rollback() {
        assert!(VaultService::needs_the_user("vault.merge_conflict"));
        assert!(VaultService::needs_the_user("vault.upgrade_question"));
        for code in ["vault.io", "vault.busy", "vault.rolled_back", "vault.missing", "vault.password_changed"] {
            assert!(!VaultService::needs_the_user(code), "{code} waits for the next poll");
        }
        // Tried for as long as it takes; after any other error only a few times.
        for code in ["vault.io", "vault.busy", "vault.missing"] {
            assert!(VaultService::passes_by_itself(code), "{code}");
        }
        for code in ["vault.wrong_password", "vault.corrupt", "vault.rolled_back", "vault.password_changed"] {
            assert!(!VaultService::passes_by_itself(code), "{code}");
        }
    }

    /// A poll as in the app: a file at the stamp given to it is not read. Returns whether it was.
    fn poll_reads(svc: &mut VaultService, p: &Path) -> bool {
        let (_, last) = svc.watch_target().unwrap();
        if last == rm_vault::file_stamp(p).ok() {
            return false;
        }
        assert_eq!(poll(svc, p), RefreshOutcome::Unchanged);
        true
    }

    /// `b` saw a newer state than `older`, which is put back; `b` made a change of its own
    /// since if `own_change`. Returns the newer state.
    fn waiting_after_a_rollback(f: &mut Fixture, b: &mut VaultService, own_change: bool) -> Vec<u8> {
        let p = f.path();
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(b, &p), RefreshOutcome::Updated { .. }));
        let newer = fs::read(&p).unwrap();
        rolled_back_for_both(f, b, &older);
        if own_change {
            assert_eq!(b.session_save(ssh("mail")).unwrap_err().code, "vault.rolled_back");
        }
        newer
    }

    #[test]
    fn a_file_refused_while_waiting_after_a_rollback_is_not_read_at_every_poll() {
        // A forged header: the mark's own revision (never taken over then), or one above it,
        // onto which the own change cannot be saved.
        for own_change in [false, true] {
            let mut f = team();
            let p = f.path();
            let mut b = colleague(&f);
            let newer = waiting_after_a_rollback(&mut f, &mut b, own_change);
            let mark = rm_vault::peek(&newer).unwrap().revision;
            let mut forged = fs::read(&p).unwrap();
            forged[127..135].copy_from_slice(&(if own_change { mark + 5 } else { mark }).to_le_bytes());
            next_file_time();
            fs::write(&p, &forged).unwrap();
            for _ in 0..REFUSED_READS {
                assert!(poll_reads(&mut b, &p), "own_change={own_change}");
            }
            assert!(!poll_reads(&mut b, &p), "own_change={own_change}");
            assert_eq!(names(&b).len(), if own_change { 2 } else { 1 }, "the state in memory stays");
            assert!(b.vault_status().unsaved);

            // The newer state is put back: the wait ends as before.
            fs::write(&p, &newer).unwrap();
            assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }), "own_change={own_change}");
            assert!(!b.vault_status().unsaved);
            assert_eq!(names_on_disk(&p).len(), if own_change { 2 } else { 1 });
        }
    }

    #[test]
    fn a_save_after_a_rollback_that_fails_for_now_is_tried_at_every_poll() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        waiting_after_a_rollback(&mut f, &mut b, true);
        next_file_time();
        f.svc.vault_write_back().unwrap();
        // The backup cannot be written: `vault.io`.
        let bak = rm_vault::store::bak_path(&p);
        let _ = fs::remove_file(&bak);
        fs::create_dir_all(bak.join("in the way")).unwrap();
        for _ in 0..=REFUSED_READS {
            assert!(poll_reads(&mut b, &p));
        }
        fs::remove_dir_all(&bak).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert_eq!(names_on_disk(&p), ["db", "mail"]);
    }

    #[test]
    fn a_conflict_after_a_repaired_rollback_is_a_save_problem() {
        let mut f = team();
        let p = f.path();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(b.session_save(edited(ssh("von b"), &id)).unwrap_err().code, "vault.rolled_back");

        f.svc.vault_write_back().unwrap();
        f.svc.session_save(edited(ssh("von a"), &id)).unwrap();
        let written = fs::read(&p).unwrap();

        assert_eq!(poll(&mut b, &p), RefreshOutcome::SaveProblem { code: "vault.merge_conflict".into() });
        assert_eq!(b.vault_conflicts().len(), 1);
        assert!(b.vault_status().unsaved);
        assert!(b.watch_target().is_none(), "the conflict waits for the user");
        assert_eq!(fs::read(&p).unwrap(), written, "nothing written over the colleague's change");
    }

    #[test]
    fn declined_upgrade_after_repaired_rollback_does_not_retry_every_poll() {
        // "Nein" to the team upgrade: the vault saves like 1.1, a file changed elsewhere is a
        // conflict and never merged. The own change made while the file was put back cannot
        // be written onto the repaired file: the poll says so once and does not try again at
        // every tick; only a save does.
        let mut f = unlocked();
        let p = f.path();
        f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.upgrade_declined = true; // "Nein" there too
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(f.svc.session_save(ssh("mail")).unwrap_err().code, "vault.rolled_back");
        b.vault_write_back().unwrap(); // the colleague repairs the file
        let repaired = fs::read(&p).unwrap();

        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::SaveProblem { code: "vault.conflict".into() });
        assert!(f.svc.watch_target().is_none(), "the conflict waits for the user");
        // The same bytes again: no save is tried (it would wait for the colleague's write lock).
        let held = rm_vault::writelock::acquire(&p, "kollege@pc", Duration::ZERO).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::Unchanged);
        assert!(started.elapsed() < rm_vault::writelock::TIMEOUT, "the poll tried to write");
        drop(held);
        assert_eq!(fs::read(&p).unwrap(), repaired, "the file is byte-equal");
        assert!(f.svc.vault_status().unsaved, "the change waits");
        assert_eq!(names(&f.svc), ["db", "mail", "web"]);
        // Saving (the dialog, the status bar) tries again.
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.conflict");
    }

    #[test]
    fn restore_from_backup_uses_the_current_key_and_a_higher_revision() {
        let mut f = team();
        f.svc.session_save(ssh("aus-sicherung")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap(); // the old master password
        let id = f.svc.team_id().unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "neu-und-lang").unwrap();
        f.svc.session_save(ssh("danach")).unwrap();
        let before = revision(&f.path());
        assert_eq!(restore(&mut f.svc, &backup, "falsch").unwrap_err().code, "vault.wrong_password");
        assert_eq!(revision(&f.path()), before, "a wrong backup password changes nothing");

        restore(&mut f.svc, &backup, "master").unwrap();

        assert_eq!(revision(&f.path()), before + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(before + 1));
        assert_eq!(names(&f.svc), ["aus-sicherung"]);
        assert!(UnlockedVault::open(&f.path(), "master").is_err(), "the backup's old password opens nothing");
        let v = UnlockedVault::open(&f.path(), "neu-und-lang").unwrap();
        assert_eq!((v.data.vault_id, v.data.sessions.len()), (id, 1));
        // A colleague takes it over as the newest state, without a rollback.
        assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&b), ["aus-sicherung"]);
        b.session_save(ssh("weiter")).unwrap();
    }

    #[test]
    fn restore_over_a_rolled_back_file_writes_above_the_mark() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = revision(&f.path());
        fs::write(f.path(), &older).unwrap();

        restore(&mut f.svc, &backup, "master").unwrap();

        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(names(&f.svc), ["web"]);
        let on_disk = UnlockedVault::open(&f.path(), "master").unwrap().data.sessions;
        assert_eq!(on_disk.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["web"]);
        assert!(!f.svc.vault_status().unsaved);
    }

    #[test]
    fn restore_refuses_a_backup_of_another_vault() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let other = f.vault_dir.join("anderer.rmvault");
        let foreign = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&other, "master", KdfParams::MIN, foreign).unwrap();

        assert_eq!(restore(&mut f.svc, &other, "master").unwrap_err().code, "vault.backup_foreign");

        assert_eq!(fs::read(f.path()).unwrap(), bytes, "nothing written");
        assert_eq!(names(&f.svc), ["web"], "nothing replaced");
        assert!(!f.svc.vault_status().unsaved);
        // A backup from before the team upgrade (no vault_id) is taken.
        let legacy = f.vault_dir.join("alt.rmvault");
        UnlockedVault::create(&legacy, "master", KdfParams::MIN).unwrap();
        restore(&mut f.svc, &legacy, "master").unwrap();
        assert!(names(&f.svc).is_empty());
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id, f.svc.team_id().unwrap());
        // Locked: nothing to restore into.
        f.svc.vault_lock();
        assert_eq!(restore(&mut f.svc, &legacy, "master").unwrap_err().code, "vault.locked");
    }

    #[test]
    fn normal_team_flows_never_report_a_rollback() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        let backup = f.vault_dir.join("sicherung.rmvault");
        b.vault_export(&backup).unwrap(); // with "master"
        let fine = |o: RefreshOutcome| assert!(!matches!(o, RefreshOutcome::RolledBack { .. }), "{o:?}");

        // Saves on both sides, polls in between.
        let id = f.svc.session_save(ssh("web")).unwrap();
        fine(poll(&mut b, &p));
        b.session_save(ssh("db")).unwrap();
        fine(poll(&mut f.svc, &p));
        // A poll that read the file before an own save finished is no news.
        b.folder_save(None, None, "B".into(), None, None).unwrap();
        let (stale_stamp, stale) = (rm_vault::file_stamp(&p).unwrap(), fs::read(&p).unwrap());
        f.svc.folder_save(None, None, "A".into(), None, None).unwrap(); // merges B's folder
        assert_eq!(f.svc.apply_refresh(&stale, stale_stamp).unwrap(), RefreshOutcome::Unchanged);
        fine(poll(&mut b, &p));
        // A merge conflict and its resolution.
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        f.svc.vault_resolve(vec![pick(&id, Side::Mine)]).unwrap();
        fine(poll(&mut b, &p));
        // A colleague changes the master password; this PC reopens with the new one.
        b.vault_change_password("master", "neu-und-lang").unwrap();
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::PasswordChanged);
        f.svc.vault_reopen("neu-und-lang").unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        fine(poll(&mut b, &p));
        // ... and while this PC is not running.
        f.svc.vault_lock();
        b.vault_change_password("neu-und-lang", "noch-ein-neues").unwrap();
        f.svc.vault_open(&p, "noch-ein-neues").unwrap();
        // An own password change, the colleague's poll and save.
        f.svc.vault_change_password("noch-ein-neues", "und-noch-eins").unwrap();
        assert_eq!(poll(&mut b, &p), RefreshOutcome::PasswordChanged);
        b.vault_reopen("und-noch-eins").unwrap();
        b.session_save(ssh("dns")).unwrap();
        fine(poll(&mut f.svc, &p));
        // A colleague restores a backup made with an earlier password.
        restore(&mut b, &backup, "master").unwrap();
        fine(poll(&mut f.svc, &p));
        assert!(names(&f.svc).is_empty(), "the backup's state");
        f.svc.session_save(ssh("nach-restore")).unwrap();
        fine(poll(&mut b, &p));
        // Restarts on both PCs.
        for svc in [&mut f.svc, &mut b] {
            svc.vault_lock();
            svc.vault_open(&p, "und-noch-eins").unwrap();
        }
        assert_eq!(names(&f.svc), ["nach-restore"]);
        assert_eq!(names(&b), ["nach-restore"]);
    }
}
