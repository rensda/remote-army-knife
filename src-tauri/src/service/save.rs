//! Saving: snapshots, commit, the write with merge and format questions, team and format-4 upgrades.

use super::*;

impl VaultService {
    /// State before a change, to undo it if saving fails.
    pub(super) fn snapshot(&self) -> Res<VaultData> {
        Ok(self.vault()?.data.clone())
    }

    /// Write the in-memory state, with `picks` for records both sides changed. A vault
    /// without `vault_id` is not written before the user answered the team upgrade
    /// (`vault.upgrade_question`); a team vault whose file is still below format 4 (RAK 1.4)
    /// not before the user agreed to the conversion (`vault.format4_question`). Did a
    /// colleague convert the file meanwhile, the save merges onto theirs without asking.
    /// `Err((error, kept))`: `kept` = the change stays in memory and `unsaved` is set (see
    /// [`keeps_change`]).
    pub(super) fn persist(&mut self, picks: &Picks) -> Result<(), (CommandError, bool)> {
        let Some(v) = self.vault.as_mut() else { return Err((CommandError::locked(), false)) };
        if v.data.vault_id.is_none() && !self.upgrade_declined {
            self.unsaved = true;
            self.upgrade_pending = true;
            return Err((CommandError::new("vault.upgrade_question"), true));
        }
        self.upgrade_pending = false;
        if Self::asks_format4(v) && !self.format4_accepted && !Self::converted_on_disk(v) {
            self.unsaved = true;
            self.format4_pending = true;
            return Err((CommandError::new(format_question(v.next_file_version())), true));
        }
        self.format4_pending = false;
        self.write_with(|v| v.save_with(picks))
    }

    /// Whether writing `v` needs the format-4 question first: the file is a team vault (its
    /// own `vault_id`, as last read or written) below version 4, which RAK 1.4 and older still
    /// open. Personal vaults convert silently, and so does a file the user just agreed to make
    /// a team vault (the 1.2 upgrade question was the one question).
    fn asks_format4(v: &UnlockedVault) -> bool {
        v.base().vault_id.is_some() && v.file_version() < FORMAT4
    }

    /// Whether the file on disk is no longer a team vault below format 4, though `v` still
    /// knows it as one: a colleague agreed to the conversion and saved while the own change
    /// waited (the poll takes nothing over then). Told from the header alone. A file that
    /// cannot be read, or whose header cannot, says no: the question is asked as before.
    fn converted_on_disk(v: &UnlockedVault) -> bool {
        rm_vault::read_vault_file(v.file()).is_ok_and(|b| rm_vault::peek(&b).is_ok() && !rm_vault::is_old_team_file(&b))
    }

    /// Before a write that is no save (write-back, restore, password change): a team vault
    /// file below format 4 asks `vault.format4_question` first. Nothing is written and nothing
    /// is kept as unsaved; once the user agreed (which saves), they repeat the action.
    pub(super) fn format4_first(&mut self) -> Res<()> {
        let v = self.vault()?;
        if Self::asks_format4(v) && !self.format4_accepted {
            let code = format_question(v.next_file_version());
            self.format4_pending = true;
            return Err(CommandError::new(code));
        }
        Ok(())
    }

    /// Run a write of the vault file (`write`: a save, a write-back) and keep the service in
    /// step: saved (restored records, no conflicts, the mark raised), or the error with
    /// `kept` as in [`Self::persist`].
    pub(super) fn write_with(
        &mut self,
        write: impl FnOnce(&mut UnlockedVault) -> Result<SaveOutcome, VaultError>,
    ) -> Result<(), (CommandError, bool)> {
        let Some(v) = self.vault.as_mut() else { return Err((CommandError::locked(), false)) };
        let id_before = v.data.vault_id;
        let version_before = v.file_version();
        let result = write(v);
        match result {
            Ok(outcome) => {
                self.format_raised |= format_was_raised(version_before, v.file_version());
                self.restored.extend(restored_names(&v.data, &outcome.restored));
                self.unsaved = false;
                self.rolled_back = false;
                // The poll goes by the file just written, also if a refused one is put back.
                self.refused = None;
                self.conflicts.clear();
                self.follow_vault_id(id_before);
                self.follow_binding_scope();
                self.forget_deleted_keys();
                self.raise_mark();
                self.check_audit();
                Ok(())
            }
            Err(e) => {
                let kept = keeps_change(&e);
                self.unsaved |= kept;
                self.rolled_back |= matches!(e, VaultError::RolledBack { .. });
                let error = CommandError::from(&e);
                if let VaultError::MergeConflict(c) = e {
                    self.conflicts = c;
                }
                Err((error, kept))
            }
        }
    }

    /// Raise this PC's high-water mark of the open vault file to the state the vault last
    /// read or wrote ([`UnlockedVault::floor`]: checked against the mark, or written by us).
    /// It only rises; the settings are written when it does.
    pub(super) fn raise_mark(&mut self) {
        let (Some(v), Some(names)) = (self.vault.as_ref(), self.mark_names.as_ref()) else { return };
        let (keys, floor) = (names.mark_keys(v.data.vault_id), v.floor());
        if keys.into_iter().fold(false, |raised, key| self.settings.raise_mark(key, floor) | raised) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// `e` for the UI. A file below the mark leaves the newer state in memory: like an
    /// unsaved change, it is kept (and in a recovery copy on lock) until written back.
    pub(super) fn vault_error(&mut self, e: VaultError) -> CommandError {
        if matches!(e, VaultError::RolledBack { .. }) && self.vault.is_some() {
            self.unsaved = true;
            self.rolled_back = true;
        }
        CommandError::from(e)
    }

    /// A merge took over a colleague's `vault_id` (they converted the vault first, rollout
    /// day): the own values kept under the one the vault had `before` move along.
    pub(super) fn follow_vault_id(&mut self, before: Option<Uuid>) {
        let now = self.vault.as_ref().and_then(|v| v.data.vault_id);
        let (Some(from), Some(to)) = (before, now) else { return };
        if self.settings.move_personal(from, to) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// The open vault's `vault_id` changed in a save or a state taken over (team upgrade, a
    /// colleague's conversion, or anybody writing another one): the targets this PC confirmed
    /// move to its new [`binding_scope`], which counts as taken over (M5). Its other sessions
    /// ask; nothing new is confirmed.
    pub(super) fn follow_binding_scope(&mut self) {
        let (Some(v), Some(names), Some(before)) = (self.vault.as_ref(), self.mark_names.as_ref(), self.bound_scope.as_deref())
        else {
            return;
        };
        let now = binding_scope(v.data.vault_id, names.resolved());
        if now == before {
            return;
        }
        self.settings.carry_bindings(before, &now, true);
        // Nor does their copy stay under the file's other names ([`Self::copy_bindings_by_name`]).
        for name in names.iter().filter(|n| *n != names.resolved()) {
            self.settings.personal.remove(&binding_scope(None, name));
        }
        self.settings.binding_baseline.extend(names.mark_keys(v.data.vault_id));
        self.settings.insecure_acks_read.extend(names.mark_keys(v.data.vault_id));
        self.bound_scope = Some(now);
        let _ = self.settings.save(&self.data_dir);
    }

    /// M5, when a vault file is opened: which targets count as confirmed. A vault this PC took
    /// over before (by its `vault_id`, or without one by its path) keeps what it confirmed.
    /// Another vault at a path this PC knows (a colleague converted the file meanwhile, or
    /// somebody wrote another `vault_id` or none into it) gets what was confirmed there: its
    /// other sessions ask. Only a first contact takes every session over as it is now, once
    /// (the baseline): asking for all of them would teach nothing. A vault this PC holds any
    /// confirmed target of is no first contact, even if the record of having taken it over is
    /// lost (an older settings file, a hand edit): sessions without a confirmed target ask.
    pub(super) fn adopt_bindings(&mut self) {
        let (Some(v), Some(names)) = (self.vault.as_ref(), self.mark_names.clone()) else { return };
        let id = v.data.vault_id;
        let scope = binding_scope(id, names.resolved());
        if !self.settings.has_binding_baseline(id, names.resolved()) {
            // In the order of the names: a copy may be behind ([`Self::copy_bindings_by_name`]).
            let earlier: Vec<String> = names.iter().flat_map(|n| self.settings.baseline_scopes_at(n)).collect();
            if earlier.is_empty() {
                if !self.settings.has_bindings(&scope) {
                    let now: Vec<(Uuid, Binding)> = v.data.sessions.iter().map(|s| (s.id, self.binding_now(s))).collect();
                    for (session, b) in now {
                        self.settings.set_binding(&scope, session, b);
                    }
                }
            } else {
                for e in earlier {
                    self.settings.ask_where_keys_differ(&e, &scope);
                    self.settings.carry_bindings(&e, &scope, false);
                }
            }
        }
        // A vault that was moved here brings the keys this PC trusted along: they stay known at
        // this path, also should somebody give the file another `vault_id` later ([`Self::pin_scopes`]).
        // They are the newer ones where the path knows this `vault_id` alone. Else the user may have
        // trusted a newer one here while the file had another: then this PC asks.
        let mut changed = false;
        for name in names.iter() {
            let (here, alone) = (binding_scope(None, name), self.settings.baseline_scopes_at(name).iter().all(|s| *s == scope));
            if !alone {
                self.settings.ask_where_keys_differ(&here, &scope);
            }
            changed |= self.settings.carry_key_pins(&scope, &here, alone);
        }
        self.bound_scope = Some(scope);
        for key in names.mark_keys(id) {
            changed |= self.settings.binding_baseline.insert(key);
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// A vault without `vault_id` is closed: what this PC confirmed for it is kept by the resolved
    /// name of its file, and copied to the other names now. When the user's drive letter or link
    /// leads to a new server, only those are known.
    pub(super) fn copy_bindings_by_name(&mut self) {
        let (Some(scope), Some(names)) = (self.bound_scope.as_deref(), self.mark_names.as_ref()) else { return };
        if scope != binding_scope(None, names.resolved()) {
            return;
        }
        let copied = |any, name| self.settings.copy_personal(scope, &binding_scope(None, name)) | any;
        if names.iter().fold(false, copied) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// Persist the in-memory change. If it cannot be written for now (team upgrade not
    /// answered, file changed elsewhere or gone, merge conflict, write lock busy, master
    /// password changed elsewhere), the change stays in memory: it is saved by a retry or
    /// resolve, or kept in a recovery copy on lock. Any other failure (read-only, disk
    /// full) undoes it, so a retry never applies it twice.
    pub(super) fn commit(&mut self, before: VaultData) -> Res<()> {
        self.persist(&Picks::new()).map_err(|(e, kept)| {
            if let (false, Some(v)) = (kept, self.vault.as_mut()) {
                v.data = before;
            }
            e
        })
    }

    /// Save the current in-memory state again (retry after `vault.missing` or `vault.busy`).
    pub fn vault_save(&mut self) -> Res<()> {
        self.persist(&Picks::new()).map_err(|(e, _)| e)
    }

    /// The records the last save could not merge.
    pub fn vault_conflicts(&self) -> Vec<MergeConflictDto> {
        self.conflicts.iter().map(MergeConflictDto::from).collect()
    }

    /// Save again with the user's choice per conflicting record. Records that are in
    /// conflict anew (a colleague saved again meanwhile) are listed again.
    pub fn vault_resolve(&mut self, picks: Vec<PickDto>) -> Res<()> {
        let picks: Picks = picks.into_iter().map(|p| ((p.kind, p.key), p.side)).collect();
        self.persist(&picks).map_err(|(e, _)| e)
    }

    /// The answer to `vault.upgrade_question`. Yes: the vault gets a `vault_id` (format
    /// version 3, merging saves, personal values in the local settings) and is saved. No:
    /// saved like 1.1; asked again the next time it is opened. Without an open question
    /// (answered already, e.g. in another window) nothing happens.
    pub fn vault_team_upgrade(&mut self, accept: bool) -> Res<()> {
        self.vault()?;
        if !std::mem::take(&mut self.upgrade_pending) {
            return Ok(());
        }
        if !accept {
            self.upgrade_declined = true;
            return self.vault_save();
        }
        if self.team_id()?.is_some() {
            return self.vault_save(); // a colleague upgraded it meanwhile
        }
        let before = self.snapshot()?;
        let vault_id = Uuid::new_v4();
        let v = self.vault_mut()?;
        let personal = take_personal_out(v);
        v.data.vault_id = Some(vault_id);
        let result = self.commit(before);
        // Kept under the `vault_id` the vault ends up with: a colleague's, should they have
        // converted it first and the save merged with that (rollout day). None: the save
        // failed and undid the upgrade (then it is asked again).
        if let Some(id) = self.vault()?.data.vault_id {
            for (session, p) in personal {
                // What this PC confirmed (M5) moved there with the save; it stays.
                let slot = self.settings.personal_session_mut(id, session);
                *slot = PersonalSession {
                    binding: slot.binding.take(),
                    insecure_ack_for: slot.insecure_ack_for.take(),
                    log_folder: slot.log_folder.take(),
                    ..p
                };
            }
            let _ = self.settings.save(&self.data_dir);
        }
        result
    }

    /// The answer to `vault.format4_question`. Yes: a `FormatUpgraded` entry is queued (none if
    /// a colleague converted the file meanwhile) and the waiting change saved (as format 4);
    /// later saves of this vault do not ask again. No:
    /// nothing is written, the change waits (`unsaved`) and the next save asks again; RAK
    /// never writes a version 3 file. Without an open question (answered already, e.g. in
    /// another window) nothing happens.
    pub fn vault_format4_upgrade(&mut self, accept: bool) -> Res<()> {
        self.vault()?;
        if !std::mem::take(&mut self.format4_pending) || !accept {
            return Ok(());
        }
        let v = self.vault_mut()?;
        // The version this save writes: 5 when it also adds a serial or Hyper-V session.
        let (from, to) = (v.file_version(), v.next_file_version());
        // A colleague converted the file while the question was open: their entry stands.
        if !Self::converted_on_disk(v) {
            v.push_event(PendingEntry {
                action: AuditAction::FormatUpgraded,
                kind: AuditKind::Vault,
                record: None,
                name: String::new(),
                fields: vec![audit::plain("version", Some(from.to_string()), Some(to.to_string()))],
                note: None,
            });
        }
        self.format4_accepted = true;
        self.vault_save()
    }

    /// Names of deleted records that saves brought back since the last call, because a
    /// session or folder still uses them.
    pub fn take_restored(&mut self) -> Vec<String> {
        std::mem::take(&mut self.restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use rm_vault::{ChangeKind, Side};
    use std::fs;

    #[cfg(windows)]
    fn set_readonly(p: &Path, ro: bool) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(ro);
        fs::set_permissions(p, perm).unwrap();
    }

    // Windows-Semantik: Read-only-Attribut blockiert dort das Ersetzen per Rename; unter Unix nicht.
    #[cfg(windows)]
    #[test]
    fn failed_save_rolls_back_so_retry_does_not_duplicate() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        set_readonly(&p, true);
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.io");
        assert!(f.svc.tree().unwrap().sessions.is_empty(), "failed change must not linger in memory");
        let folder_err = f.svc.folder_save(None, None, "F".into(), None, None).unwrap_err();
        assert_eq!(folder_err.code, "vault.io");
        set_readonly(&p, false);
        f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        let t = f.svc.tree().unwrap();
        assert_eq!(t.sessions.len(), 1);
        assert!(t.folders.is_empty());
    }

    #[cfg(unix)]
    struct DirPerm(PathBuf);

    #[cfg(unix)]
    impl Drop for DirPerm {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    // Unix-Gegenstueck: Speichern scheitert, weil das Vault-Verzeichnis nicht beschreibbar ist (0o555).
    #[cfg(unix)]
    #[test]
    fn failed_save_rolls_back_so_retry_does_not_duplicate_unix() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = unlocked();
        let _guard = DirPerm(f.vault_dir.clone());
        fs::set_permissions(&f.vault_dir, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(f.vault_dir.join("probe"), b"x").is_ok() {
            eprintln!("skipping: directory permissions are not enforced (running as root?)");
            return;
        }
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.io");
        assert!(f.svc.tree().unwrap().sessions.is_empty(), "failed change must not linger in memory");
        let folder_err = f.svc.folder_save(None, None, "F".into(), None, None).unwrap_err();
        assert_eq!(folder_err.code, "vault.io");
        fs::set_permissions(&f.vault_dir, fs::Permissions::from_mode(0o755)).unwrap();
        f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        let t = f.svc.tree().unwrap();
        assert_eq!(t.sessions.len(), 1);
        assert!(t.folders.is_empty());
    }

    #[test]
    fn missing_file_is_reported_and_retry_saves_once_it_is_back() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        let parked = f.vault_dir.join("parked");
        fs::rename(&p, &parked).unwrap(); // USB stick pulled
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.missing");
        // kept in memory (like a conflict) so it can be saved as a copy or retried
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
        fs::rename(&parked, &p).unwrap(); // stick is back
        f.svc.vault_save().unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn first_save_of_an_old_vault_asks_for_the_team_upgrade() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap(); // as RAK 1.1 left it
        f.svc.vault_open(&p, "master").unwrap();
        let id = Uuid::new_v4().to_string();
        assert_eq!(f.svc.session_save(edited(ssh("web"), &id)).unwrap_err().code, "vault.upgrade_question");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "the change stays in memory");
        assert!(UnlockedVault::open(&p, "master").unwrap().data.sessions.is_empty(), "nothing written yet");
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_none(), "not converted yet");

        f.svc.vault_team_upgrade(true).unwrap();
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_some());
        assert_eq!(v.data.sessions[0].id.to_string(), id);
        assert_eq!(v.data.sessions[0].modified_by, Some(writer_name()));
        assert_eq!(v.data.last_writer.map(|w| w.who), Some(writer_name()));
        // a team vault saves without asking
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
    }

    #[test]
    fn declined_upgrade_saves_like_1_1_until_reopened() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(false).unwrap();
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert_eq!(v.data.sessions.len(), 1);
        // no question while it stays open, and no merging: a change elsewhere is the 1.1 conflict
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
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
        assert_eq!(f.svc.session_save(ssh("mail")).unwrap_err().code, "vault.conflict");
        f.svc.vault_reload("master").unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        // opened again: asked again
        f.svc.vault_lock();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("dns")).unwrap_err().code, "vault.upgrade_question");
    }

    #[test]
    fn stale_upgrade_answer_after_no_does_not_convert() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        assert!(f.svc.vault_status().unsaved);
        f.svc.vault_team_upgrade(false).unwrap(); // "Nein" in one window
        assert!(!f.svc.vault_status().unsaved);
        f.svc.vault_team_upgrade(true).unwrap(); // the other window's dialog still said "Ja"
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert_eq!(v.data.sessions.len(), 1);
        // opened again, nothing asked yet: an answer does nothing either
        f.svc.vault_lock();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_none(), "an answer without a question does nothing");
        // asked, then answered: converted
        assert_eq!(f.svc.session_save(ssh("db")).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_some(), "converted");
    }

    #[test]
    fn merge_conflict_is_listed_and_resolved() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        let c = f.svc.vault_conflicts();
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!((c[0].kind, c[0].key.as_str(), c[0].name.as_str()), (RecordKind::Session, id.as_str(), "von a"));
        assert_eq!((c[0].mine, c[0].theirs), (ChangeKind::Modified, ChangeKind::Modified));
        assert_eq!(c[0].theirs_by, Some(writer_name()));
        let json = serde_json::to_value(&c[0]).unwrap();
        assert_eq!(json["theirsBy"], serde_json::json!(writer_name()));

        f.svc.vault_resolve(vec![pick(&id, Side::Mine)]).unwrap();
        assert!(f.svc.vault_conflicts().is_empty());
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].name, "von a");
        // the colleague's other change is not lost
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
    }

    #[test]
    fn busy_lock_reports_vault_busy() {
        let mut f = team();
        let lock = rm_vault::writelock::writing_path(&f.path());
        fs::write(&lock, "kollege@pc2\n4242\n0\n").unwrap();
        let err = f.svc.session_save(ssh("web")).unwrap_err(); // waits for the lock first
        assert_eq!(err.code, "vault.busy");
        assert_eq!(err.who.as_deref(), Some("kollege@pc2"));
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "kept in memory");
        fs::remove_file(&lock).unwrap();
        f.svc.vault_save().unwrap(); // "Erneut versuchen"
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn a_conflict_found_when_reopening_is_listed() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        b.vault_change_password("master", "neu").unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.password_changed");
        assert_eq!(f.svc.vault_reopen("neu").unwrap_err().code, "vault.merge_conflict");
        assert_eq!(f.svc.vault_conflicts().len(), 1);
        f.svc.vault_resolve(vec![pick(&id, Side::Theirs)]).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions[0].name, "von b");
        assert_eq!(f.svc.tree().unwrap().sessions[0].name, "von b");
    }

    #[test]
    fn favorite_on_an_old_vault_asks_and_no_saves_it_in_the_vault() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_set_favorite(&id, true).unwrap_err().code, "vault.upgrade_question");
        assert!(f.svc.tree().unwrap().sessions[0].favorite, "kept in memory");
        f.svc.vault_team_upgrade(false).unwrap();
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].favorite, "as in 1.1");
        // Nothing personal kept on this PC (only the confirmed targets of M5, by the vault's path).
        let personal = f.svc.settings_get().personal;
        assert!(personal.values().flat_map(|m| m.values()).all(|p| p.favorite.is_none() && p.font_size.is_none()));
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_favorite_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        // the editor: renamed (shared) and ticked as favorite (personal)
        let mut e = edited(ssh("web-neu"), &id);
        e.favorite = true;
        assert_eq!(f.svc.session_save(e).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let s = UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.remove(0);
        assert_eq!((s.name.as_str(), s.favorite), ("web-neu", false), "the rename is shared, the star is not");
        assert!(f.svc.tree().unwrap().sessions[0].favorite);
        assert!(!colleague(&f).tree().unwrap().sessions[0].favorite);
        // and a star taken away before the question stays the user's own as well
        let mut g = unlocked();
        let mut starred = ssh("db");
        starred.favorite = true;
        let id = g.svc.session_save(starred).unwrap();
        reopened(&mut g);
        assert_eq!(g.svc.session_set_favorite(&id, false).unwrap_err().code, "vault.upgrade_question");
        g.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&g.path(), "master").unwrap().data.sessions[0].favorite, "everyone's default");
        assert!(!g.svc.tree().unwrap().sessions[0].favorite);
        assert!(colleague(&g).tree().unwrap().sessions[0].favorite);
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_zoom_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_set_font_size(&id, 18).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let default = SessionOptionsDto::default().font_size;
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].options.font_size, default);
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.personal.font_size, d.options.font_size), (Some(18), default));
        assert_eq!(colleague(&f).session_get(&id).unwrap().personal.font_size, None);
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_ack_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(!UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].options.insecure_ack);
        assert!(f.svc.session_get(&id).unwrap().personal.insecure_ack);
        assert!(!colleague(&f).session_get(&id).unwrap().personal.insecure_ack, "colleagues are still warned");
    }

    #[test]
    fn second_yes_after_a_colleague_converted_keeps_the_personal_value() {
        for busy_first in [false, true] {
            let mut f = unlocked();
            let id = f.svc.session_save(ssh("web")).unwrap();
            reopened(&mut f);
            // Rollout day: colleague A answers "Ja" first ...
            let mut a = colleague(&f);
            assert_eq!(a.vault_save().unwrap_err().code, "vault.upgrade_question");
            a.vault_team_upgrade(true).unwrap();
            let team_id = UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id.unwrap();
            // ... then this user stars the session and answers "Ja" as well.
            assert_eq!(f.svc.session_set_favorite(&id, true).unwrap_err().code, "vault.upgrade_question");
            let lock = rm_vault::writelock::writing_path(&f.path());
            if busy_first {
                fs::write(&lock, "kollege@pc2\n4242\n0\n").unwrap();
                assert_eq!(f.svc.vault_team_upgrade(true).unwrap_err().code, "vault.busy");
                fs::remove_file(&lock).unwrap();
                f.svc.vault_save().unwrap(); // "Erneut versuchen"
            } else {
                f.svc.vault_team_upgrade(true).unwrap();
            }

            let v = UnlockedVault::open(&f.path(), "master").unwrap();
            assert_eq!(v.data.vault_id, Some(team_id), "A's team vault stays");
            assert!(!v.data.sessions[0].favorite, "the star is not written for everyone");
            assert!(f.svc.tree().unwrap().sessions[0].favorite, "busy first: {busy_first}");
            let settings = Settings::load(&f.data_dir);
            let sid = parse_id(&id).unwrap();
            assert_eq!(settings.personal_session(team_id, sid).and_then(|p| p.favorite), Some(true));
            assert_eq!(settings.personal.len(), 1, "nothing left under an abandoned id");
            assert!(!colleague(&f).tree().unwrap().sessions[0].favorite);
        }
    }

    #[test]
    fn restored_records_are_reported() {
        let mut f = team();
        let folder = f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        colleague(&f).folder_delete(&folder).unwrap();
        let mut s = ssh("web");
        s.folder_id = Some(folder.clone()); // made before the deletion arrived here
        f.svc.session_save(s).unwrap();
        assert_eq!(f.svc.take_restored(), ["Server"]);
        assert!(f.svc.take_restored().is_empty(), "reported once");
        let v = UnlockedVault::open(&f.path(), "master").unwrap();
        assert_eq!(v.data.folders.iter().map(|x| x.id.to_string()).collect::<Vec<_>>(), [folder]);
    }

    /// A team vault as RAK 1.4 left it (format version 3), opened by the service.
    fn team_v3() -> Fixture {
        let mut f = fixture();
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_at_version(&f.path(), "master", KdfParams::MIN, data, 3).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        f
    }

    /// How many `FormatUpgraded` entries the log of `f`'s vault file holds.
    fn upgraded(f: &Fixture) -> usize {
        file_log(f).iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).count()
    }

    #[test]
    fn team_vault_v3_asks_before_format4() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        assert!(f.svc.vault_status().unsaved);
        // Every saving entry point asks, as long as the question is not answered.
        assert_eq!(f.svc.folder_save(None, None, "Ordner".into(), None, None).unwrap_err().code, "vault.format4_question");
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written before the answer");
        assert_eq!(format_version(&p), 3);

        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        assert!(!f.svc.vault_status().unsaved);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert_eq!((v.data.sessions.len(), v.data.folders.len()), (1, 1), "the waiting changes are written");
        let upgraded: Vec<_> = v.data.audit.iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).collect();
        assert_eq!(upgraded.len(), 1);
        assert_eq!(upgraded[0].who, writer_name());
        // Asked once: the vault is at version 4 now.
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
    }

    #[test]
    fn team_vault_v3_whose_save_needs_format5_names_rak_1_6() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap_err().code, "vault.format5_question");
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format5_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written before the answer");
        // a plain save of the same vault still asks the 1.5 question
        let mut g = team_v3();
        assert_eq!(g.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");

        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 5);
        let v = UnlockedVault::open(&p, "master").unwrap();
        let upgraded: Vec<_> = v.data.audit.iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).collect();
        assert_eq!(upgraded.len(), 1);
        let version = upgraded[0].fields.iter().find(|x| x.field == "version").unwrap();
        assert_eq!((version.old.as_deref(), version.new.as_deref()), (Some("3"), Some("5")));
        assert!(f.svc.take_format_raised());
    }

    #[test]
    fn declined_format4_writes_nothing_and_keeps_change() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        f.svc.vault_format4_upgrade(false).unwrap();
        assert_eq!(fs::read(&p).unwrap(), before, "a declined question writes nothing");
        assert!(f.svc.vault_status().unsaved, "the change waits");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
        // A stale "Ja" from another window after the "Nein" does nothing.
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), before);
        // Saving again (status bar) asks again; never a version 3 file.
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format4_question");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn personal_vault_converts_without_question() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 2).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.upgrade_declined = true; // "Nein" to the 1.2 team upgrade: it stays personal
        f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(format_version(&p), 4);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert!(!v.data.audit.iter().any(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded));
    }

    #[test]
    fn accepted_team_upgrade_on_v1_file_asks_only_once() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 1).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        // The 1.2 question was the one question: the file was no team vault yet.
        f.svc.vault_team_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_some());
        assert_eq!(v.data.sessions.len(), 1);
        assert!(!f.svc.vault_status().unsaved);
    }

    #[test]
    fn format_raised_reported_once() {
        // a file already at 4 is never reported
        let mut f = team();
        assert_eq!(format_version(&f.path()), 4);
        f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        assert!(!f.svc.take_format_raised());
        // a team file at 3: asked first, reported once after the conversion
        let mut f = team_v3();
        assert!(!f.svc.take_format_raised());
        assert_eq!(f.svc.folder_save(None, None, "Server".into(), None, None).unwrap_err().code, "vault.format4_question");
        assert!(!f.svc.take_format_raised(), "nothing written yet");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
        f.svc.folder_save(None, None, "Clients".into(), None, None).unwrap();
        assert!(!f.svc.take_format_raised(), "already version 4");
        // a report not yet taken does not survive locking
        let mut f = team_v3();
        let _ = f.svc.folder_save(None, None, "A".into(), None, None);
        f.svc.vault_format4_upgrade(true).unwrap();
        f.svc.vault_lock();
        assert!(!f.svc.take_format_raised(), "reset on lock");
    }

    #[test]
    fn switch_to_format_5_raises_notice_once() {
        let mut f = team();
        f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(!f.svc.take_format_raised(), "a file at 4 stays at 4");
        // the first serial session in the vault: 4 -> 5, reported once
        let s = rm_vault::Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "console".into(),
            protocol: Protocol::Serial,
            host: String::new(),
            port: 0,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        };
        f.svc.vault_mut().unwrap().data.sessions.push(s);
        f.svc.folder_save(None, None, "Clients".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 5);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
        f.svc.folder_save(None, None, "More".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 5);
        assert!(!f.svc.take_format_raised(), "already version 5");
        // a Hyper-V session needs its VM
        assert_eq!(f.svc.session_save(input("x", Protocol::HyperV, keep(AuthKind::None))).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn write_back_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_write_back().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        assert!(!f.svc.vault_status().unsaved, "no change of its own waits");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        f.svc.vault_write_back().unwrap(); // repeated: no question any more
    }

    #[test]
    fn no_second_format4_question_when_a_colleague_converted_meanwhile() {
        // PC A's change waits for the format-4 question (the poll takes nothing over then);
        // PC B agrees and saves, the file is format 4 now. A's save merges onto it without
        // asking again, and the log keeps B's one FormatUpgraded entry.
        let mut f = team_v3();
        let p = f.path();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        let mut b = colleague(&f);
        assert_eq!(b.session_save(ssh("db")).unwrap_err().code, "vault.format4_question");
        b.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);

        assert_eq!(f.svc.vault_save().map_err(|e| e.code), Ok(()));
        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(format_version(&p), 4);
        assert_eq!(names_on_disk(&p), ["db", "web"]);
        assert_eq!(upgraded(&f), 1);
        // The question A still shows is answered by that save: a late "Ja" adds nothing.
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(upgraded(&f), 1);
    }

    #[test]
    fn a_yes_after_a_colleague_converted_adds_no_second_format_upgraded_entry() {
        // PC A shows the format-4 question while PC B agrees and saves; then A answers "Ja".
        // The file is format 4 already: A saves its change, and the log keeps B's one entry.
        let mut f = team_v3();
        let p = f.path();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        let mut b = colleague(&f);
        assert_eq!(b.session_save(ssh("db")).unwrap_err().code, "vault.format4_question");
        b.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);

        f.svc.vault_format4_upgrade(true).unwrap();
        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(names_on_disk(&p), ["db", "web"]);
        assert_eq!(upgraded(&f), 1);
    }

    #[test]
    fn restore_confirm_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let id = UnlockedVault::open(&p, "master").unwrap().data.vault_id;
        let backup = f.vault_dir.join("backup.rmvault");
        let folder = Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "alt".into(),
            modified_ms: 1,
            modified_by: None,
            icon: None,
            color: None,
        };
        let data = VaultData { vault_id: id, folders: vec![folder], ..VaultData::default() };
        UnlockedVault::create_at_version(&backup, "master", KdfParams::MIN, data, 3).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        assert_eq!(f.svc.tree().unwrap().folders.len(), 0, "nothing restored yet");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        f.svc.vault_restore_confirm().unwrap(); // repeated with the same pick
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert_eq!(v.data.folders.len(), 1);
        let actions: Vec<_> = v.data.audit.iter().map(|e| e.action).collect();
        assert_eq!(actions.first(), Some(&rm_vault::audit::AuditAction::FormatUpgraded), "{actions:?}");
        assert_eq!(actions.last(), Some(&rm_vault::audit::AuditAction::Restored), "{actions:?}");
    }

    #[test]
    fn change_password_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_change_password("master", "neues-passwort").unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        f.svc.vault_format4_upgrade(true).unwrap();
        f.svc.vault_change_password("master", "neues-passwort").unwrap();
        assert_eq!(format_version(&p), 4);
        assert!(UnlockedVault::open(&p, "neues-passwort").is_ok());
    }
}
