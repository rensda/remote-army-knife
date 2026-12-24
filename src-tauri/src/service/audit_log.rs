//! The audit log: chain checks, acknowledgements, the list and the retention policy.

use super::*;

/// [`audit::verify`] of `log` against this PC's chain `mark`, except for a break the user
/// already acknowledged: the file keeps a broken chain for good (it is never repaired), so
/// a break counts as seen when `acks`, what the user acknowledged on this PC, holds exactly
/// that break ([`break_acknowledged`]). A `CheckAcknowledged` entry in the log does not count:
/// it is a record for the team, and anybody with the master password can write one.
/// The chain after such a break is still checked, as is the mark.
fn audit_status(log: &[AuditEntry], mark: Option<&ChainMark>, acks: &[AuditAckDto]) -> ChainStatus {
    audit_check(log, mark, acks).0
}

/// [`audit_status`] and, for a break, its position in `log`. Breaks are followed by
/// position, each strictly after the one before, so a crafted log (a repeated or falling
/// `seq`) ends after at most `log.len()` rounds.
fn audit_check(log: &[AuditEntry], mark: Option<&ChainMark>, acks: &[AuditAckDto]) -> (ChainStatus, Option<usize>) {
    let broken = |pos: usize| (ChainStatus::Broken { at_seq: log[pos].seq }, Some(pos));
    let first = audit::first_break(log);
    let Some(m) = mark else { return first.map_or((ChainStatus::Ok, None), broken) };
    // A log that starts after a prune RAK cannot have made is broken at its first entry, so that
    // it can be acknowledged like any other break.
    let forged_prune = log.first().is_some_and(|e| e.seq > 1) && !long_enough_for_a_prune(log);
    let first = if forged_prune { Some(0) } else { first };
    let Some(mut pos) = first else { return (audit::verify(log, mark), None) };
    for _ in 0..log.len() {
        if !break_acknowledged(log, acks, pos) {
            break;
        }
        match status_after(log, pos, m) {
            Ok(status) => return (status, None),
            Err(next) if next > pos => pos = next,
            Err(_) => break,
        }
    }
    broken(pos)
}

/// RAK never prunes a log below this many entries: a `Pruned` entry in a shorter one is forged.
fn long_enough_for_a_prune(log: &[AuditEntry]) -> bool {
    log.len() >= audit::MIN_ENTRIES as usize
}

/// The anchors of the logged prunes that removed the entries before the first one, if RAK can
/// have made them.
fn anchors_of_first(log: &[AuditEntry]) -> impl Iterator<Item = [u8; 32]> + '_ {
    let first = log.first().filter(|_| long_enough_for_a_prune(log)).map(|e| e.seq);
    audit::prune_anchors(log).filter(move |(seq, _)| first.is_some() && seq.checked_add(1) == first).map(|(_, hash)| hash)
}

/// What an acknowledgement of a break at `pos` records as the history before it: the stored
/// hash (hex) of the entry right before; for the first entry the anchor of a logged prune it
/// links to (the entries before it were pruned, the anchor pins them). `None` otherwise.
fn hash_before(log: &[AuditEntry], pos: usize) -> Option<String> {
    match pos.checked_sub(1) {
        Some(i) => log.get(i).map(|e| audit::hex(&e.hash)),
        None => {
            let first = log.first()?;
            anchors_of_first(log).filter(|hash| *hash == first.prev).last().map(|hash| audit::hex(&hash))
        }
    }
}

/// The break at position `pos` of `log` as this PC remembers that the user acknowledged it.
fn acknowledgement(log: &[AuditEntry], pos: usize) -> Option<AuditAckDto> {
    let e = log.get(pos)?;
    Some(AuditAckDto { seq: e.seq, before_hash: hash_before(log, pos), entry_hash: audit::hex(&audit::entry_hash(e)) })
}

/// Whether `acks` hold the break at position `pos` as it is now: the same entry with the same
/// content (the hash it stores is pinned by the entry after it), made while the entries before
/// the break were the ones there now. For that its `before_hash` is the stored hash of the
/// entry right before the break (the chain up to it was found intact, so that hash covers all
/// of them). For a break at the first entry it is the anchor of a logged prune the break
/// follows (`anchor_seq` is one below it: the entries before were pruned since), or none when
/// the break was the first entry of the log already. An acknowledged entry rewritten again, or
/// a history rewritten before it, is reported again.
fn break_acknowledged(log: &[AuditEntry], acks: &[AuditAckDto], pos: usize) -> bool {
    let Some(at) = log.get(pos) else { return false };
    let entry_hash = audit::hex(&audit::entry_hash(at));
    let before = pos.checked_sub(1).map(|i| audit::hex(&log[i].hash));
    let anchors: Vec<String> = if pos == 0 { anchors_of_first(log).map(|hash| audit::hex(&hash)).collect() } else { Vec::new() };
    acks.iter().any(|a| {
        a.seq == at.seq
            && a.entry_hash == entry_hash
            && (a.before_hash == before || a.before_hash.as_ref().is_some_and(|h| anchors.contains(h)))
    })
}

/// The chain after the (acknowledged) break at position `pos`: every later entry matches its
/// hash and follows its predecessor (`Err` with the position of the first that does not),
/// and `mark` is among them.
fn status_after(log: &[AuditEntry], pos: usize, mark: &ChainMark) -> Result<ChainStatus, usize> {
    let rest = log.get(pos..).unwrap_or_default();
    for (i, w) in rest.windows(2).enumerate() {
        let (prev, e) = (&w[0], &w[1]);
        if e.hash != audit::entry_hash(e) || prev.seq.checked_add(1) != Some(e.seq) || e.prev != prev.hash {
            return Err(pos.saturating_add(i).saturating_add(1));
        }
    }
    if rest.iter().skip(1).any(|e| e.seq == mark.seq && e.hash == mark.hash) {
        Ok(ChainStatus::Ok)
    } else {
        Ok(ChainStatus::MarkMissing { mark_seq: mark.seq })
    }
}

impl VaultService {
    /// This PC's audit chain mark of the open vault file, by its names under any `vault_id`
    /// (the file's `vault_id` is whatever its last writer put there): the newest one.
    fn audit_mark(&self) -> Option<ChainMark> {
        let names = self.mark_names.as_ref()?;
        names.iter().filter_map(|n| self.settings.audit_mark_for_path(n)).max_by_key(|m| m.seq)
    }

    /// Set the audit chain mark of the open vault file to `tip`, under the file's `vault_id` (as
    /// last read or written) and each of its names. Returns whether anything changed.
    fn set_audit_mark(&mut self, tip: ChainMark) -> bool {
        let (Some(v), Some(names)) = (self.vault.as_ref(), self.mark_names.as_ref()) else { return false };
        names.mark_keys(v.base().vault_id).into_iter().fold(false, |changed, key| self.settings.set_audit_mark(key, tip) | changed)
    }

    /// The breaks of the open vault file's log the user acknowledged on this PC.
    fn audit_acks(&self) -> Vec<AuditAckDto> {
        let names = self.mark_names.iter().flat_map(VaultNames::iter);
        names.filter_map(|n| self.settings.audit_acks.get(n)).flatten().cloned().collect()
    }

    /// Plan 13 (spec 9.4): check the audit log of the file as last read or written against
    /// this PC's chain mark. In order: the mark moves to the newest entry (the settings are
    /// written when it changed) and a warning ends. Otherwise `audit_warning` is set and the
    /// mark stays where it is, until the user acknowledges ([`Self::audit_acknowledge`]).
    /// After every open, take-over and own write.
    pub(super) fn check_audit(&mut self) {
        let (Some(v), Some(names)) = (self.vault.as_ref(), self.mark_names.as_ref()) else { return };
        let log = &v.base().audit;
        let status = audit_status(log, self.audit_mark().as_ref(), &self.audit_acks());
        let ends = log.first().map(|e| e.seq).zip(log.last().map(ChainMark::of));
        self.audit_warning = AuditWarningDto::of(status);
        if let (ChainStatus::Ok, Some((first_seq, tip))) = (status, ends) {
            let pruned = names.iter().fold(false, |any, n| self.settings.drop_pruned_audit_acks(n, first_seq) | any);
            if self.set_audit_mark(tip) || pruned {
                let _ = self.settings.save(&self.data_dir);
            }
        }
    }

    /// "Hinweis gesehen" after a failed audit check (the command asked natively first): a
    /// `CheckAcknowledged` entry with the remembered mark and the finding is written, and only
    /// then the mark moves to the new newest entry; a break is remembered as it is now
    /// ([`Settings::audit_acks`]). Should the save fail, the entry is taken back and nothing
    /// else changes. Without a warning: `input.invalid`.
    pub fn audit_acknowledge(&mut self) -> Res<()> {
        self.vault()?;
        let found = self.audit_warning.clone().ok_or_else(CommandError::invalid)?;
        let remembered = self.audit_mark().map(|m| m.seq.to_string());
        let was_unsaved = self.unsaved;
        let mut fields = vec![
            audit::plain("mark_seq", None, remembered),
            audit::plain("found", None, Some(found.kind.clone())),
            audit::plain("found_seq", None, Some(found.seq.to_string())),
        ];
        // A break: pin the entry and the history before it ([`break_acknowledged`]), at the very
        // break the warning reports (by position: a crafted log may repeat its `seq`).
        let mut ack = None;
        if found.kind == "broken" {
            let log = &self.vault()?.base().audit;
            if let (ChainStatus::Broken { .. }, Some(pos)) = audit_check(log, self.audit_mark().as_ref(), &self.audit_acks()) {
                ack = acknowledgement(log, pos);
                if let Some(h) = ack.as_ref().and_then(|a| a.before_hash.clone()) {
                    fields.push(audit::plain("before_hash", None, Some(h)));
                }
            }
        }
        self.vault_mut()?.push_event(PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields,
            note: None,
        });
        if let Err((e, _)) = self.persist(&Picks::new()) {
            if let Some(v) = self.vault.as_mut() {
                v.retract_last_event();
            }
            // The acknowledgement alone is no change to keep (a rollback's state still is).
            if !self.rolled_back {
                self.unsaved = was_unsaved;
            }
            return Err(e);
        }
        if let Some(ack) = ack {
            for name in self.mark_names.iter().flat_map(VaultNames::iter) {
                self.settings.add_audit_ack(name, ack.clone());
            }
        }
        if let Some(tip) = self.vault()?.base().audit.last().map(ChainMark::of) {
            self.set_audit_mark(tip);
            let _ = self.settings.save(&self.data_dir);
        }
        self.check_audit();
        Ok(())
    }

    /// The entries of the log as last read or written that pass `filter`, newest first.
    pub fn audit_list(&self, filter: &AuditFilter) -> Res<Vec<AuditEntryDto>> {
        Ok(audit_cmd::list(&self.vault()?.base().audit, filter))
    }

    /// The distinct writers in the log, for the filter.
    pub fn audit_who(&self) -> Res<Vec<String>> {
        Ok(audit_cmd::who(&self.vault()?.base().audit))
    }

    /// The retention in force (the defaults when the vault has none).
    pub fn audit_policy_get(&self) -> Res<AuditPolicyDto> {
        Ok(audit_cmd::policy_dto(&self.vault()?.data.audit_policy.clone().unwrap_or_default()))
    }

    /// Checks a new retention: below the minimums is `input.invalid`. `Some(n)`: it lowers
    /// a limit and `n` entries would go now (the command asks natively first); `None`: it
    /// keeps or raises both limits.
    pub fn audit_policy_plan(&self, max_age_days: u32, max_entries: u32) -> Res<Option<usize>> {
        audit_cmd::check_policy(max_age_days, max_entries)?;
        let v = self.vault()?;
        let current = v.data.audit_policy.clone().unwrap_or_default();
        if max_age_days >= current.max_age_days && max_entries >= current.max_entries {
            return Ok(None);
        }
        let new = AuditPolicy { max_age_days, max_entries, ..current };
        Ok(Some(audit_cmd::would_go(&v.base().audit, &new, &writer_name(), now_ms())))
    }

    /// Sets the retention and saves (like any change, so the format-4 question applies). The
    /// `PolicyChanged` entry is made at write time from what the merge kept
    /// ([`audit::own_changes`]); the log is pruned in the same write. The caller asked first
    /// when [`Self::audit_policy_plan`] said so.
    pub fn audit_policy_set(&mut self, max_age_days: u32, max_entries: u32) -> Res<()> {
        audit_cmd::check_policy(max_age_days, max_entries)?;
        let before = self.snapshot()?;
        let v = self.vault_mut()?;
        let current = v.data.audit_policy.clone().unwrap_or_default();
        if (current.max_age_days, current.max_entries) == (max_age_days, max_entries) {
            return Ok(());
        }
        v.data.audit_policy = Some(AuditPolicy { max_age_days, max_entries, modified_ms: now_ms(), modified_by: None });
        self.commit(before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    /// The audit chain mark this PC keeps for `f`'s vault (the only one in its settings, the
    /// same under each name of the file).
    fn audit_mark(f: &Fixture) -> Option<rm_vault::audit::ChainMark> {
        let marks: Vec<_> = f.svc.settings.audit_marks.values().collect();
        assert!(marks.iter().all(|m| *m == marks[0]), "{:?}", f.svc.settings.audit_marks);
        marks.first().and_then(|m| m.chain_mark())
    }

    fn tip(f: &Fixture) -> rm_vault::audit::ChainMark {
        rm_vault::audit::ChainMark::of(file_log(f).last().unwrap())
    }

    /// Another program with the master password rewrites the vault file's log (`change`),
    /// keeping the file's revision and key: the poll takes the file over like a save.
    fn tamper(f: &mut Fixture, change: impl FnOnce(&mut Vec<rm_vault::audit::AuditEntry>)) {
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        change(&mut other.data.audit);
        let copy = f.vault_dir.join("tampered.rmvault");
        other.save_as_copy(&copy).unwrap();
        fs::rename(&copy, f.path()).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(f)).unwrap(), RefreshOutcome::Updated { .. }));
    }

    fn warning(f: &Fixture) -> Option<(String, u64)> {
        f.svc.vault_status().audit_warning.map(|w| (w.kind, w.seq))
    }

    #[test]
    fn mark_advances_on_ok_check() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)), "own save: the mark is the new tip");
        let mut b = colleague(&f);
        b.session_save(ssh("db")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)), "taken over: the mark follows the colleague's entry");
        assert_eq!(warning(&f), None);
        // Kept in the settings file, and the UI cannot set it.
        let on_disk = Settings::load(&f.data_dir);
        assert_eq!(on_disk.audit_marks, f.svc.settings.audit_marks);
        let mut from_ui = f.svc.settings_get();
        from_ui.audit_marks.clear();
        f.svc.settings_set(from_ui).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)));
        // Opened again: checked and still in order.
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None);
    }

    #[test]
    fn rewritten_log_sets_warning_and_mark_stays() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        // The newest entries are cut off: a valid chain, but without what this PC saw.
        tamper(&mut f, |log| log.truncate(1));
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark), "the mark stays");
        // Own saves still append to the file's chain; the warning and the mark stay.
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(file_log(&f).len(), 2);
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark));
        // And at the next open.
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        // An entry changed in place breaks the chain there.
        tamper(&mut f, |log| log[0].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 1)));
        assert_eq!(audit_mark(&f), Some(mark));
    }

    #[test]
    fn acknowledge_logs_and_moves_mark() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        tamper(&mut f, |log| log.truncate(1));
        assert!(warning(&f).is_some());

        f.svc.audit_acknowledge().unwrap();
        let log = file_log(&f);
        let ack = log.last().unwrap();
        assert_eq!(ack.action, rm_vault::audit::AuditAction::CheckAcknowledged);
        assert_eq!(field(ack, "mark_seq"), Some(mark.seq.to_string().as_str()));
        assert_eq!(field(ack, "found"), Some("markMissing"));
        assert_eq!(field(ack, "found_seq"), Some(mark.seq.to_string().as_str()));
        assert_eq!(audit_mark(&f), Some(tip(&f)), "the mark moved to the new tip");
        assert_eq!(warning(&f), None);
        assert!(!f.svc.vault_status().unsaved);
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "seen: no warning at the next open");

        // A broken chain stays broken in the file: once acknowledged, that break is not
        // reported again, but a later one is.
        tamper(&mut f, |log| log[0].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 1)));
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(warning(&f), None);
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(warning(&f), None);
        assert_eq!(audit_mark(&f), Some(tip(&f)));
        let second_last = file_log(&f)[file_log(&f).len() - 2].seq;
        tamper(&mut f, |log| {
            let n = log.len();
            log[n - 2].name = "auch anders".into();
        });
        assert_eq!(warning(&f), Some(("broken".into(), second_last)));
        // Without a warning there is nothing to acknowledge.
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(f.svc.audit_acknowledge().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn mark_survives_a_restore_on_another_pc() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("backup.rmvault");
        fs::copy(f.path(), &backup).unwrap(); // its log ends before what this PC saw next
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        let mut b = colleague(&f);
        b.vault_restore_pick(&backup, "master").unwrap();
        b.vault_restore_confirm().unwrap();
        assert_eq!(b.vault_status().audit_warning, None);
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Updated { .. }));
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "restored");
        assert_eq!(warning(&f), None, "the restore keeps the log: no false alarm");
        let log = file_log(&f);
        assert!(log.iter().any(|e| e.seq == mark.seq && e.hash == mark.hash));
        assert_eq!(log.last().unwrap().action, rm_vault::audit::AuditAction::Restored);
        assert_eq!(audit_mark(&f), Some(tip(&f)));
    }

    #[test]
    fn changed_vault_id_keeps_the_chain_check() {
        // Someone with the master password rewrites the log and gives the file a new
        // `vault_id`: the mark is found by the path, the warning shows, the mark stays.
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.data.audit.truncate(1);
        other.data.vault_id = Some(Uuid::new_v4());
        let copy = f.vault_dir.join("tampered.rmvault");
        other.save_as_copy(&copy).unwrap();
        fs::rename(&copy, f.path()).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Updated { .. }));
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark), "the mark does not move to the forged tip");
        // Also after a save and at the next open.
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark));
    }

    #[test]
    fn another_vault_at_the_same_path_opens_clean_after_forget_mark() {
        // A genuinely new vault at the same path: made here, the marks of the old file go at
        // once; made elsewhere, the rollback check stops it and "Marke vergessen" clears both
        // marks, so it opens without a false audit alarm.
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_lock();
        fs::remove_file(f.path()).unwrap();
        f.svc.vault_create(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "created here");
        f.svc.session_save(ssh("a")).unwrap();
        f.svc.session_save(ssh("b")).unwrap();
        f.svc.session_save(ssh("c")).unwrap();
        f.svc.vault_lock();

        fs::remove_file(f.path()).unwrap();
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&f.path(), "master", KdfParams::MIN, data).unwrap();
        assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
        f.svc.vault_forget_mark(&f.path()).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "made elsewhere, mark forgotten on purpose");
    }

    #[test]
    fn team_upgrade_carries_the_chain_mark() {
        // The one legitimate change of `vault_id`: none → one (team upgrade). The log goes
        // on, so the mark kept for the path checks it and moves to the new tip.
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 4).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.upgrade_declined = true;
        f.svc.session_save(ssh("web")).unwrap();
        let before = audit_mark(&f).unwrap();
        f.svc.upgrade_declined = false;
        f.svc.session_save(ssh("db")).unwrap_err(); // the team upgrade question
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_some());
        assert_eq!(warning(&f), None);
        let after = audit_mark(&f).unwrap();
        assert!(after.seq > before.seq);
        assert_eq!(after, tip(&f));
    }

    #[test]
    fn prefix_rewrite_after_acknowledge_is_detected() {
        let mut f = team();
        for name in ["web", "db", "mail"] {
            f.svc.session_save(ssh(name)).unwrap();
        }
        // A late entry is tampered with, and the user acknowledges the break.
        tamper(&mut f, |log| log[2].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 3)));
        let before = rm_vault::audit::hex(&file_log(&f)[1].hash);
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(
            field(file_log(&f).last().unwrap(), "before_hash"),
            Some(before.as_str()),
            "the history before the break is pinned"
        );
        assert_eq!(warning(&f), None);
        // Then all history before the break is rewritten as a fresh, consistent chain; the
        // break itself stays where it was.
        tamper(&mut f, |log| {
            log[0].name = "umgeschrieben".into();
            log[0].hash = rm_vault::audit::entry_hash(&log[0]);
            log[1].prev = log[0].hash;
            log[1].hash = rm_vault::audit::entry_hash(&log[1]);
        });
        assert_eq!(rm_vault::audit::verify(&file_log(&f), None), ChainStatus::Broken { at_seq: 3 }, "the first break is still at 3");
        assert_eq!(warning(&f), Some(("broken".into(), 3)), "a rewritten prefix is reported again");
    }

    #[test]
    fn a_planted_acknowledgement_hides_no_later_rewrite() {
        let mut f = team();
        for name in ["web", "db", "mail"] {
            f.svc.session_save(ssh(name)).unwrap();
        }
        // A correctly chained "check acknowledged" entry for a break at 2 that does not exist: it
        // is taken over like any new entry, and the mark passes it.
        tamper(&mut f, |log| {
            let fields = vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("2".into())),
                audit::plain("before_hash", None, Some(audit::hex(&log[0].hash))),
            ];
            let planted = PendingEntry {
                action: AuditAction::CheckAcknowledged,
                kind: AuditKind::Vault,
                record: None,
                name: String::new(),
                fields,
                note: None,
            };
            audit::chain(log, vec![planted], "mallory@pc9", 1);
        });
        assert_eq!(warning(&f), None);
        assert_eq!(audit_mark(&f), Some(tip(&f)));
        tamper(&mut f, |log| {
            log[1].who = "innocent@pc".into();
            log[1].name = "forged".into();
        });
        assert_eq!(warning(&f), Some(("broken".into(), 2)));
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), Some(("broken".into(), 2)), "also at the next open");
    }

    #[test]
    fn an_acknowledged_entry_rewritten_again_is_reported_again() {
        let mut f = team();
        for name in ["web", "db", "mail"] {
            f.svc.session_save(ssh(name)).unwrap();
        }
        for name in ["anders", "noch anders", "anders"] {
            tamper(&mut f, |log| log[1].name = name.into());
            assert_eq!(warning(&f), Some(("broken".into(), 2)), "{name}");
            f.svc.audit_acknowledge().unwrap();
            assert_eq!(warning(&f), None, "{name}");
        }
        // Kept in the settings file, and the UI cannot change it.
        let acks = f.svc.settings.audit_acks.clone();
        assert!(!acks.is_empty() && acks.values().all(|a| a.len() == 1), "{acks:?}");
        assert_eq!(Settings::load(&f.data_dir).audit_acks, acks);
        f.svc.settings_set(Settings { audit_acks: Default::default(), ..f.svc.settings_get() }).unwrap();
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "seen: no warning at the next open");
        // It goes with the marks.
        f.svc.vault_lock();
        f.svc.vault_forget_mark(&f.path()).unwrap();
        assert!(f.svc.settings.audit_acks.is_empty());
    }

    /// An entry with the given values, its hash computed (a crafted, "valid" entry).
    fn crafted(seq: u64, prev: [u8; 32], action: AuditAction, fields: Vec<(&str, &str)>) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            at_ms: 1,
            who: "mallory".into(),
            action,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: fields.into_iter().map(|(k, v)| audit::plain(k, None, Some(v.to_string()))).collect(),
            note: None,
            prev,
            hash: [0; 32],
        };
        e.hash = audit::entry_hash(&e);
        e
    }

    /// `audit_status` on another thread, with every break at `acked` acknowledged on this PC: it
    /// must come back within a few seconds.
    fn status_in_time(log: Vec<AuditEntry>, mark: ChainMark, acked: std::ops::Range<usize>) -> ChainStatus {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let acks: Vec<AuditAckDto> = acked.filter_map(|pos| acknowledgement(&log, pos)).collect();
            let _ = tx.send(audit_status(&log, Some(&mark), &acks));
        });
        rx.recv_timeout(Duration::from_secs(20)).expect("audit_status did not terminate")
    }

    fn ack_of(seq: u64, prev: [u8; 32], found_seq: &str, before: &str) -> AuditEntry {
        crafted(
            seq,
            prev,
            AuditAction::CheckAcknowledged,
            vec![("found", "broken"), ("found_seq", found_seq), ("before_hash", before)],
        )
    }

    #[test]
    fn crafted_duplicate_seq_after_an_acknowledged_break_terminates() {
        // seq 1 sound, seq 2 broken and acknowledged, seq 3 the entry about that, then a
        // second entry with seq 2 linked to it: the check used to loop forever.
        let e1 = crafted(1, [0; 32], AuditAction::Changed, vec![]);
        let mut e2 = crafted(2, e1.hash, AuditAction::Changed, vec![]);
        e2.name = "broken".into();
        let e3 = ack_of(3, e2.hash, "2", &audit::hex(&e1.hash));
        let e4 = crafted(2, e3.hash, AuditAction::Changed, vec![]);
        let log = vec![e1, e2, e3.clone(), e4];
        let mark = ChainMark::of(&e3);
        assert_eq!(status_in_time(log.clone(), mark, 1..2), ChainStatus::Broken { at_seq: 2 });
        let high = ChainMark { seq: 99, ..mark };
        assert!(matches!(status_in_time(log, high, 1..2), ChainStatus::Broken { .. }));

        // A long run of such duplicates, all but the last acknowledged.
        let first = crafted(1, [0; 32], AuditAction::Changed, vec![]);
        let mut broken = crafted(2, first.hash, AuditAction::Changed, vec![]);
        broken.name = "broken".into();
        let before = audit::hex(&first.hash);
        let mut log = vec![first, broken];
        for i in 0..2_000u64 {
            let prev = log.last().unwrap().hash;
            let e = if i % 2 == 0 { ack_of(3, prev, "2", &before) } else { crafted(2, prev, AuditAction::Changed, vec![]) };
            log.push(e);
        }
        let mark = ChainMark { seq: u64::MAX, hash: [0; 32], at_ms: 0 };
        let acked = 0..log.len() - 1;
        assert!(matches!(status_in_time(log, mark, acked), ChainStatus::Broken { .. }));
    }

    #[test]
    fn acknowledged_break_stays_acknowledged_after_its_predecessor_is_pruned() {
        // Report item 14: the acknowledgement pins the entry before the break by its hash;
        // once routine pruning removed that entry, the Pruned anchor carries the same hash.
        let pend = |i: usize| PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..1_200).map(pend).collect(), "alice", 1_000);
        log[99].name = "anders".into(); // seq 100 broken
        let before = audit::hex(&log[98].hash);
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("100".into())),
                audit::plain("before_hash", None, Some(before.clone())),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        let acks = [acknowledgement(&log, 99).unwrap()];
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok);
        assert_eq!(hash_before(&log, 99), Some(before.clone()));

        // Entries 1..=99 pruned: the break is now the first entry.
        let removed: Vec<AuditEntry> = log.drain(..99).collect();
        let last = removed.last().unwrap();
        let pruned = PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("anchor_seq", None, Some(last.seq.to_string())),
                audit::plain("anchor_hash", None, Some(audit::hex(&last.hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![pruned], "alice", 3_000);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 100 });
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok, "still acknowledged");
        assert_eq!(hash_before(&log, 0), Some(before), "a new acknowledgement pins the anchor");
        // An acknowledgement pinned to another history or another content is not, nor is the
        // entry in the log alone.
        let other = ChainMark::of(log.last().unwrap());
        let [ack] = acks;
        let history = AuditAckDto { before_hash: Some("00".repeat(32)), ..ack.clone() };
        let content = AuditAckDto { entry_hash: "00".repeat(32), ..ack };
        for acks in [vec![history], vec![content], vec![]] {
            assert!(matches!(audit_status(&log, Some(&other), &acks), ChainStatus::Broken { .. }), "{acks:?}");
        }
    }

    /// A log of `len` entries with a break at seq 5 that is acknowledged, then the entries 1..=`cut`
    /// removed. Returns the log (the break first when `cut` is 4), the mark, the acknowledgement
    /// this PC keeps and the removed entries.
    fn acknowledged_break_log(len: usize, cut: usize) -> (Vec<AuditEntry>, ChainMark, [AuditAckDto; 1], Vec<AuditEntry>) {
        let pend = |i: usize| PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..len).map(pend).collect(), "alice", 1_000);
        log[4].name = "anders".into(); // seq 5 broken
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("5".into())),
                audit::plain("before_hash", None, Some(audit::hex(&log[3].hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        let acks = [acknowledgement(&log, 4).unwrap()];
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok);
        let removed: Vec<AuditEntry> = log.drain(..cut).collect();
        (log, mark, acks, removed)
    }

    fn pruned_entry(anchor_seq: u64, anchor_hash: &str) -> PendingEntry {
        PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("anchor_seq", None, Some(anchor_seq.to_string())),
                audit::plain("anchor_hash", None, Some(anchor_hash.into())),
            ],
            note: None,
        }
    }

    #[test]
    fn acknowledgement_survives_pruning_of_the_entry_before_the_break() {
        // Break at seq 5; pruning removes 1..=4, so seq 4 (k-1) is the anchor of a Pruned entry.
        let (mut log, mark, acks, removed) = acknowledged_break_log(1_100, 4);
        let last = removed.last().unwrap();
        assert_eq!(last.seq, 4);
        audit::chain(&mut log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "alice", 3_000);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 5 });
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok, "still acknowledged");
    }

    #[test]
    fn a_forged_prune_below_the_minimum_is_detected_around_an_acknowledged_break() {
        // RAK never prunes below 1,000 entries. Entries 1..=4 (up to the break) or 1..=2 are
        // deleted, and a Pruned entry with the right anchor is put at the end.
        for (cut, status) in [(4, ChainStatus::Broken { at_seq: 5 }), (2, ChainStatus::Broken { at_seq: 3 })] {
            let (mut log, mark, acks, removed) = acknowledged_break_log(12, cut);
            let last = removed.last().unwrap();
            audit::chain(&mut log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "mallory", 3_000);
            assert_eq!(audit_status(&log, Some(&mark), &acks), status, "cut {cut}");
        }
        // The same with enough entries left is what a prune of RAK looks like.
        let (mut log, mark, acks, removed) = acknowledged_break_log(1_100, 2);
        let last = removed.last().unwrap();
        audit::chain(&mut log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "alice", 3_000);
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok);
    }

    #[test]
    fn a_forged_prune_up_to_an_acknowledged_break_can_be_acknowledged() {
        let mut f = team();
        for name in ["web", "db", "mail", "dns"] {
            f.svc.session_save(ssh(name)).unwrap();
        }
        tamper(&mut f, |log| log[3].name = "anders".into());
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(warning(&f), None);
        tamper(&mut f, |log| {
            let last = log.drain(..3).next_back().unwrap();
            audit::chain(log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "mallory@pc9", 1);
        });
        assert_eq!(warning(&f), Some(("broken".into(), 4)));
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(warning(&f), None, "seen");
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "also at the next open");
    }

    #[test]
    fn a_forged_prune_before_or_without_a_break_can_be_acknowledged() {
        for broken in [false, true] {
            let mut f = team();
            for name in ["web", "db", "mail", "dns"] {
                f.svc.session_save(ssh(name)).unwrap();
            }
            if broken {
                tamper(&mut f, |log| log[3].name = "anders".into());
                f.svc.audit_acknowledge().unwrap();
            }
            tamper(&mut f, |log| {
                let last = log.drain(..2).next_back().unwrap();
                audit::chain(log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "mallory@pc9", 1);
            });
            assert_eq!(warning(&f), Some(("broken".into(), 3)), "broken={broken}");
            f.svc.audit_acknowledge().unwrap();
            assert_eq!(warning(&f), None, "broken={broken}: seen");
            f.svc.vault_lock();
            f.svc.vault_open(&f.path(), "master").unwrap();
            assert_eq!(warning(&f), None, "broken={broken}: also at the next open");
            // The next one is reported again.
            tamper(&mut f, |log| {
                let last = log.drain(..1).next_back().unwrap();
                audit::chain(log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "mallory@pc9", 1);
            });
            assert_eq!(warning(&f), Some(("broken".into(), 4)), "broken={broken}");
        }
    }

    #[test]
    fn prefix_deletion_after_acknowledge_is_still_detected() {
        // The entries before the break are removed without a Pruned entry: reported again.
        let (log, mark, acks, _) = acknowledged_break_log(1_100, 4);
        assert!(matches!(audit_status(&log, Some(&mark), &acks), ChainStatus::Broken { at_seq: 5 }));
        // A Pruned entry that names another history does not help.
        let (mut log, mark, acks, removed) = acknowledged_break_log(1_100, 4);
        audit::chain(&mut log, vec![pruned_entry(removed.last().unwrap().seq, &"00".repeat(32))], "alice", 3_000);
        assert!(matches!(audit_status(&log, Some(&mark), &acks), ChainStatus::Broken { at_seq: 5 }));
    }

    #[test]
    fn acknowledged_link_break_survives_pruning_of_its_predecessor() {
        // Entry 101 is rewritten with its hash recomputed: entry 102 no longer links to it.
        let pend = |i: usize| PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..1_100).map(pend).collect(), "alice", 1_000);
        log[100].name = "umgeschrieben".into();
        log[100].hash = audit::entry_hash(&log[100]);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 102 });
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("102".into())),
                audit::plain("before_hash", None, Some(audit::hex(&log[100].hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        let acks = [acknowledgement(&log, 101).unwrap()];
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok);
        // RAK's own prune removes seq 1..=101, so the break is at the first entry.
        let policy = audit::AuditPolicy { max_entries: 1_000, ..audit::AuditPolicy::default() };
        let pruned = audit::prune(&mut log, &policy, 3_000).expect("pruned");
        assert_eq!(log[0].seq, 102);
        audit::chain(&mut log, vec![pruned], "alice", 3_000);
        assert_eq!(audit_status(&log, Some(&mark), &acks), ChainStatus::Ok, "still acknowledged");
    }

    #[test]
    fn crafted_extreme_numbers_in_acknowledgements_terminate() {
        let max = u64::MAX.to_string();
        let mut top = crafted(u64::MAX, [0; 32], AuditAction::Changed, vec![]);
        top.name = "broken".into();
        let ack = ack_of(u64::MAX, top.hash, &max, "");
        let wrap = crafted(0, ack.hash, AuditAction::Changed, vec![]);
        let junk = crafted(
            u64::MAX,
            wrap.hash,
            AuditAction::CheckAcknowledged,
            vec![("found", "broken"), ("found_seq", "-1"), ("found_seq", &max)],
        );
        let log = vec![top, ack.clone(), wrap, junk];
        for mark in [
            ChainMark::of(&ack),
            ChainMark { seq: 0, hash: [0; 32], at_ms: i64::MIN },
            ChainMark { seq: u64::MAX, hash: [9; 32], at_ms: i64::MAX },
        ] {
            assert!(!matches!(status_in_time(log.clone(), mark, 0..log.len()), ChainStatus::Ok));
        }
    }
}
