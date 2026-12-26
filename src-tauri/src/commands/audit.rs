//! Audit log commands: acknowledge, list, export and retention policy.

use super::*;

/// Text of the core's own question before "Hinweis gesehen" after a failed audit check
/// (`seq`: the entry the check stopped at). German and English, like the other questions.
pub fn audit_acknowledge_question(warning: &AuditWarningDto) -> String {
    let seq = warning.seq;
    let (de, en) = if warning.kind == "broken" {
        (
            format!("Das Änderungsprotokoll ist ab Eintrag Nr. {seq} verändert, oder die Einträge davor wurden gelöscht."),
            format!("The change log was altered from entry no. {seq} on, or the entries before it were deleted."),
        )
    } else {
        (
            format!("Der zuletzt gesehene Eintrag Nr. {seq} fehlt im Änderungsprotokoll oder wurde verändert."),
            format!("The last seen entry no. {seq} is missing from the change log or was altered."),
        )
    };
    format!(
        "{de} Bestätigen vermerkt diesen Befund im Protokoll, und RAK prüft danach ab dem aktuellen Stand.\n\n\
         {en} Confirming records this finding in the log, and RAK checks from the current state on."
    )
}

/// The warning the user confirmed is still the one the vault shows (another window may
/// have acknowledged it, or a new check changed it meanwhile). Runs under the service lock.
pub fn acknowledge_if_shown(svc: &mut VaultService, shown: &AuditWarningDto) -> Res<()> {
    if svc.vault_status().audit_warning.as_ref() != Some(shown) {
        return Err(CommandError::invalid());
    }
    svc.audit_acknowledge()
}

/// The user's answer to [`audit_acknowledge_question`]: "Abbrechen" is `audit.cancelled`
/// (nothing logged, nothing saved, the mark stays); "Bestätigen" acknowledges the warning
/// if it is still the one shown.
pub fn acknowledge_answer(svc: &mut VaultService, shown: &AuditWarningDto, confirmed: bool) -> Res<()> {
    if !confirmed {
        return Err(CommandError::new("audit.cancelled"));
    }
    acknowledge_if_shown(svc, shown)
}

/// "Hinweis gesehen" after a failed audit check (plan 13). The core asks in a native dialog
/// of its own first: the acknowledgement moves this PC's chain mark, and a script in the UI
/// alone must not silence the warning. On "Abbrechen": `audit.cancelled`, nothing changes.
/// Without a warning: `input.invalid`.
#[tauri::command]
pub async fn audit_acknowledge(app: AppHandle, window: tauri::Window, state: State<'_, AppState>) -> Res<()> {
    let shown = state.svc().vault_status().audit_warning.ok_or_else(CommandError::invalid)?;
    let confirmed = native_confirm(&app, Some(&window), audit_acknowledge_question(&shown), "Bestätigen", "Abbrechen").await;
    let handle = app.clone();
    // Saving can wait for the write lock: off the async workers.
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| acknowledge_answer(svc, &shown, confirmed))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?
}

/// The audit log, newest first, narrowed down by `filter` (plan 13).
#[tauri::command(async)]
pub fn audit_list(state: State<'_, AppState>, filter: AuditFilter) -> Res<Vec<AuditEntryDto>> {
    state.svc().audit_list(&filter)
}

/// The distinct writers in the audit log, for the filter.
#[tauri::command(async)]
pub fn audit_who(state: State<'_, AppState>) -> Res<Vec<String>> {
    state.svc().audit_who()
}

/// Writes the filtered audit log to `dest` (a path from the core's own "audit-export" dialog)
/// as `"csv"` or `"json"`.
pub fn audit_export_to(state: &AppState, filter: &AuditFilter, format: &str, dest: &Path) -> Res<()> {
    state.check_path("audit-export", dest)?;
    let (files, bytes) = {
        let svc = state.svc();
        (svc.vault_files(), crate::audit_cmd::export_bytes(&svc, filter, format)?)
    };
    write_export(&files, dest, &bytes)
}

#[tauri::command(async)]
pub fn audit_export(state: State<'_, AppState>, filter: AuditFilter, format: String, dest: PathBuf) -> Res<()> {
    audit_export_to(&state, &filter, &format, &dest)
}

#[tauri::command(async)]
pub fn audit_policy_get(state: State<'_, AppState>) -> Res<AuditPolicyDto> {
    state.svc().audit_policy_get()
}

/// The user's answer to the question before a retention is lowered. `asked` is the number of
/// entries the question named (`None`: nothing was asked). "Abbrechen" is `audit.cancelled`,
/// nothing changes. The plan is worked out again under the lock: if it now deletes entries
/// that were not asked about, or more than were, the policy changed meanwhile
/// (`audit.policy_changed`) and nothing is saved. Fewer or none is fine.
pub fn policy_answer(svc: &mut VaultService, max_age_days: u32, max_entries: u32, asked: Option<usize>, confirmed: bool) -> Res<()> {
    if !confirmed {
        return Err(CommandError::new("audit.cancelled"));
    }
    if let Some(going) = svc.audit_policy_plan(max_age_days, max_entries)? {
        if asked.is_none_or(|asked| going > asked) {
            return Err(CommandError::new("audit.policy_changed"));
        }
    }
    svc.audit_policy_set(max_age_days, max_entries)
}

/// Sets how long and how many audit entries are kept (plan 13). Values below the minimums:
/// `input.invalid`. Lowering a limit is asked in a native dialog of the core first, naming
/// how many entries go now; "Abbrechen": `audit.cancelled`, nothing changes. If the plan
/// changed between the question and the answer (`audit.policy_changed`), the whole flow runs
/// once more with the new plan and a new question; a second change is returned. The change is
/// logged and saved like any other.
#[tauri::command]
pub async fn audit_policy_set(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    max_age_days: u32,
    max_entries: u32,
) -> Res<()> {
    let mut retried = false;
    loop {
        let plan = state.svc().audit_policy_plan(max_age_days, max_entries)?;
        let confirmed = match plan {
            Some(going) => {
                native_confirm(
                    &app,
                    Some(&window),
                    crate::audit_cmd::policy_question(going, max_age_days, max_entries),
                    "Verkürzen",
                    "Abbrechen",
                )
                .await
            }
            None => true,
        };
        let handle = app.clone();
        let done = tauri::async_runtime::spawn_blocking(move || {
            let state = handle.state::<AppState>();
            saving(&handle, &state, |svc| policy_answer(svc, max_age_days, max_entries, plan, confirmed))
        })
        .await
        .map_err(|_| CommandError::new("vault.io"))?;
        match done {
            Err(e) if e.code == "audit.policy_changed" && !retried => retried = true,
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_acknowledge_question_names_the_entry() {
        let broken = audit_acknowledge_question(&AuditWarningDto { kind: "broken".into(), seq: 17 });
        assert!(broken.contains("ab Eintrag Nr. 17") && broken.contains("from entry no. 17"), "{broken}");
        let missing = audit_acknowledge_question(&AuditWarningDto { kind: "markMissing".into(), seq: 5 });
        assert!(missing.contains("Eintrag Nr. 5 fehlt") && missing.contains("entry no. 5 is missing"), "{missing}");
        assert!(missing.contains("Bestätigen vermerkt") && missing.contains("Confirming records"), "{missing}");
    }

    #[test]
    fn acknowledge_only_the_warning_the_user_saw() {
        let dir = tempfile::tempdir().unwrap();
        let mut svc = VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN));
        svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        // No warning (any more, e.g. acknowledged in another window): nothing is written.
        let shown = AuditWarningDto { kind: "markMissing".into(), seq: 3 };
        assert_eq!(acknowledge_if_shown(&mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(rm_vault::UnlockedVault::open(&dir.path().join("v.rmvault"), "master").unwrap().data.audit.is_empty());
    }

    #[test]
    fn declined_acknowledge_is_cancelled_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.rmvault");
        let mut svc = VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN));
        svc.vault_create(&path, "master").unwrap();
        svc.folder_save(None, None, "Ordner".into(), None, None).unwrap();
        // The log is wiped behind RAK's back: the mark is missing.
        let mut other = rm_vault::UnlockedVault::open(&path, "master").unwrap();
        other.data.audit.clear();
        let copy = dir.path().join("copy.rmvault");
        other.save_as_copy(&copy).unwrap();
        std::fs::rename(&copy, &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        svc.apply_refresh(&bytes, rm_vault::file_stamp(&path).unwrap()).unwrap();
        let shown = svc.vault_status().audit_warning.expect("warning");
        let marks = svc.settings_get().audit_marks;

        assert_eq!(acknowledge_answer(&mut svc, &shown, false).unwrap_err().code, "audit.cancelled");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing saved");
        assert_eq!(svc.settings_get().audit_marks, marks, "the mark stays");
        assert_eq!(svc.vault_status().audit_warning, Some(shown.clone()));
        assert!(!svc.vault_status().unsaved);
        // "Bestätigen" afterwards logs exactly one acknowledgement: nothing was left queued.
        acknowledge_answer(&mut svc, &shown, true).unwrap();
        let log = rm_vault::UnlockedVault::open(&path, "master").unwrap().data.audit;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action, rm_vault::audit::AuditAction::CheckAcknowledged);
    }
}

#[cfg(test)]
mod audit_command_tests {
    use super::*;
    use rm_vault::audit::{AuditAction, AuditKind};
    use rm_vault::{KdfParams, UnlockedVault};

    /// A team vault (format 4) with one logged change.
    fn open() -> (tempfile::TempDir, AppState, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.rmvault");
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_create(&path, "master").unwrap();
        state.svc().folder_save(None, None, "Ordner".into(), None, None).unwrap();
        (dir, state, path)
    }

    #[test]
    fn export_refuses_unpicked_path() {
        let (dir, state, _) = open();
        let dest = dir.path().join("audit.csv");
        let f = AuditFilter::default();
        assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.path_not_chosen");
        assert!(!dest.exists());
        // A path picked for another purpose does not count.
        state.remember_pick("export", dest.clone());
        assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.path_not_chosen");
        state.remember_pick("audit-export", dest.clone());
        assert_eq!(audit_export_to(&state, &f, "xml", &dest).unwrap_err().code, "input.invalid");
        audit_export_to(&state, &f, "csv", &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "BOM");
        assert!(String::from_utf8(bytes).unwrap().contains(";Created;Folder;Ordner;"));
        let json = dir.path().join("audit.json");
        state.remember_pick("audit-export", json.clone());
        audit_export_to(&state, &f, "json", &json).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
    }

    #[test]
    fn exports_never_overwrite_the_vault_its_backup_or_its_locks() {
        let (dir, state, path) = open();
        let before = std::fs::read(&path).unwrap();
        let bak = rm_vault::store::bak_path(&path);
        let lock = rm_vault::lockfile::lock_path(&path);
        let writing = rm_vault::writelock::writing_path(&path);
        let spelled = if cfg!(windows) { PathBuf::from(path.to_string_lossy().to_uppercase()) } else { path.clone() };
        let dotted = dir.path().join(".").join("v.rmvault");
        let f = AuditFilter::default();
        for dest in [path.clone(), bak.clone(), lock.clone(), writing.clone(), spelled, dotted] {
            state.remember_pick("audit-export", dest.clone());
            assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.vault_file", "{dest:?}");
            state.remember_pick("sessions-export", dest.clone());
            assert_eq!(sessions_export_to(&state, None, &dest).unwrap_err().code, "input.vault_file", "{dest:?}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "the vault is untouched");
        assert!(!writing.exists());
        // Next to it is fine.
        let other = dir.path().join("v.rmvault.xml");
        state.remember_pick("sessions-export", other.clone());
        sessions_export_to(&state, None, &other).unwrap();
    }

    #[test]
    fn export_refuses_a_hard_link_to_the_vault() {
        let (dir, state, path) = open();
        let before = std::fs::read(&path).unwrap();
        let link = dir.path().join("kopie.xml");
        std::fs::hard_link(&path, &link).unwrap();
        state.remember_pick("sessions-export", link.clone());
        assert_eq!(sessions_export_to(&state, None, &link).unwrap_err().code, "input.vault_file");
        state.remember_pick("audit-export", link.clone());
        assert_eq!(audit_export_to(&state, &AuditFilter::default(), "csv", &link).unwrap_err().code, "input.vault_file");
        assert_eq!(std::fs::read(&path).unwrap(), before, "the vault is untouched");
    }

    /// Somebody else can write in the folder of the vault, or in the one exported to: a pipe there
    /// must hold up neither the export for good nor the lock of the vault.
    #[cfg(unix)]
    #[test]
    fn a_pipe_beside_the_vault_or_at_the_target_does_not_hold_up_an_export() {
        use crate::service::test_support::{at_once, pipe};
        type Export = fn(&AppState, &Path) -> Res<()>;
        let exports: [(&str, Export); 2] = [
            ("audit-export", |state, dest| audit_export_to(state, &AuditFilter::default(), "csv", dest)),
            ("sessions-export", |state, dest| sessions_export_to(state, None, dest)),
        ];
        for (purpose, export) in exports {
            for at in ["v.rmvault", "v.rmvault.bak", "v.rmvault.lock", "v.rmvault.writing", "last week"] {
                let (dir, state, _) = open();
                let dest = dir.path().join("last week");
                std::fs::write(&dest, b"last week's").unwrap();
                pipe(&dir.path().join(at));
                state.remember_pick(purpose, dest.clone());
                let state = std::sync::Arc::new(state);
                let (s, d) = (state.clone(), dest.clone());
                let exported = at_once(move || export(&s, &d)).map_err(|e| e.code);
                if at == "last week" {
                    assert_eq!(exported, Err("vault.io".into()), "{purpose}");
                } else {
                    assert_eq!(exported, Ok(()), "{purpose}, pipe at {at}");
                    assert!(std::fs::read(&dest).unwrap().len() > 11, "{purpose}, pipe at {at}");
                }
                at_once(move || state.lock_vault());
            }
        }
    }

    #[test]
    fn policy_below_minimum_is_invalid() {
        let (_d, state, _) = open();
        let mut svc = state.svc();
        assert_eq!(svc.audit_policy_plan(89, 50_000).unwrap_err().code, "input.invalid");
        assert_eq!(svc.audit_policy_plan(730, 999).unwrap_err().code, "input.invalid");
        assert_eq!(policy_answer(&mut svc, 89, 50_000, None, true).unwrap_err().code, "input.invalid");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730, "unchanged");
    }

    #[test]
    fn lowering_policy_requires_confirmation_and_is_logged() {
        let (_d, state, path) = open();
        let mut svc = state.svc();
        let dto = svc.audit_policy_get().unwrap();
        assert_eq!((dto.max_age_days, dto.max_entries, dto.min_age_days, dto.min_entries), (730, 50_000, 90, 1000));
        // Raising or keeping needs no question.
        assert_eq!(svc.audit_policy_plan(730, 50_000).unwrap(), None);
        assert_eq!(svc.audit_policy_plan(1000, 60_000).unwrap(), None);
        // Lowering names how many entries would go now (none yet).
        assert!(
            crate::audit_cmd::policy_question(7, 365, 50_000).contains("7 Einträge")
                && crate::audit_cmd::policy_question(7, 365, 50_000).contains("7 entries")
        );
        assert_eq!(svc.audit_policy_plan(365, 50_000).unwrap(), Some(0));
        let file_before = std::fs::read(&path).unwrap();
        assert_eq!(policy_answer(&mut svc, 365, 50_000, Some(0), false).unwrap_err().code, "audit.cancelled");
        assert_eq!(std::fs::read(&path).unwrap(), file_before, "declined: nothing written");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730);
        assert!(!svc.vault_status().unsaved);

        policy_answer(&mut svc, 365, 50_000, Some(0), true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 365);
        let log = UnlockedVault::open(&path, "master").unwrap().data.audit;
        let e = log.last().unwrap();
        assert_eq!((e.action, e.kind), (AuditAction::PolicyChanged, AuditKind::Vault));
        let f: Vec<_> = e.fields.iter().map(|f| (f.field.as_str(), f.old.as_deref(), f.new.as_deref())).collect();
        assert_eq!(f, vec![("maxAgeDays", Some("730"), Some("365"))]);
        // The same values again: nothing to save, nothing logged.
        let n = log.len();
        policy_answer(&mut svc, 365, 50_000, None, true).unwrap();
        assert_eq!(UnlockedVault::open(&path, "master").unwrap().data.audit.len(), n);
    }

    #[test]
    fn policy_answer_refuses_a_raise_that_became_a_lowering() {
        let (_d, state, path) = open();
        let mut svc = state.svc();
        // Asked as a raise (nothing asked); the plan now lowers (the policy in force is 730 / 50 000).
        let file_before = std::fs::read(&path).unwrap();
        assert_eq!(policy_answer(&mut svc, 365, 50_000, None, true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730, "unchanged");
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(!svc.vault_status().unsaved);
        // An unchanged plan goes through.
        policy_answer(&mut svc, 1000, 60_000, None, true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 1000);
    }

    #[test]
    fn policy_answer_refuses_more_entries_than_asked() {
        let (dir, state, path) = open();
        let mut svc = state.svc();
        // A log of 1 100 more entries, written by another program, then opened again.
        let mut v = UnlockedVault::open(&path, "master").unwrap();
        let pend = |i: usize| rm_vault::audit::PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        rm_vault::audit::chain(&mut v.data.audit, (0..1_100).map(pend).collect(), "alice", 1_000);
        let copy = dir.path().join("long.rmvault");
        v.save_as_copy(&copy).unwrap();
        std::fs::rename(&copy, &path).unwrap();
        svc.vault_lock();
        svc.vault_open(&path, "master").unwrap();
        let going = svc.audit_policy_plan(730, 1000).unwrap().unwrap();
        assert!(going > 1, "{going}");
        assert_eq!(policy_answer(&mut svc, 730, 1000, Some(going - 1), true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(policy_answer(&mut svc, 730, 1000, Some(0), true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(svc.audit_policy_get().unwrap().max_entries, 50_000, "unchanged");
        // The same or more than now goes is fine.
        policy_answer(&mut svc, 730, 1000, Some(going), true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_entries, 1000);
    }
}
