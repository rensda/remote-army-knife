//! Vault commands: create, open, lock, save, reload, restore from a backup, password change.

use super::*;

/// Text of the question before an older file replaces the team's state (German, English, file).
pub fn accept_older_question(file: u64, mark: u64, path: &str, format4: bool) -> String {
    let path = dialog_text(path, usize::MAX);
    // A team vault still at format 3 is converted by the write-back: this one question covers that too.
    let (de4, en4) = if format4 {
        (
            " Dieser Tresor wird dabei für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn danach nicht \
             mehr öffnen, bis sie aktualisieren.",
            " The vault is converted for RAK 1.5 in the process. Colleagues with RAK 1.4 or older cannot open it \
             afterwards until they update.",
        )
    } else {
        ("", "")
    };
    format!(
        "Diese Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision {file} statt {mark}). Übernehmen ersetzt \
         den Stand für das ganze Team.{de4}\n\nThis vault file is older than the last known state (revision {file} instead of \
         {mark}). Taking it over replaces the state for the whole team.{en4}\n\n{path}"
    )
}

/// [`accept_older_question`] for the vault file at `path` as it is now: with the format-4
/// sentence when it is a team vault below format 4 (RAK 1.4), which the write-back converts.
pub fn accept_older_question_for(file: u64, mark: u64, path: &Path) -> String {
    let format4 = rm_vault::read_patiently(path).is_ok_and(|b| rm_vault::is_old_team_file(&b));
    accept_older_question(file, mark, &display_path(path), format4)
}

/// The question of [`vault_open_accept_older`] for the vault file at `path`, resolved and read
/// as patiently as the open itself does. Without a mark there is nothing to take over.
pub fn accept_older_question_now(state: &AppState, path: &Path, expected_revision: u64) -> Res<String> {
    let names = crate::settings::VaultNames::resolve_patiently(path).map_err(rm_vault::VaultError::Io)?;
    let file = rm_vault::peek(&rm_vault::read_patiently(path)?)?;
    let mark = state.svc().settings_get().marks_of(&names).floor_for(&file);
    let mark = mark.ok_or_else(CommandError::invalid)?.revision;
    Ok(accept_older_question_for(expected_revision, mark, path))
}

/// Text of the question before a backup replaces the vault's content for the team.
pub fn restore_question(info: &BackupInfo) -> String {
    let when = info.saved_at_ms.map_or_else(|| "?".to_string(), utc_text);
    let by = dialog_text(info.by.as_deref().unwrap_or("?"), DIALOG_NAME_MAX);
    let rev = info.revision;
    format!(
        "Die Sicherung (Revision {rev}, gespeichert {when} von {by}) ersetzt den Inhalt des Tresors für das ganze \
         Team.\n\nThe backup (revision {rev}, saved {when} by {by}) replaces the vault's content for the whole team."
    )
}

/// The file name the save dialog for `purpose` proposes: a plain file name with an extension
/// that fits the purpose, or its fallback (`connections.rmvault` for a vault, `sitzungen.xml`
/// for a session export, `aenderungsprotokoll.csv` or `.json` for the change log). The UI
/// only suggests a name; a path (UNC share, drive, directories, `..`) must never get through,
/// and an export never proposes a vault's name (the dialog opens next to the team vault).
pub fn suggested_file_name(purpose: &str, name: &str) -> String {
    let lower = name.to_lowercase();
    let (fallback, extensions): (&str, &[&str]) = match purpose {
        "sessions-export" => ("sitzungen.xml", &[".xml"]),
        "audit-export" if lower.ends_with(".json") => ("aenderungsprotokoll.json", &[".json"]),
        "audit-export" => ("aenderungsprotokoll.csv", &[".csv", ".json"]),
        _ => ("connections.rmvault", &[]),
    };
    let plain = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|c| matches!(c, '\\' | '/' | ':') || c.is_control())
        && (extensions.is_empty() || extensions.iter().any(|e| lower.ends_with(e)));
    if plain {
        name.to_string()
    } else {
        fallback.to_string()
    }
}

/// The restore waits for the answer to the format question and is repeated with the same pick.
fn restore_is_repeated(e: &CommandError) -> bool {
    matches!(e.code.as_str(), "vault.format4_question" | "vault.format5_question")
}

/// Apply the kept backup if it is still exactly the pick the user confirmed in the native
/// question (`shown`), not just one with the same revision. Runs under the service lock.
pub fn restore_if_confirmed(state: &AppState, svc: &mut VaultService, shown: &BackupPick) -> Res<()> {
    if state.picked_backup.lock().unwrap_or_else(|e| e.into_inner()).as_ref() != Some(shown) {
        return Err(CommandError::invalid());
    }
    let r = svc.vault_restore_confirm();
    // After the format-4 or format-5 question the restore is repeated with the same pick.
    if !r.as_ref().err().is_some_and(restore_is_repeated) {
        state.drop_backup_pick();
    }
    r
}

#[tauri::command(async)]
pub fn vault_status(state: State<'_, AppState>) -> VaultStatus {
    state.svc().vault_status()
}

/// Minimum length of a new master password: 12 Unicode characters after NFC normalisation
/// (the same normalisation the key derivation applies). Checked at the command boundary only,
/// so service-level tests and existing vaults with shorter passwords keep working.
pub fn master_password_ok(pw: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    pw.nfc().count() >= 12
}

#[tauri::command(async)]
pub fn vault_create(app: AppHandle, state: State<'_, AppState>, path: PathBuf, password: String) -> Res<VaultStatus> {
    let password = Zeroizing::new(password);
    // Before anything else: a lock from here on keeps the vault locked (see `locks_so_far`).
    let since = state.locks_so_far();
    state.check_path("create", &path)?;
    if !master_password_ok(&password) {
        return Err(CommandError::new("vault.password_too_short"));
    }
    let r = state.create_vault(&path, &password, since);
    state.touch();
    if r.is_ok() {
        biometric_after_key_change(&app, &state);
        let _ = app.emit("vault-unlocked", ());
    }
    r
}

#[tauri::command(async)]
pub fn vault_open(app: AppHandle, state: State<'_, AppState>, path: PathBuf, password: String) -> Res<OpenResult> {
    let password = Zeroizing::new(password);
    // Before anything else: a lock from here on keeps the vault locked (see `locks_so_far`).
    let since = state.locks_so_far();
    state.check_path("open", &path)?;
    let r = state.open_vault(&path, &password, since);
    state.touch();
    if r.is_ok() {
        // The password may be a new one, set by a colleague while this PC was locked.
        biometric_after_key_change(&app, &state);
        let _ = app.emit("vault-unlocked", ());
    }
    r
}

/// After `vault.rolled_back` with `otherKey: false` and the user's second confirmation: open
/// the older file anyway and write it back at once above the high-water mark.
/// `expected_revision`: the `file` revision the user confirmed; any other file there now is
/// refused with `vault.rolled_back` and its values. Replacing the state of the whole team is
/// irreversible, so the core asks in a native dialog of its own first (a script in the UI alone
/// cannot confirm it). `None`: the user said no, nothing changed.
#[tauri::command]
pub async fn vault_open_accept_older(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    path: PathBuf,
    password: String,
    expected_revision: u64,
) -> Res<Option<OpenResult>> {
    let password = Zeroizing::new(password);
    // Before anything else, the native question included: a lock from here on keeps the
    // vault locked (see `locks_so_far`).
    let since = state.locks_so_far();
    state.check_path("open", &path)?;
    let (handle, vault) = (app.clone(), path.clone());
    // File and share access off the async workers.
    let question = tauri::async_runtime::spawn_blocking(move || {
        accept_older_question_now(&handle.state::<AppState>(), &vault, expected_revision)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    if !native_confirm(&app, Some(&window), question, "Übernehmen", "Abbrechen").await {
        return Ok(None);
    }
    let handle = app.clone();
    // Argon2 and the back-off sleep: off the async workers.
    let r = tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        let r = state.open_vault_accept_older(&path, &password, expected_revision, since);
        state.touch();
        if r.is_ok() {
            biometric_after_key_change(&handle, &state);
        }
        r
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?;
    if r.is_ok() {
        let raised = state.svc().take_format_raised();
        let _ = app.emit("vault-unlocked", ());
        if raised {
            let _ = app.emit("vault-format-raised", ());
        }
    }
    r.map(Some)
}

#[tauri::command(async)]
pub fn activity_ping(state: State<'_, AppState>) {
    state.touch();
}

/// Seconds until auto-lock, `None` if auto-lock is off or the vault is locked.
#[tauri::command(async)]
pub fn autolock_remaining(state: State<'_, AppState>) -> Option<u32> {
    let svc = state.svc();
    if !svc.vault_status().unlocked {
        return None;
    }
    let minutes = svc.settings_get().autolock_minutes;
    drop(svc);
    crate::autolock::remaining_secs(state.last_activity(), Instant::now(), minutes)
}

#[tauri::command(async)]
pub fn vault_lock(app: AppHandle, state: State<'_, AppState>) {
    state.lock_vault();
    // tab windows cover themselves
    let _ = app.emit("vault-locked", ());
}

/// The user saw where unsaved changes were kept and wants the notice gone.
#[tauri::command(async)]
pub fn vault_recovery_dismiss(state: State<'_, AppState>) {
    state.svc().recovery_dismiss();
}

/// The user read that `settings.json` could not be read and this PC's rollback protection and
/// confirmed targets were reset: vaults open again.
#[tauri::command(async)]
pub fn settings_reset_acknowledge(state: State<'_, AppState>) {
    state.svc().settings_reset_acknowledge();
}

#[tauri::command(async)]
pub fn vault_save(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_save())
}

/// Records both sides changed differently (after `vault.merge_conflict`).
#[tauri::command(async)]
pub fn vault_conflicts(state: State<'_, AppState>) -> Vec<MergeConflictDto> {
    state.svc().vault_conflicts()
}

#[tauri::command(async)]
pub fn vault_resolve(app: AppHandle, state: State<'_, AppState>, picks: Vec<PickDto>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_resolve(picks))
}

/// The answer to `vault.upgrade_question`.
#[tauri::command(async)]
pub fn vault_team_upgrade(app: AppHandle, state: State<'_, AppState>, accept: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_team_upgrade(accept))
}

/// The answer to `vault.format4_question` or `vault.format5_question` (plan 13). No writes nothing; the change waits.
#[tauri::command(async)]
pub fn vault_format4_upgrade(app: AppHandle, state: State<'_, AppState>, accept: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_format4_upgrade(accept))
}

/// Continue with the master password a colleague set (after `vault.password_changed`).
#[tauri::command(async)]
pub fn vault_reopen(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    let r = VaultService::reopen_outside(|| state.svc(), &password);
    let r = saved(&app, &state, r);
    biometric_after_key_change(&app, &state);
    r
}

/// "Meinen Stand zurückschreiben" (after `vault.rolled_back` while the vault is open).
#[tauri::command(async)]
pub fn vault_write_back(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_write_back())
}

/// "Aus Sicherung wiederherstellen…", step 1 (unlocked vault only): the core lets the user
/// pick the backup file in its own dialog (`*.rmvault`, `*.bak`) and opens it with
/// `password`, that backup's master password. Nothing changes yet: the UI shows the
/// returned revision, time, writer and session count and asks; `vault_restore_confirm`
/// applies it, `vault_restore_cancel` drops it. `None`: the dialog was cancelled.
#[tauri::command]
pub async fn vault_restore_pick(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<Option<BackupInfo>> {
    let password = Zeroizing::new(password);
    let start = {
        let mut svc = state.svc();
        svc.vault_restore_cancel(); // a new pick drops the previous one, even if cancelled
        state.drop_backup_pick();
        // Beside the vault file itself: the `.bak` lies there.
        svc.lock_target().ok_or_else(CommandError::locked)?.parent().map(Path::to_path_buf)
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file().add_filter("RAK", &["rmvault", "bak"]);
    if let Some(dir) = start {
        dialog = dialog.set_directory(dir);
    }
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_file(move |r| {
        native_dialog_closed();
        let _ = tx.send(r);
    });
    let Some(backup) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    // The service lock stays held until the info is kept next to the content it describes.
    let mut svc = state.svc();
    let info = svc.vault_restore_pick(&backup, &password)?;
    state.keep_backup_pick(info.clone());
    Ok(Some(info))
}

/// "Aus Sicherung wiederherstellen…", step 2: the user confirmed the picked backup.
/// `expected_revision` is the revision `vault_restore_pick` returned; another one is refused
/// (`input.invalid`), the pick stays. The core asks once more in a native dialog of its own,
/// because the backup replaces the vault's content for the whole team and a script in the UI
/// alone must not be able to confirm that. `false`: the user said no, the pick stays.
#[tauri::command]
pub async fn vault_restore_confirm(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    expected_revision: f64,
) -> Res<bool> {
    let shown = state.check_restore_revision(expected_revision)?;
    if !native_confirm(&app, Some(&window), restore_question(&shown.info), "Wiederherstellen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // Saving can wait for the write lock: off the async workers.
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        // Under the service lock: a pick made while the dialog was open is not applied, even
        // one with the same revision.
        saving(&handle, &state, |svc| restore_if_confirmed(&state, svc, &shown))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// The user did not confirm the picked backup: it is dropped.
#[tauri::command(async)]
pub fn vault_restore_cancel(state: State<'_, AppState>) {
    state.svc().vault_restore_cancel();
    state.drop_backup_pick();
}

/// "Open…": the core asks for an existing vault file in its own dialog and remembers the path;
/// `vault_open` accepts it. The return value is for display only. `None`: cancelled.
#[tauri::command]
pub async fn vault_pick_existing(app: AppHandle, state: State<'_, AppState>) -> Res<Option<String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file().add_filter("RAK vault", &["rmvault"]);
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_file(move |r| {
        native_dialog_closed();
        let _ = tx.send(r);
    });
    let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    state.remember_pick("open", path.clone());
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// A place for a new vault file in the core's own save dialog. `purpose`: `"create"`,
/// `"export"` or `"copy"`; the path counts for that purpose only (`vault_create`,
/// `vault_export`, `vault_save_as_copy`). `None`: cancelled.
#[tauri::command]
pub async fn vault_pick_new(
    app: AppHandle,
    state: State<'_, AppState>,
    purpose: String,
    default_name: String,
) -> Res<Option<String>> {
    let purpose = pick_purpose(&purpose).ok_or_else(CommandError::invalid)?;
    // End-to-end test in a debug build (crate::e2e): no dialog, the path from the environment.
    if let Some(path) = crate::e2e::vault_path(purpose) {
        state.remember_pick(purpose, path.clone());
        return Ok(Some(path.to_string_lossy().into_owned()));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    if purpose == "sessions-import" {
        // An existing file to read: an open dialog.
        let mut dialog = app.dialog().file().add_filter("XML", &["xml"]);
        if let Some(w) = main_window(&app) {
            dialog = dialog.set_parent(&w);
        }
        dialog.pick_file(move |r| {
            native_dialog_closed();
            let _ = tx.send(r);
        });
        let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
        state.remember_pick(purpose, path.clone());
        return Ok(Some(path.to_string_lossy().into_owned()));
    }
    let mut dialog = app.dialog().file().set_file_name(suggested_file_name(purpose, &default_name));
    dialog = match purpose {
        "audit-export" => dialog.add_filter("CSV / JSON", &["csv", "json"]),
        "sessions-export" => dialog.add_filter("XML", &["xml"]),
        _ => dialog.add_filter("RAK vault", &["rmvault"]),
    };
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.save_file(move |r| {
        native_dialog_closed();
        let _ = tx.send(r);
    });
    let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    state.remember_pick(purpose, path.clone());
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// Text of the core's own question before a mark is forgotten. The UI language is not known
/// in the core: German and English, then the file.
pub fn forget_mark_question(path: &Path) -> String {
    format!(
        "RAK vergisst den bekannten Stand dieser Tresor-Datei auf diesem PC. Tun Sie das nur, wenn Sie sicher sind, \
         dass die Datei rechtmäßig ersetzt wurde.\n\nRAK forgets the known state of this vault file on this PC. Only do \
         this if you are sure the file was replaced legitimately.\n\n{}",
        dialog_text(&path.display().to_string(), usize::MAX)
    )
}

/// This PC forgets its high-water marks of the vault file at `path`: the next open is a
/// first contact (e.g. after the only copy was restored from a backup with an earlier key).
/// Windows Hello or Touch ID is turned off for it.
/// The core asks first in a native dialog of its own, so a script in the UI alone can never
/// forget a mark; `path` must be one the core knows (picked, recent, recovery copy). `false`:
/// the user said no, nothing changed.
#[tauri::command]
pub async fn vault_forget_mark(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, path: String) -> Res<bool> {
    let path = PathBuf::from(path);
    state.check_path("open", &path)?;
    let vault = path.clone();
    // File and share access off the async workers, here and below.
    let question = tauri::async_runtime::spawn_blocking(move || forget_mark_question(Path::new(&display_path(&vault))))
        .await
        .map_err(|_| CommandError::new("vault.io"))?;
    if !native_confirm(&app, Some(&window), question, "Vergessen", "Abbrechen").await {
        return Ok(false);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let bio = app.state::<crate::biometric::Biometric>();
        crate::biometric::flow::forget_mark(&state.svc, bio.provider.as_ref(), &path)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// A save problem was answered or put off in one window: tell every window, so the others
/// close the dialog they show. A command instead of the UI emitting events itself, which
/// would need the broad `core:event:allow-emit` permission.
#[tauri::command]
pub fn vault_problem_cleared(app: AppHandle, origin: String) {
    let _ = app.emit("vault-save-problem-cleared", serde_json::json!({ "origin": origin }));
}

#[tauri::command(async)]
pub fn vault_change_password(app: AppHandle, state: State<'_, AppState>, old: String, new: String) -> Res<()> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    if !master_password_ok(&new) {
        return Err(CommandError::new("vault.password_too_short"));
    }
    let r = VaultService::change_password_outside(|| state.svc(), &old, &new);
    let r = saved(&app, &state, r);
    biometric_after_key_change(&app, &state);
    r
}

#[tauri::command(async)]
pub fn vault_export(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.check_path("export", &dest)?;
    state.svc().vault_export(&dest)
}

#[tauri::command(async)]
pub fn vault_save_as_copy(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.check_path("copy", &dest)?;
    state.svc().vault_save_as_copy(&dest)
}

#[tauri::command(async)]
pub fn vault_reload(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    let r = VaultService::reload_outside(|| state.svc(), &password);
    biometric_after_key_change(&app, &state);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::*;
    use rm_vault::KdfParams;

    #[test]
    fn overlapping_unlock_attempts_wait_their_back_off_one_after_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let p = dir.path().join("v.rmvault");
        state.create_vault(&p, "richtig", state.locks_so_far()).unwrap();
        // Three failures before: the next attempt waits 1 s, the one after it 2 s.
        for _ in 0..3 {
            assert_eq!(state.open_vault(&p, "falsch", state.locks_so_far()).unwrap_err().code, "vault.wrong_password");
        }
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    assert_eq!(state.open_vault(&p, "falsch", state.locks_so_far()).unwrap_err().code, "vault.wrong_password")
                });
            }
            // Meanwhile the service answers at once.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let asked = Instant::now();
            assert!(!state.svc().vault_status().unlocked);
            assert!(asked.elapsed() < std::time::Duration::from_millis(100), "{:?}", asked.elapsed());
        });
        assert!(start.elapsed() >= std::time::Duration::from_millis(3000), "not in parallel: {:?}", start.elapsed());
        assert_eq!(state.svc().failed_attempts(), 5);
        state.open_vault(&p, "richtig", state.locks_so_far()).unwrap();
        assert_eq!(state.svc().failed_attempts(), 0);
    }

    #[test]
    fn short_master_password_is_refused_at_the_command_boundary() {
        assert!(!master_password_ok(&"a".repeat(11)));
        assert!(master_password_ok(&"a".repeat(12)));
        // "a" + combining diaeresis (NFD, 2 code points) composes to one character.
        let nfd = "a\u{308}".repeat(11);
        assert_eq!(nfd.chars().count(), 22);
        assert!(!master_password_ok(&nfd));
        assert!(master_password_ok(&"a\u{308}".repeat(12)));
        assert!(!master_password_ok(""));
    }

    #[test]
    fn forget_mark_question_names_the_file_in_both_languages() {
        let p = Path::new(r"\\server\team\RAK.rmvault");
        let q = forget_mark_question(p);
        assert!(q.starts_with("RAK vergisst den bekannten Stand dieser Tresor-Datei auf diesem PC."), "{q}");
        assert!(q.contains("rechtmäßig ersetzt wurde.\n\nRAK forgets the known state of this vault file on this PC."), "{q}");
        assert!(q.ends_with(&format!("replaced legitimately.\n\n{}", p.display())), "{q}");
    }

    #[test]
    fn accept_older_question_names_both_revisions_and_the_file() {
        let q = accept_older_question(4, 7, r"c:\team\rak.rmvault", false);
        assert_eq!(
            q,
            "Diese Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision 4 statt 7). Übernehmen ersetzt den \
             Stand für das ganze Team.\n\nThis vault file is older than the last known state (revision 4 instead of 7). \
             Taking it over replaces the state for the whole team.\n\nc:\\team\\rak.rmvault"
        );
    }

    #[test]
    fn accept_older_question_names_the_format4_conversion_of_a_v3_team_file() {
        const DE: &str = "Dieser Tresor wird dabei für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn \
                          danach nicht mehr öffnen, bis sie aktualisieren.";
        const EN: &str = "The vault is converted for RAK 1.5 in the process.";
        let dir = tempfile::tempdir().unwrap();
        let team = rm_vault::VaultData { vault_id: Some(rm_vault::Uuid::new_v4()), ..Default::default() };
        let v3 = dir.path().join("v3.rmvault");
        rm_vault::UnlockedVault::create_at_version(&v3, "master", rm_vault::KdfParams::MIN, team.clone(), 3).unwrap();
        let v4 = dir.path().join("v4.rmvault");
        rm_vault::UnlockedVault::create_with(&v4, "master", rm_vault::KdfParams::MIN, team).unwrap();

        let q = accept_older_question_for(4, 7, &v3);
        assert!(q.contains(DE) && q.contains(EN), "{q}");
        assert!(q.find(DE) < q.find("This vault file"), "the German sentence stays in the German part: {q}");
        let q = accept_older_question_for(4, 7, &v4);
        assert!(!q.contains("RAK 1.5") && !q.contains(EN), "{q}");
        assert!(q.contains("Revision 4 statt 7"), "{q}");
    }

    #[test]
    fn accept_older_question_waits_for_a_file_missing_for_a_moment() {
        let (d, state) = state();
        let (p, aside) = (d.path().join("v.rmvault"), d.path().join("aside"));
        state.create_vault(&p, "master", state.locks_so_far()).unwrap();
        state.lock_vault();
        std::fs::rename(&p, &aside).unwrap();
        // A sync client exchanges the file just when the user decides to take it over.
        let q = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                std::fs::rename(&aside, &p).unwrap();
            });
            accept_older_question_now(&state, &p, 4)
        });
        assert!(q.unwrap().contains("Revision 4 statt "));
    }

    /// `f` while another program holds the file at `path` for a moment: opening it without
    /// waiting fails until that program gave its lease up, as with a Samba server on this PC.
    #[cfg(target_os = "linux")]
    fn while_held<T>(path: &Path, f: impl FnOnce() -> T) -> T {
        use std::os::fd::AsRawFd;
        // Not in `libc`. The kernel tells the holder about the open by this signal; SIGURG is ignored by default.
        const F_SETSIG: libc::c_int = 10;
        let held = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        let fd = held.as_raw_fd();
        // SAFETY: plain calls on a file descriptor that is open.
        let leased = unsafe { libc::fcntl(fd, F_SETSIG, libc::SIGURG) == 0 && libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) == 0 };
        assert!(leased, "{}", std::io::Error::last_os_error());
        std::thread::scope(|s| {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                drop(held);
            });
            f()
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn accept_older_question_waits_for_a_file_another_program_holds() {
        let (d, state) = state();
        let p = d.path().join("v.rmvault");
        state.create_vault(&p, "master", state.locks_so_far()).unwrap();
        state.lock_vault();
        assert!(while_held(&p, || accept_older_question_now(&state, &p, 4)).unwrap().contains("Revision 4 statt "));
        // The sentence about the conversion does not get lost either.
        let team = rm_vault::VaultData { vault_id: Some(rm_vault::Uuid::new_v4()), ..Default::default() };
        let v3 = d.path().join("v3.rmvault");
        rm_vault::UnlockedVault::create_at_version(&v3, "master", KdfParams::MIN, team, 3).unwrap();
        assert!(while_held(&v3, || accept_older_question_for(4, 7, &v3)).contains("RAK 1.5"));
    }

    #[test]
    fn restore_question_names_revision_date_and_writer() {
        let info = BackupInfo { revision: 12, saved_at_ms: Some(1_767_225_600_000), by: Some("anna@pc1".into()), sessions: 3 };
        let q = restore_question(&info);
        assert_eq!(
            q,
            "Die Sicherung (Revision 12, gespeichert 2026-01-01 00:00 UTC von anna@pc1) ersetzt den Inhalt des Tresors \
             für das ganze Team.\n\nThe backup (revision 12, saved 2026-01-01 00:00 UTC by anna@pc1) replaces the \
             vault's content for the whole team."
        );
        let unknown = BackupInfo { revision: 1, saved_at_ms: None, by: None, sessions: 0 };
        let q = restore_question(&unknown);
        assert!(q.contains("gespeichert ? von ?") && q.contains("saved ? by ?"), "{q}");
    }

    #[test]
    fn restore_confirm_needs_the_revision_of_the_kept_pick() {
        let (_d, state) = state();
        assert_eq!(state.check_restore_revision(5.0).unwrap_err().code, "input.invalid", "no pick kept");
        let kept = state.keep_backup_pick(BackupInfo { revision: 5, saved_at_ms: None, by: None, sessions: 1 });
        assert_eq!(state.check_restore_revision(6.0).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "a mismatch keeps the pick");
        assert_eq!(state.check_restore_revision(5.0).unwrap(), kept);
    }

    #[test]
    fn restore_confirm_takes_the_revision_as_the_page_has_it() {
        let (_d, state) = state();
        // What the page sends back for each revision: its numbers are exact up to 2^53 only.
        for (revision, sent) in [
            (5, "5"),
            ((1 << 50) + 5, "1125899906842629"),
            ((1 << 53) + 1, "9007199254740992"),
            ((1 << 62) + 5, "4611686018427388000"),
            ((1 << 63) - 1, "9223372036854776000"),
            (u64::MAX, "18446744073709552000"),
        ] {
            let kept = state.keep_backup_pick(BackupInfo { revision, saved_at_ms: None, by: None, sessions: 1 });
            // Tauri reads the arguments of a command from such a value.
            let sent: serde_json::Value = serde_json::from_str(sent).unwrap();
            let expected = serde_json::from_value(sent).unwrap_or_else(|e| panic!("{revision}: {e}"));
            assert_eq!(state.check_restore_revision(expected).unwrap_or_else(|e| panic!("{revision}: {e:?}")), kept);
        }
    }

    #[test]
    fn forget_dialog_shows_the_path_without_the_verbatim_prefix() {
        assert_eq!(display_path(Path::new(r"\\?\C:\v\a.rmvault")), r"C:\v\a.rmvault");
        assert_eq!(display_path(Path::new(r"\\?\UNC\srv\team\a.rmvault")), r"\\srv\team\a.rmvault");
        assert_eq!(display_path(Path::new(r"Z:\nowhere\A.rmvault")), r"Z:\nowhere\A.rmvault");
    }

    #[test]
    fn default_name_cannot_carry_a_path() {
        for bad in [
            r"\\attacker\share\x.rmvault",
            r"C:\Users\x\x.rmvault",
            r"sub\x.rmvault",
            "sub/x.rmvault",
            "..",
            r"..\x.rmvault",
            "C:x.rmvault",
            "",
            "a\u{0}b.rmvault",
            "x.rmvault:stream",
        ] {
            assert_eq!(suggested_file_name("create", bad), "connections.rmvault", "{bad:?}");
            assert_eq!(suggested_file_name("sessions-export", bad), "sitzungen.xml", "{bad:?}");
            assert_eq!(suggested_file_name("audit-export", bad), "aenderungsprotokoll.csv", "{bad:?}");
        }
        assert_eq!(suggested_file_name("copy", "connections-copy.rmvault"), "connections-copy.rmvault");
        assert_eq!(suggested_file_name("export", "Firma-backup.rmvault"), "Firma-backup.rmvault");
        // An export never proposes a vault's name: a fallback per purpose and format.
        assert_eq!(suggested_file_name("sessions-export", "Kunden.xml"), "Kunden.xml");
        assert_eq!(suggested_file_name("sessions-export", "ab.xml"), "sitzungen.xml");
        assert_eq!(suggested_file_name("sessions-export", "connections.rmvault"), "sitzungen.xml");
        assert_eq!(suggested_file_name("audit-export", "aenderungsprotokoll.json"), "aenderungsprotokoll.json");
        assert_eq!(suggested_file_name("audit-export", "x.JSON"), "aenderungsprotokoll.json");
        assert_eq!(suggested_file_name("audit-export", "x.csv"), "aenderungsprotokoll.csv");
        assert_eq!(suggested_file_name("audit-export", "connections.rmvault"), "aenderungsprotokoll.csv");
    }

    #[test]
    fn restore_refuses_a_different_pick_with_the_same_revision() {
        let (d, state) = state();
        let mut svc = VaultService::new(d.path().join("svc"), Some(KdfParams::MIN));
        let info = BackupInfo { revision: 7, saved_at_ms: Some(1), by: Some("anna@pc1".into()), sessions: 3 };
        state.keep_backup_pick(info.clone());
        let shown = state.check_restore_revision(7.0).unwrap();
        // While the native question shows anna's backup, another one with the same revision is picked.
        state.keep_backup_pick(BackupInfo { by: Some("mallory@pc9".into()), sessions: 1, ..info.clone() });
        assert_eq!(restore_if_confirmed(&state, &mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "the other pick stays, unapplied");
        // Another file that looks exactly the same is still another pick.
        state.keep_backup_pick(info);
        assert_eq!(restore_if_confirmed(&state, &mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some());
    }

    #[test]
    fn lock_drops_the_kept_backup_pick() {
        let (_d, state) = state();
        state.keep_backup_pick(BackupInfo { revision: 7, saved_at_ms: None, by: None, sessions: 0 });
        state.lock_vault();
        assert!(state.picked_backup.lock().unwrap().is_none());
    }

    #[test]
    fn restore_keeps_its_pick_for_both_format_questions() {
        assert!(restore_is_repeated(&CommandError::new("vault.format4_question")));
        assert!(restore_is_repeated(&CommandError::new("vault.format5_question")));
        assert!(!restore_is_repeated(&CommandError::new("vault.locked")));
    }

    #[test]
    fn restore_applies_only_the_confirmed_revision() {
        let (d, state) = state();
        let mut svc = VaultService::new(d.path().join("svc"), Some(KdfParams::MIN));
        state.keep_backup_pick(BackupInfo { revision: 5, saved_at_ms: None, by: None, sessions: 0 });
        let confirmed = state.check_restore_revision(5.0).unwrap();
        state.keep_backup_pick(BackupInfo { revision: 7, saved_at_ms: None, by: None, sessions: 0 });
        // The user confirmed revision 5, but another pick (7) replaced it meanwhile.
        assert_eq!(restore_if_confirmed(&state, &mut svc, &confirmed).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "the newer pick stays");
        // The confirmed one goes on to the service (locked here: its own error, the pick is used up).
        let confirmed = state.check_restore_revision(7.0).unwrap();
        assert_eq!(restore_if_confirmed(&state, &mut svc, &confirmed).unwrap_err().code, "vault.locked");
        assert!(state.picked_backup.lock().unwrap().is_none());
    }
}
