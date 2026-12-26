//! XML export and import of sessions.

use super::*;

/// Writes the session tree (or the subtree of folder `folder_id`) as XML to `dest`, a path
/// from the core's own "sessions-export" dialog. No secrets are in the file.
pub fn sessions_export_to(state: &AppState, folder_id: Option<&str>, dest: &Path) -> Res<()> {
    state.check_path("sessions-export", dest)?;
    let (files, xml) = {
        let svc = state.svc();
        (svc.vault_files(), svc.sessions_export_xml(folder_id)?)
    };
    write_export(&files, dest, xml.as_bytes())
}

#[tauri::command(async)]
pub fn sessions_export(state: State<'_, AppState>, dest: PathBuf, folder_id: Option<String>) -> Res<()> {
    sessions_export_to(&state, folder_id.as_deref(), &dest)
}

/// The session list at `path` (a file from the core's own "sessions-import" dialog), at most
/// one byte more than the parser accepts (it reports the size).
pub fn read_import_file(state: &AppState, path: &Path) -> Res<Vec<u8>> {
    use rm_vault::plain_file::{read_start, Link};
    state.check_path("sessions-import", path)?;
    let bytes = read_start(path, Link::Follow, crate::sessions_xml::MAX_BYTES as u64 + 1);
    bytes.ok().flatten().ok_or_else(|| CommandError::new("vault.io"))
}

pub fn sessions_import_preview_from(
    state: &AppState,
    path: &Path,
    mode: ImportMode,
    scope_folder_id: Option<&str>,
) -> Res<ImportPreviewDto> {
    let bytes = read_import_file(state, path)?;
    state.svc().sessions_import_preview(path, &bytes, mode, scope_folder_id)
}

/// What importing the session list at `path` would change (plan 13); nothing changes yet.
/// `scope_folder_id`: the folder a folder export was made of (the file must hold exactly it).
#[tauri::command(async)]
pub fn sessions_import_preview(
    state: State<'_, AppState>,
    path: PathBuf,
    mode: ImportMode,
    scope_folder_id: Option<String>,
) -> Res<ImportPreviewDto> {
    sessions_import_preview_from(&state, &path, mode, scope_folder_id.as_deref())
}

/// How many names of records to be deleted the native question lists.
const IMPORT_DELETE_NAMES: usize = 5;

/// The first [`IMPORT_DELETE_NAMES`] of `names` for a native dialog, "…" for more.
fn import_names(names: &[String]) -> String {
    let mut list: Vec<String> =
        names.iter().take(IMPORT_DELETE_NAMES).map(|s| format!("„{}“", dialog_text(s, DIALOG_NAME_MAX))).collect();
    if names.len() > IMPORT_DELETE_NAMES {
        list.push("…".into());
    }
    list.join(", ")
}

/// Text of the core's own question before an import deletes records or removes stored
/// passwords and keys (German, English): each group with its count and first names.
pub fn import_confirm_question(c: &crate::import::Confirmation) -> String {
    let (mut de, mut en) = (Vec::new(), Vec::new());
    if !c.deleted.is_empty() {
        let (n, list) = (c.deleted.len(), import_names(&c.deleted));
        de.push(format!("Der Import löscht {n} Einträge, die in der Datei fehlen: {list}."));
        en.push(format!("The import deletes {n} entries missing from the file: {list}."));
    }
    if !c.secrets_removed.is_empty() {
        let (n, list) = (c.secrets_removed.len(), import_names(&c.secrets_removed));
        de.push(format!("Bei {n} Sitzungen wird das gespeicherte Passwort bzw. der Schlüssel entfernt: {list}."));
        en.push(format!("{n} sessions lose their stored password or key: {list}."));
    }
    format!(
        "{} Das lässt sich nur über eine Sicherung rückgängig machen.\n\n{} Only a backup can undo this.",
        de.join(" "),
        en.join(" ")
    )
}

/// The user's answer to [`import_confirm_question`] (asked only when `asked` is not
/// empty): "Abbrechen" is `import.cancelled`, nothing changes. Otherwise the import is applied.
pub fn import_answer(
    svc: &mut VaultService,
    token: &str,
    bytes: &[u8],
    asked: &crate::import::Confirmation,
    confirmed: bool,
) -> Res<ImportResultDto> {
    if !asked.is_empty() && !confirmed {
        return Err(CommandError::new("import.cancelled"));
    }
    svc.sessions_import_apply(token, bytes, asked)
}

/// Applies the import preview `token` (plan 13). The file is read again; another file or
/// vault state than the preview saw is `import.stale`; unsaved own changes `import.unsaved`.
/// Deleting records or removing stored passwords and keys asks in a native dialog of the core
/// first, with the counts and the first names; "Abbrechen": `import.cancelled`.
#[tauri::command]
pub async fn sessions_import_apply(app: AppHandle, window: tauri::Window, token: String) -> Res<ImportResultDto> {
    let handle = app.clone();
    let check = token.clone();
    // File and share access off the async workers.
    let (bytes, asked) = tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        let path = state.svc().import_pending_path(&check)?;
        let bytes = read_import_file(&state, &path)?;
        let asked = state.svc().sessions_import_confirmation(&check, &bytes)?;
        Ok::<_, CommandError>((bytes, asked))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    let confirmed =
        asked.is_empty() || native_confirm(&app, Some(&window), import_confirm_question(&asked), "Importieren", "Abbrechen").await;
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| import_answer(svc, &token, &bytes, &asked, confirmed))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_place_of_an_import_file_is_refused_at_once() {
        use crate::service::test_support::{at_once, pipe};
        let (dir, state) = crate::commands::test_support::state();
        let file = dir.path().join("sessions.xml");
        pipe(&file);
        state.remember_pick("sessions-import", file.clone());
        assert_eq!(at_once(move || super::read_import_file(&state, &file)).unwrap_err().code, "vault.io");
    }
}
