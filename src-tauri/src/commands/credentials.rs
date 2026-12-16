//! Central credentials and the clipboard.

use super::*;

#[tauri::command(async)]
pub fn credentials_list(state: State<'_, AppState>) -> Res<Vec<CredentialDto>> {
    state.svc().credentials_list()
}

#[tauri::command(async)]
pub fn credential_save(app: AppHandle, state: State<'_, AppState>, input: CredentialInput) -> Res<CredentialSaveResult> {
    saving(&app, &state, |svc| svc.credential_save(input))
}

#[tauri::command(async)]
pub fn credential_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.credential_delete(&id))
}

/// Explicit "show password" in the credentials dialog (spec 6.4).
#[tauri::command(async)]
pub fn credential_reveal(state: State<'_, AppState>, id: String) -> Res<String> {
    Ok(state.svc().credential_reveal(&id)?.expose().to_string())
}

#[tauri::command(async)]
pub fn credential_copy(state: State<'_, AppState>, id: String) -> Res<()> {
    let secret = state.svc().credential_reveal(&id)?;
    clipboard::copy_with_autoclear(Zeroizing::new(secret.expose().to_string()), clipboard::AUTOCLEAR_AFTER)
        .map_err(|_| CommandError::new("clipboard.unavailable"))
}

#[tauri::command(async)]
pub fn credential_merge_candidates(state: State<'_, AppState>) -> Res<Vec<MergeGroupDto>> {
    state.svc().credential_merge_candidates()
}

#[tauri::command(async)]
pub fn credential_merge(app: AppHandle, state: State<'_, AppState>, session_ids: Vec<String>, name: String) -> Res<String> {
    saving(&app, &state, |svc| svc.credential_merge(session_ids, name))
}

#[tauri::command(async)]
pub fn copy_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<()> {
    let secret = state.svc().reveal_secret(&id, field)?;
    clipboard::copy_with_autoclear(Zeroizing::new(secret.expose().to_string()), clipboard::AUTOCLEAR_AFTER)
        .map_err(|_| CommandError::new("clipboard.unavailable"))
}

/// Text for pasting into a terminal. Read here and not with `navigator.clipboard.readText()`:
/// WKWebView (macOS) answers that with a "Paste" bubble the user must click on every paste.
/// Empty when the clipboard holds no text.
#[tauri::command(async)]
pub fn clipboard_read_text() -> String {
    use crate::desktop::clipboard::{LocalClipboard, SystemClipboard};
    SystemClipboard.get_text().unwrap_or_default()
}
