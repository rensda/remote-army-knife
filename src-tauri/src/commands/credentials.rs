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

#[tauri::command]
pub async fn credential_copy(state: State<'_, AppState>, id: String) -> Res<()> {
    let since = state.locks_so_far();
    let text = Zeroizing::new(state.svc().credential_reveal(&id)?.expose().to_string());
    copy(&state, since, text).await
}

/// `since`: [`AppState::locks_so_far`] before the password was revealed.
async fn copy(state: &AppState, since: u64, text: Zeroizing<String>) -> Res<()> {
    let copied = clipboard::copy_off_runtime(text).await;
    // A lock clears the clipboard, but this password may have got there only afterwards.
    if state.locks_so_far() != since {
        clipboard::clear_pending();
    }
    match copied {
        true => Ok(()),
        false => Err(CommandError::new("clipboard.unavailable")),
    }
}

#[tauri::command(async)]
pub fn credential_merge_candidates(state: State<'_, AppState>) -> Res<Vec<MergeGroupDto>> {
    state.svc().credential_merge_candidates()
}

#[tauri::command(async)]
pub fn credential_merge(app: AppHandle, state: State<'_, AppState>, session_ids: Vec<String>, name: String) -> Res<String> {
    saving(&app, &state, |svc| svc.credential_merge(session_ids, name))
}

#[tauri::command]
pub async fn copy_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<()> {
    let since = state.locks_so_far();
    let text = Zeroizing::new(state.svc().reveal_secret(&id, field)?.expose().to_string());
    copy(&state, since, text).await
}

/// Text for pasting into a terminal. Read here and not with `navigator.clipboard.readText()`:
/// WKWebView (macOS) answers that with a "Paste" bubble the user must click on every paste.
/// Empty when the clipboard holds no text, when the program that owns it hangs, or when this
/// window may not have it now ([`AppState::may_paste`]).
#[tauri::command]
pub async fn clipboard_read_text(app: AppHandle, window: tauri::Window) -> String {
    let may_read = move || app.state::<AppState>().may_paste(|| crate::platform::window_focused(&window));
    crate::desktop::clipboard::read_text(may_read).await.unwrap_or_default()
}
