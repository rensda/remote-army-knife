//! Tree, session and folder commands, and tab windows.

use super::*;

#[tauri::command(async)]
pub fn tree_collapsed(state: State<'_, AppState>) -> Res<Vec<String>> {
    state.svc().tree_collapsed()
}

#[tauri::command(async)]
pub fn tree_set_collapsed(state: State<'_, AppState>, ids: Vec<String>) -> Res<()> {
    state.svc().tree_set_collapsed(ids)
}

#[tauri::command(async)]
pub fn tree(state: State<'_, AppState>) -> Res<TreeDto> {
    state.svc().tree()
}

#[tauri::command(async)]
pub fn session_get(state: State<'_, AppState>, id: String) -> Res<SessionDetail> {
    state.svc().session_get(&id)
}

#[tauri::command(async)]
pub fn session_save(app: AppHandle, state: State<'_, AppState>, input: SessionInput) -> Res<String> {
    saving(&app, &state, |svc| svc.session_save(input))
}

/// More than any private key has.
const KEY_FILE_MAX: u64 = 1 << 20;

/// The text of a private key file, without a byte order mark. UTF-8, or what that mark says:
/// Windows PowerShell writes UTF-16 with `>`.
fn read_key_file(path: &Path) -> Res<String> {
    use rm_vault::plain_file::{open, Link};
    use std::io::Read;
    let io = || CommandError::new("files.local_io");
    let mut bytes = Zeroizing::new(Vec::new());
    let file = open(path, Link::Follow).ok().flatten().ok_or_else(io)?;
    file.take(KEY_FILE_MAX + 1).read_to_end(&mut bytes).map_err(|_| io())?;
    if bytes.len() as u64 > KEY_FILE_MAX {
        return Err(CommandError::invalid());
    }
    Ok(encoding_rs::UTF_8.decode(&bytes).0.into_owned())
}

/// "Load from file…" for a private key in the session editor: the text of the file picked in the
/// core's own dialog, which tells the native questions that it closed ([`native_dialog_closed`]).
/// `None`: cancelled.
#[tauri::command]
pub async fn key_file_load(app: AppHandle) -> Res<Option<String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file();
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_file(move |r| {
        native_dialog_closed();
        let _ = tx.send(r);
    });
    let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    tauri::async_runtime::spawn_blocking(move || read_key_file(&path).map(Some))
        .await
        .map_err(|_| CommandError::new("files.local_io"))?
}

#[tauri::command(async)]
pub fn session_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.session_delete(&id))
}

#[tauri::command(async)]
pub fn session_duplicate(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<String> {
    saving(&app, &state, |svc| svc.session_duplicate(&id))
}

#[tauri::command(async)]
pub fn session_move(app: AppHandle, state: State<'_, AppState>, id: String, folder_id: Option<String>) -> Res<()> {
    saving(&app, &state, |svc| svc.session_move(&id, folder_id))
}

/// The star in the tree (personal in a team vault).
#[tauri::command(async)]
pub fn session_set_favorite(app: AppHandle, state: State<'_, AppState>, session_id: String, favorite: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.session_set_favorite(&session_id, favorite))
}

#[tauri::command(async)]
pub fn folder_save(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
    parent_id: Option<String>,
    name: String,
    icon: Option<String>,
    color: Option<String>,
) -> Res<String> {
    saving(&app, &state, |svc| svc.folder_save(id, parent_id, name, icon, color))
}

#[tauri::command(async)]
pub fn folder_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.folder_delete(&id))
}

#[tauri::command(async)]
pub fn reveal_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<String> {
    Ok(state.svc().reveal_secret(&id, field)?.expose().to_string())
}

#[tauri::command(async)]
pub fn session_set_font_size(app: AppHandle, state: State<'_, AppState>, id: String, size: u16) -> Res<()> {
    saving(&app, &state, |svc| svc.session_set_font_size(&id, size))
}

/// "Open in new window": a window of its own for one tab (e.g. on a second monitor). It
/// loads the same UI, asks for its tab with `window_tab_spec` and connects by itself.
#[tauri::command]
pub async fn open_tab_window(app: AppHandle, state: State<'_, AppState>, spec: TabWindowSpec) -> Res<()> {
    // The update-test build says so in every window title (the Mac strip shows it).
    let suffix = if cfg!(feature = "update-test") { " – TEST-BUILD" } else { "" };
    let title = format!("{} – RAK{suffix}", spec.title);
    let label = state.remember_tab_window(spec);
    let mut builder = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::default())
        .title(title)
        .inner_size(1100.0, 750.0)
        .min_inner_size(500.0, 350.0)
        .theme(crate::settings::window_theme(state.svc().settings_get().appearance))
        // Like in the main window.
        .on_download(|_, _| false)
        .on_navigation(crate::platform::own_page);
    if let Some(dir) = state.webview_dir.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        builder = builder.data_directory(dir);
    }
    #[cfg(windows)]
    if let Some(args) = crate::e2e::browser_args() {
        builder = builder.additional_browser_args(&args);
    }
    // macOS: overlay title bar, the traffic lights stay at their default place.
    #[cfg(target_os = "macos")]
    let builder = builder.title_bar_style(tauri::TitleBarStyle::Overlay).hidden_title(true);
    if builder.build().and_then(|w| crate::platform::refuse_web_dialogs(&w)).is_err() {
        state.forget_tab_window(&label);
        return Err(CommandError::new("window.open_failed"));
    }
    Ok(())
}

/// In a tab window: which tab it shows (`None` in the main window).
#[tauri::command(async)]
pub fn window_tab_spec(window: tauri::Window, state: State<'_, AppState>) -> Option<TabWindowSpec> {
    state.tab_window_spec(window.label())
}

#[tauri::command(async)]
pub fn session_ack_insecure(app: AppHandle, state: State<'_, AppState>, id: String, shown: AddressDto) -> Res<()> {
    saving(&app, &state, |svc| svc.session_ack_insecure(&id, &shown))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_is_read_as_text_up_to_a_limit() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("id_ed25519");
        let code = |r: Res<String>| r.unwrap_err().code;
        assert_eq!(code(read_key_file(&file)), "files.local_io", "not there");
        let key = include_str!("../../tests/support/id_ed25519");
        let marked = format!("\u{feff}{key}");
        let utf16 = |to_bytes: fn(u16) -> [u8; 2]| marked.encode_utf16().flat_map(to_bytes).collect::<Vec<u8>>();
        let forms = [key.into(), marked.clone().into_bytes(), utf16(u16::to_le_bytes), utf16(u16::to_be_bytes)];
        for (i, bytes) in forms.into_iter().enumerate() {
            std::fs::write(&file, bytes).unwrap();
            assert_eq!(read_key_file(&file).unwrap(), key, "{i}");
        }
        std::fs::write(&file, b"-----BEGIN \xe4").unwrap();
        assert_eq!(read_key_file(&file).unwrap(), "-----BEGIN \u{fffd}");
        std::fs::write(&file, vec![b'a'; KEY_FILE_MAX as usize]).unwrap();
        assert_eq!(read_key_file(&file).unwrap().len() as u64, KEY_FILE_MAX);
        std::fs::write(&file, vec![b'a'; KEY_FILE_MAX as usize + 1]).unwrap();
        assert_eq!(code(read_key_file(&file)), "input.invalid");
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_in_place_of_a_key_file_is_refused_at_once() {
        use crate::service::test_support::{at_once, pipe};
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("id_ed25519");
        pipe(&file);
        assert_eq!(at_once(move || read_key_file(&file)).unwrap_err().code, "files.local_io");
    }
}
