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
        .theme(crate::settings::window_theme(state.svc().settings_get().appearance));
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
    if builder.build().is_err() {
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
pub fn session_ack_insecure(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.session_ack_insecure(&id))
}
