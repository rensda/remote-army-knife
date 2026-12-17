//! App settings and the app menu.

use super::*;

#[tauri::command(async)]
pub fn settings_get(state: State<'_, AppState>) -> Settings {
    state.svc().settings_get()
}

#[tauri::command(async)]
pub fn settings_set(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> Res<()> {
    let old = state.svc().settings_get().appearance;
    let new = settings.appearance;
    state.svc().settings_set(settings)?;
    if new != old {
        // Cosmetic: a window that refuses the theme keeps its old title bar.
        for window in app.webview_windows().values() {
            let _ = window.set_theme(crate::settings::window_theme(new));
        }
        let _ = app.emit("appearance-changed", new);
    }
    Ok(())
}

/// Replaces the native macOS menu bar with the model the UI sends. The model is checked
/// first (`input.invalid`, and the current menu stays); building can still fail, which
/// leaves the previous menu too. No-op on other systems.
///
/// Calls are serialised. Callers keep at most one call in flight and send the newest model
/// next, which publishAppMenu (Task 7) does. The core does not reorder.
#[tauri::command(async)]
pub fn app_menu_set(window: tauri::Window, app: AppHandle, model: crate::app_menu::AppMenuModel) -> Res<()> {
    // Only the main window owns the menu bar (tab windows share the capability).
    if !crate::app_menu::menu_caller_allowed(window.label()) {
        return Err(CommandError::invalid());
    }
    crate::app_menu::apply(&model, |m| crate::app_menu::install(&app, m))
}
