pub mod autolock;
pub mod clipboard;
pub mod commands;
pub mod dto;
pub mod files;
pub mod hostkeys;
pub mod platform;
pub mod prompts;
pub mod service;
pub mod settings;
pub mod ssh;

use commands::AppState;
use service::VaultService;
use settings::AppPaths;
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

pub fn run() {
    let paths = AppPaths::from_environment();
    let state = AppState::new(VaultService::new(paths.data_dir.clone(), None));

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::vault_create,
            commands::vault_open,
            commands::vault_lock,
            commands::vault_change_password,
            commands::vault_export,
            commands::vault_save_as_copy,
            commands::vault_reload,
            commands::vault_save,
            commands::tree,
            commands::session_get,
            commands::session_save,
            commands::session_delete,
            commands::session_duplicate,
            commands::session_move,
            commands::folder_save,
            commands::folder_delete,
            commands::reveal_secret,
            commands::copy_secret,
            commands::settings_get,
            commands::settings_set,
            commands::activity_ping,
            commands::autolock_remaining,
            commands::ssh_connect,
            commands::ssh_input,
            commands::ssh_resize,
            commands::ssh_ack,
            commands::ssh_close,
            commands::prompt_answer,
            commands::known_hosts_list,
            commands::known_host_delete,
        ])
        .setup(move |app| {
            std::fs::create_dir_all(&paths.data_dir)?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("RemoteManager")
                .inner_size(1280.0, 800.0)
                .min_inner_size(800.0, 500.0)
                // Keeps the WebView2 cache next to the exe in portable mode.
                .data_directory(paths.webview_dir.clone())
                // Needed for HTML5 drag & drop (session tree) on Windows.
                .disable_drag_drop_handler()
                .build()?;
            autolock::spawn(app.handle().clone());
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building RemoteManager");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            // Close sessions, wipe keys, remove our lock file and any copied secret.
            handle.state::<AppState>().ssh.close_all();
            handle.state::<AppState>().svc().vault_lock();
            clipboard::clear_pending();
        }
    });
}
