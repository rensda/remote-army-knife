pub mod settings;

use settings::AppPaths;
use tauri::{WebviewUrl, WebviewWindowBuilder};

pub fn run() {
    let paths = AppPaths::from_environment();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            std::fs::create_dir_all(&paths.data_dir)?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("RemoteManager")
                .inner_size(1280.0, 800.0)
                .min_inner_size(800.0, 500.0)
                // Keeps the WebView2 cache next to the exe in portable mode.
                .data_directory(paths.webview_dir.clone())
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running RemoteManager");
}
