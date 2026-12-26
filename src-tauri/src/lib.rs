// Production code handles errors; tests may unwrap. An `expect` carries the reason it cannot fail.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

// A test build trusts the public, worthless test keys. Only debug builds may have them,
// so a release build can never include them, not even through RUSTFLAGS
// `--cfg feature="update-test"`. Test it with `cargo test` (debug), not `--release`.
#[cfg(all(feature = "update-test", not(debug_assertions)))]
compile_error!("update-test builds must be debug builds; release builds never include the test keys");

pub mod app_menu;
pub mod audit_cmd;
pub mod autolock;
pub mod biometric;
pub mod clipboard;
pub mod commands;
pub mod desktop;
pub mod dto;
pub mod e2e;
pub mod files;
pub mod flow;
#[cfg(feature = "fuzzing")]
pub mod fuzz;
pub mod hostkeys;
pub mod import;
pub mod instance;
pub mod links;
pub mod mac_menu;
pub mod ping;
pub mod platform;
pub mod prompts;
pub mod rdp;
pub mod serial;
pub mod service;
pub mod sessions_xml;
pub mod settings;
pub mod ssh;
pub mod tcp;
pub mod telnet;
pub mod terminal_log;
pub mod text;
pub mod update;
pub mod vault_watch;
pub mod vnc;

use std::path::PathBuf;

use commands::AppState;
use serde::Serialize;
use service::VaultService;
use settings::AppPaths;
use tauri::{DragDropEvent, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, Window, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DropDto {
    drop_id: u64,
    /// Logical (CSS) pixels relative to the window's content.
    x: f64,
    y: f64,
    count: usize,
}

#[derive(Clone, Serialize)]
struct PointDto {
    x: f64,
    y: f64,
}

/// Files dragged in from the OS: the paths stay in the core (`DropStore`), the UI gets
/// an id plus the drop position and decides which file tab (if any) it belongs to. Only the
/// window under the pointer hears of it: `emit` would reach every window, and a file tab of
/// another window at the same position would take the files for its own server.
fn on_drag_drop(window: &Window, e: &DragDropEvent) {
    let scale = window.scale_factor().unwrap_or(1.0);
    let label = window.label();
    match e {
        DragDropEvent::Drop { paths, position } => {
            if paths.is_empty() {
                return;
            }
            let drop_id = window.state::<AppState>().drops.put(label, paths.clone());
            let dto = DropDto { drop_id, x: position.x / scale, y: position.y / scale, count: paths.len() };
            let _ = window.emit_to(label, "files-dropped", dto);
        }
        DragDropEvent::Enter { position, .. } | DragDropEvent::Over { position } => {
            let _ = window.emit_to(label, "files-drag-over", PointDto { x: position.x / scale, y: position.y / scale });
        }
        DragDropEvent::Leave => {
            let _ = window.emit_to(label, "files-drag-leave", ());
        }
        _ => {}
    }
}

/// Diagnostics on request only: with `RM_RDP_LOG=<file>` the RDP clipboard flow and RDP
/// errors are appended to that file. Never content, never credentials; off by default.
fn init_diagnostic_log() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let Some(path) = std::env::var_os("RM_RDP_LOG") else { return };
    let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(path) else { return };
    let filter = tracing_subscriber::filter::Targets::new()
        .with_target("remote_manager_lib::rdp", tracing::Level::DEBUG)
        .with_target("ironrdp_cliprdr", tracing::Level::DEBUG)
        .with_target("ironrdp_session", tracing::Level::WARN);
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_writer(std::sync::Mutex::new(file)).with_ansi(false))
        .with(filter)
        .try_init();
}

/// Environment variables that would weaken the app. rustls (used by IronRDP) writes all
/// TLS session keys to the file named in `SSLKEYLOGFILE`, which admins often set for
/// Wireshark: RDP traffic must not become readable that way.
fn scrub_environment() {
    // Called first in `run()`, before any other thread exists (edition 2021: safe).
    std::env::remove_var("SSLKEYLOGFILE");
    let vars: Vec<(String, String)> =
        std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect();
    let roots = platform::protected_roots();
    // Debug builds under the end-to-end test only: WebDriver reaches WebView2 through them.
    if !e2e::active() {
        for name in webview2_vars_to_remove(&vars, &roots) {
            std::env::remove_var(name);
        }
    }
    for name in loader_vars_to_remove(&vars) {
        std::env::remove_var(name);
    }
    for name in webkit_vars_to_remove(&vars) {
        std::env::remove_var(name);
    }
}

/// WebKitGTK variables (Linux) that would open the web page holding the unlocked vault to
/// other programs or turn its process sandbox off: the remote Web Inspector on a TCP port
/// (`WEBKIT_INSPECTOR_SERVER`, `WEBKIT_INSPECTOR_HTTP_SERVER`; developers often set these
/// for another app) and `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`. Returns the names to
/// remove; harmless elsewhere, where nothing reads them.
pub fn webkit_vars_to_remove(vars: &[(String, String)]) -> Vec<String> {
    const NAMES: [&str; 3] = ["WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER", "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS"];
    vars.iter().filter(|(name, _)| NAMES.contains(&name.as_str())).map(|(name, _)| name.clone()).collect()
}

/// macOS loader variables. `DYLD_*` names libraries the dynamic loader injects; the
/// Hardened Runtime of the signed app makes dyld ignore them for RAK itself, but they
/// would still reach any process RAK starts. `__XPC_*` variables are handed (without the
/// prefix) to XPC services such as WebKit's helper processes. Returns the names to remove;
/// harmless elsewhere, where nothing reads them.
pub fn loader_vars_to_remove(vars: &[(String, String)]) -> Vec<String> {
    vars.iter().filter(|(name, _)| name.starts_with("DYLD_") || name.starts_with("__XPC_")).map(|(name, _)| name.clone()).collect()
}

fn path_parts(p: &str) -> Vec<String> {
    p.split(['\\', '/']).filter(|c| !c.is_empty()).map(str::to_lowercase).collect()
}

/// `WEBVIEW2_*` variables (any case) let a user-level setting redirect or reconfigure the
/// WebView2 runtime that renders the vault. Returns the names to remove. A Fixed Version
/// runtime (`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`) stays when its folder lies below an
/// admin-protected root; paths are compared by components, ignoring case.
pub fn webview2_vars_to_remove(vars: &[(String, String)], protected_roots: &[PathBuf]) -> Vec<String> {
    let roots: Vec<Vec<String>> =
        protected_roots.iter().map(|r| path_parts(&r.to_string_lossy())).filter(|r| !r.is_empty()).collect();
    vars.iter()
        .filter(|(name, value)| {
            let upper = name.to_uppercase();
            if !upper.starts_with("WEBVIEW2_") {
                return false;
            }
            if upper == "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER" {
                let parts = path_parts(value);
                if parts.iter().any(|c| c == ".." || c == ".") {
                    return true;
                }
                let protected = roots.iter().any(|r| parts.len() > r.len() && parts[..r.len()] == r[..]);
                return !protected;
            }
            true
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// The main window's title. A test build (`update-test`: local update server, test keys)
/// says so, so it is never mistaken for a release; the About dialog shows this title too.
pub fn window_title() -> String {
    const NAME: &str = "RAK – Remote Army Knife";
    if cfg!(feature = "update-test") {
        format!("{NAME} – TEST-BUILD (Updates)")
    } else {
        NAME.to_string()
    }
}

pub fn run() {
    scrub_environment();
    platform::require_webview2();
    init_diagnostic_log();
    let paths = AppPaths::from_environment();
    let state = AppState::new(VaultService::new(paths.data_dir.clone(), None));
    *state.log_dir.lock().unwrap_or_else(|e| e.into_inner()) = paths.log_dir.clone();
    *state.webview_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(paths.webview_dir.clone());
    state.portable.store(paths.portable, std::sync::atomic::Ordering::Relaxed);

    let builder = tauri::Builder::default();
    // First, so a second start hands over before anything else of this app runs. Not on
    // macOS: there the plugin trusts any socket at a fixed path in `/tmp` and exits, so
    // another account could keep RAK from starting. LaunchServices brings the open app to
    // the front, and `rak.lock` (below) stops every other second start with a message.
    #[cfg(not(target_os = "macos"))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| instance::focus_main(app)));
    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(state)
        .manage(biometric::Biometric::platform())
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::vault_create,
            commands::vault_open,
            commands::vault_lock,
            commands::vault_recovery_dismiss,
            commands::settings_reset_acknowledge,
            commands::vault_change_password,
            commands::vault_export,
            commands::vault_save_as_copy,
            commands::vault_reload,
            commands::vault_save,
            commands::vault_conflicts,
            commands::vault_resolve,
            commands::vault_team_upgrade,
            commands::vault_format4_upgrade,
            commands::audit_acknowledge,
            commands::audit_list,
            commands::audit_who,
            commands::audit_export,
            commands::sessions_export,
            commands::sessions_import_preview,
            commands::sessions_import_apply,
            commands::tree_collapsed,
            commands::tree_set_collapsed,
            commands::audit_policy_get,
            commands::audit_policy_set,
            commands::vault_reopen,
            commands::vault_problem_cleared,
            commands::vault_open_accept_older,
            commands::vault_write_back,
            commands::vault_restore_pick,
            commands::vault_restore_confirm,
            commands::vault_restore_cancel,
            commands::vault_forget_mark,
            commands::vault_pick_existing,
            commands::vault_pick_new,
            commands::tree,
            commands::session_get,
            commands::session_save,
            commands::key_file_load,
            commands::session_delete,
            commands::session_duplicate,
            commands::session_move,
            commands::folder_save,
            commands::folder_delete,
            commands::reveal_secret,
            commands::copy_secret,
            commands::clipboard_read_text,
            commands::open_tab_window,
            commands::window_tab_spec,
            commands::session_set_font_size,
            commands::session_set_favorite,
            commands::terminal_log_start,
            commands::terminal_log_write,
            commands::terminal_log_stop,
            commands::credentials_list,
            commands::credential_save,
            commands::credential_delete,
            commands::credential_reveal,
            commands::credential_copy,
            commands::credential_merge_candidates,
            commands::credential_merge,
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
            commands::files_connect,
            commands::files_list,
            commands::files_mkdir,
            commands::files_rename,
            commands::files_delete,
            commands::files_upload_pick,
            commands::files_upload_drop,
            commands::files_download,
            commands::files_cancel,
            commands::files_close,
            commands::telnet_connect,
            commands::telnet_input,
            commands::telnet_resize,
            commands::telnet_ack,
            commands::telnet_close,
            commands::telnet_send_password,
            commands::serial_list_ports,
            commands::serial_get_port,
            commands::serial_set_port,
            commands::serial_connect,
            commands::serial_input,
            commands::serial_ack,
            commands::serial_close,
            commands::serial_send_break,
            commands::serial_send_password,
            commands::rdp_connect,
            commands::rdp_input,
            commands::rdp_ack,
            commands::rdp_resize,
            commands::rdp_clipboard_poll,
            commands::rdp_close,
            commands::vnc_connect,
            commands::vnc_input,
            commands::vnc_ack,
            commands::vnc_clipboard_poll,
            commands::vnc_close,
            commands::ping_start,
            commands::ping_pause,
            commands::ping_stop,
            commands::session_ack_insecure,
            commands::session_confirm_target,
            commands::session_trust_key,
            commands::app_menu_set,
            commands::update_check,
            commands::update_install,
            commands::update_cancel,
            commands::update_open_page,
            commands::link_open,
            commands::build_info,
            commands::biometric_status,
            commands::biometric_enable,
            commands::biometric_disable,
            commands::biometric_unlock,
        ])
        .setup(move |app| {
            platform::create_private_dir_all(&paths.data_dir)?;
            // The hard guarantee for one RAK per data folder (the plugin only covers one session).
            match instance::acquire(&paths.data_dir) {
                instance::LockOutcome::Acquired(f) => {
                    *app.state::<AppState>().instance_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
                }
                instance::LockOutcome::Busy => {
                    let handle = app.handle().clone();
                    app.dialog()
                        .message(instance::already_running_text(&paths.data_dir, platform::Os::current()))
                        .title("RAK")
                        .kind(MessageDialogKind::Error)
                        .buttons(MessageDialogButtons::Ok)
                        .show(move |_| handle.exit(0));
                    // No window, no autolock, vault watch or update check.
                    return Ok(());
                }
                instance::LockOutcome::Unavailable(e) => {
                    tracing::warn!(target: "remote_manager_lib::instance", "no instance lock: {e}");
                }
            }
            // The native drag & drop handler stays on: dropped files reach the core with
            // their paths (see `on_window_event`). The UI uses pointer events for its own
            // drag & drop, because this handler disables HTML5 drag & drop on Windows.
            let appearance = app.state::<AppState>().svc().settings_get().appearance;
            let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title(window_title())
                .theme(settings::window_theme(appearance))
                .inner_size(1280.0, 800.0)
                .min_inner_size(800.0, 500.0)
                // Keeps the WebView2 cache next to the exe in portable mode.
                .data_directory(paths.webview_dir.clone())
                // The page needs neither: files are saved by the core, links open through it.
                .on_download(|_, _| false)
                .on_navigation(platform::own_page);
            #[cfg(windows)]
            let builder = match e2e::browser_args() {
                Some(args) => builder.additional_browser_args(&args),
                None => builder,
            };
            // macOS: the traffic lights sit over the UI's own 52 px toolbar.
            #[cfg(target_os = "macos")]
            let builder = builder
                .title_bar_style(tauri::TitleBarStyle::Overlay)
                .hidden_title(true)
                .traffic_light_position(tauri::LogicalPosition::new(16.0, 26.0));
            builder.build().and_then(|w| platform::refuse_web_dialogs(&w))?;
            #[cfg(target_os = "macos")]
            {
                let lang = app.state::<AppState>().svc().settings_get().language.unwrap_or_else(|| "en".into());
                app.set_menu(mac_menu::build(app, &lang)?)?;
            }
            autolock::spawn(app.handle().clone());
            vault_watch::spawn(app.handle().clone());
            // In the background, about 10 s after the start; never delays the window.
            update::spawn_start_check(app.handle().clone());
            Ok(())
        })
        .on_menu_event(|app, event| {
            // Every click goes to the UI, which ignores ids it has no handler for (the
            // predefined items have ids we cannot know up front).
            let _ = app.emit_to("main", "app-menu", serde_json::json!({ "id": event.id().as_ref() }));
        })
        .on_window_event(|window, event| window.state::<AppState>().note_window_event(window.label(), event))
        .on_window_event(|window, event| match event {
            WindowEvent::DragDrop(e) => on_drag_drop(window, e),
            WindowEvent::Destroyed => {
                let (app, label) = (window.app_handle().clone(), window.label().to_string());
                // The main window is the app: closing it closes the tab windows too.
                if label == "main" {
                    app.exit(0);
                } else {
                    // Not on this thread, which all windows need: a recording may be on a slow share.
                    tauri::async_runtime::spawn_blocking(move || app.state::<AppState>().close_window(&label));
                }
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("building the Tauri app; RAK cannot start without it");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            // Close sessions, wipe keys, remove our lock file and any copied secret.
            handle.state::<AppState>().ssh.close_all();
            handle.state::<AppState>().files.close_all();
            handle.state::<AppState>().telnet.close_all();
            handle.state::<AppState>().serial.close_all();
            handle.state::<AppState>().rdp.close_all();
            handle.state::<AppState>().vnc.close_all();
            handle.state::<AppState>().pings.stop_all();
            handle.state::<AppState>().logs.stop_all("program exit", platform::local_time());
            handle.state::<AppState>().svc().vault_lock();
            clipboard::clear_pending_before_exit();
            #[cfg(target_os = "linux")]
            desktop::clipboard::hand_over();
        }
    });
}

#[cfg(test)]
mod capability_tests {
    #[test]
    fn capabilities_grant_the_page_no_opener_permission() {
        let caps = include_str!("../capabilities/default.json");
        assert!(!caps.contains("opener:"), "the page opens nothing itself (plan 16)");
        assert!(caps.contains("allow-link-open"));
    }
}

#[cfg(test)]
mod command_list_tests {
    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    /// build.rs COMMANDS, the handlers in `generate_handler!` and the `allow-*`
    /// permissions in the capability must name exactly the same commands.
    #[test]
    fn every_registered_command_is_allowed() {
        let build = include_str!("../build.rs");
        let start = build.find("const COMMANDS").unwrap();
        let end = start + build[start..].find("];").unwrap();
        let declared = sorted(build[start..end].split('"').skip(1).step_by(2).map(String::from).collect());
        let registered = sorted(
            include_str!("lib.rs")
                .lines()
                .filter_map(|l| l.trim().strip_prefix("commands::"))
                .map(|s| s.trim_end_matches(',').to_string())
                .collect(),
        );
        let allowed = sorted(
            include_str!("../capabilities/default.json")
                .split('"')
                .filter_map(|s| s.strip_prefix("allow-"))
                .map(|s| s.replace('-', "_"))
                .collect(),
        );
        assert_eq!(declared, registered, "build.rs vs generate_handler!");
        assert_eq!(declared, allowed, "build.rs vs capabilities/default.json");
        assert!(declared.iter().any(|c| c == "files_connect"));
    }
}

#[cfg(test)]
mod environment_tests {
    #[test]
    fn tls_key_log_variable_is_removed() {
        std::env::set_var("SSLKEYLOGFILE", "keys.log");
        super::scrub_environment();
        assert!(std::env::var_os("SSLKEYLOGFILE").is_none());
    }

    use std::path::PathBuf;

    fn v(k: &str, val: &str) -> (String, String) {
        (k.to_string(), val.to_string())
    }

    #[test]
    fn webview2_variables_are_removed() {
        let vars = vec![
            v("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--x"),
            v("webview2_user_data_folder", "C:\\d"),
            v("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "1"),
            v("PATH", "C:\\bin"),
        ];
        let mut out = super::webview2_vars_to_remove(&vars, &[]);
        out.sort();
        assert_eq!(
            out,
            vec![
                "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS".to_string(),
                "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE".to_string(),
                "webview2_user_data_folder".to_string(),
            ]
        );
    }

    #[test]
    fn parent_components_are_never_protected() {
        let roots = vec![PathBuf::from("C:\\Program Files")];
        for p in ["C:\\Program Files\\..\\Users\\x\\wv2", "C:\\Program Files\\.\\..\\Users\\x"] {
            let vars = vec![v("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", p)];
            assert_eq!(super::webview2_vars_to_remove(&vars, &roots).len(), 1, "{p}");
        }
    }

    #[test]
    fn fixed_runtime_under_program_files_is_kept() {
        let roots = vec![PathBuf::from("C:\\Program Files")];
        let kept = vec![v("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "C:\\Program Files\\WV2")];
        assert!(super::webview2_vars_to_remove(&kept, &roots).is_empty());
        let lower = vec![v("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "c:\\program files\\WV2")];
        assert!(super::webview2_vars_to_remove(&lower, &roots).is_empty());
        let user = vec![v("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "C:\\Users\\x\\wv2")];
        assert_eq!(super::webview2_vars_to_remove(&user, &roots).len(), 1);
        let prefix = vec![v("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "C:\\Program FilesX\\wv2")];
        assert_eq!(super::webview2_vars_to_remove(&prefix, &roots).len(), 1);
    }

    #[test]
    fn loader_variables_are_removed() {
        let vars = vec![
            v("DYLD_INSERT_LIBRARIES", "/tmp/x.dylib"),
            v("DYLD_LIBRARY_PATH", "/tmp"),
            v("DYLD_FRAMEWORK_PATH", "/tmp"),
            v("__XPC_DYLD_INSERT_LIBRARIES", "/tmp/x.dylib"),
            v("__XPC_SSLKEYLOGFILE", "/tmp/keys.log"),
            v("PATH", "/usr/bin"),
            v("HOME", "/Users/x"),
            v("MY_DYLD_NOTE", "1"),
        ];
        let mut out = super::loader_vars_to_remove(&vars);
        out.sort();
        assert_eq!(
            out,
            vec![
                "DYLD_FRAMEWORK_PATH".to_string(),
                "DYLD_INSERT_LIBRARIES".to_string(),
                "DYLD_LIBRARY_PATH".to_string(),
                "__XPC_DYLD_INSERT_LIBRARIES".to_string(),
                "__XPC_SSLKEYLOGFILE".to_string(),
            ]
        );
    }

    #[test]
    fn webkit_inspector_and_sandbox_variables_are_removed() {
        let vars = vec![
            v("WEBKIT_INSPECTOR_SERVER", "0.0.0.0:9222"),
            v("WEBKIT_INSPECTOR_HTTP_SERVER", "127.0.0.1:9223"),
            v("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1"),
            v("WEBKIT_DISABLE_DMABUF_RENDERER", "1"),
            v("PATH", "/usr/bin"),
        ];
        let mut out = super::webkit_vars_to_remove(&vars);
        out.sort();
        assert_eq!(
            out,
            vec![
                "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS".to_string(),
                "WEBKIT_INSPECTOR_HTTP_SERVER".to_string(),
                "WEBKIT_INSPECTOR_SERVER".to_string(),
            ]
        );
    }

    #[test]
    fn scrub_removes_loader_variables() {
        std::env::set_var("DYLD_INSERT_LIBRARIES", "/tmp/x.dylib");
        std::env::set_var("__XPC_DYLD_LIBRARY_PATH", "/tmp");
        super::scrub_environment();
        assert!(std::env::var_os("DYLD_INSERT_LIBRARIES").is_none());
        assert!(std::env::var_os("__XPC_DYLD_LIBRARY_PATH").is_none());
    }
}

#[cfg(test)]
mod title_tests {
    #[test]
    fn title_names_the_app() {
        assert!(super::window_title().starts_with("RAK – Remote Army Knife"));
    }

    #[cfg(feature = "update-test")]
    #[test]
    fn test_build_title_has_marker() {
        assert_eq!(super::window_title(), "RAK – Remote Army Knife – TEST-BUILD (Updates)");
    }

    #[cfg(not(feature = "update-test"))]
    #[test]
    fn release_title_has_no_marker() {
        assert_eq!(super::window_title(), "RAK – Remote Army Knife");
    }
}
