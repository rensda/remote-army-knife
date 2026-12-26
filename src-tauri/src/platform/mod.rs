//! Everything operating-system specific lives below this module.

use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformEvent {
    /// The user locked the OS session (Win+L, screen lock).
    SessionLocked,
    /// The machine is about to sleep or hibernate.
    Suspending,
}

/// The operating system family the app runs on; paths and shortcuts branch on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    MacOs,
    Linux,
    Other,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(target_os = "linux") {
            Os::Linux
        } else {
            Os::Other
        }
    }
}

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod webview2;
#[cfg(windows)]
mod windows;

/// The user's documents folder (Windows: Known Folder "Documents"; Linux: the XDG user
/// directory, which may be localized such as `~/Dokumente`).
pub fn documents_dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    return windows::documents_dir();
    #[cfg(target_os = "linux")]
    return linux::documents_dir();
    #[cfg(not(any(windows, target_os = "linux")))]
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Documents"))
}

/// Create a folder of RAK's own (data, recordings) and its missing parents. Linux: mode 0700,
/// so other accounts cannot read it (Windows and macOS keep these under the user's own
/// protected profile folders).
pub fn create_private_dir_all(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::create_private_dir_all(path);
    #[cfg(not(target_os = "linux"))]
    std::fs::create_dir_all(path)
}

/// A folder can pass an access list on to a new file, which counts beside its mode.
#[cfg(target_os = "macos")]
pub use macos::clear_access_list;

/// Roots only an administrator can write to (Windows: Known Folders Program Files and
/// Program Files (x86); never read from environment variables).
pub fn protected_roots() -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    return windows::protected_roots();
    #[cfg(not(windows))]
    Vec::new()
}

/// The logged-in user (Windows: `USERNAME`; macOS and Linux: `USER`, else the account
/// database). `None` if unknown.
pub fn user_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    return macos::user_name_from(std::env::var("USER").ok());
    #[cfg(target_os = "linux")]
    return linux::user_name_from(std::env::var("USER").ok());
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    non_empty(std::env::var("USERNAME").ok())
}

/// This computer's name as people know it (Windows: `COMPUTERNAME`; macOS: the computer
/// name from the Sharing settings, else the host name without domain; Linux: the host name
/// without domain). `None` if unknown.
pub fn computer_name() -> Option<String> {
    #[cfg(target_os = "macos")]
    return macos::computer_name();
    #[cfg(target_os = "linux")]
    return linux::computer_name();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    non_empty(std::env::var("COMPUTERNAME").ok())
}

/// Is a process with this ID running on this computer? Where it cannot be told, `true`:
/// the caller then treats the process as alive.
pub fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    return windows::process_alive(pid);
    #[cfg(target_os = "macos")]
    return macos::process_alive(pid);
    #[cfg(target_os = "linux")]
    return linux::process_alive(pid);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        true
    }
}

/// `s` trimmed, if anything is left.
pub(crate) fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Local wall-clock time.
pub fn local_time() -> crate::terminal_log::LocalTime {
    #[cfg(windows)]
    return windows::local_time();
    #[cfg(target_os = "macos")]
    return macos::local_time();
    #[cfg(target_os = "linux")]
    return linux::local_time();
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    crate::terminal_log::LocalTime { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 }
}

/// The OS display language as a UI language (`en`, `de`, `fr`, `es`, `it`), as the UI
/// derives it from the WebView's language when no language is saved. Windows: the user's
/// display language; Linux: the locale variables (`LANGUAGE`, `LC_ALL`, `LC_MESSAGES`,
/// `LANG`); elsewhere `en` (the macOS menu does the same).
pub fn os_language() -> &'static str {
    #[cfg(windows)]
    return lang_for_langid(windows::ui_langid());
    #[cfg(target_os = "linux")]
    return linux::os_language();
    #[cfg(not(any(windows, target_os = "linux")))]
    "en"
}

/// Windows LANGID → UI language; unknown languages are English.
pub fn lang_for_langid(id: u16) -> &'static str {
    match id & 0x3FF {
        0x07 => "de",
        0x0C => "fr",
        0x0A => "es",
        0x10 => "it",
        _ => "en",
    }
}

/// Show a clear message and quit when the WebView2 Runtime is missing (Windows only).
pub fn require_webview2() {
    #[cfg(windows)]
    windows::require_webview2();
}

/// Report OS session lock and suspend events on `tx`. No-op where unsupported. Linux: from
/// systemd-logind; call it from inside Tauri's setup (it runs on Tauri's async runtime).
pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    #[cfg(windows)]
    windows::spawn_session_watcher(tx);
    #[cfg(target_os = "macos")]
    macos::spawn_session_watcher(tx);
    #[cfg(target_os = "linux")]
    linux::spawn_session_watcher(tx);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    drop(tx);
}

/// Whether `window` has the keyboard focus, so another program does not. `false` if unknown.
pub fn window_focused(window: &tauri::Window) -> bool {
    // Tauri's `is_focused` asks for the Win32 focus of the window itself, but that is with the
    // WebView2 child inside it: it would be false while the user works in the window.
    #[cfg(windows)]
    return window.hwnd().is_ok_and(|h| windows::is_foreground(h.0));
    #[cfg(not(windows))]
    window.is_focused().unwrap_or(false)
}

/// Called on the main thread: run `f` there once it has built and drawn everything that waits for
/// it. Linux only, where GTK does that last; elsewhere at once.
pub fn when_idle(f: impl FnOnce() + Send + 'static) {
    #[cfg(target_os = "linux")]
    linux::when_idle(f);
    #[cfg(not(target_os = "linux"))]
    f();
}

/// Keep the web engine of `window` from opening the dialogs that [`uncover_questions`] cannot deal
/// with. Linux only: elsewhere wry gives RAK no say in it.
pub fn refuse_web_dialogs(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::refuse_web_dialogs(window);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = window;
        Ok(())
    }
}

/// Whether a window of RAK may load `url`: only RAK's own page. That one never leads anywhere else,
/// but a script in it could, and take along what it knows in the address, past the CSP. Tauri does not
/// ask about an address that its own parser refuses, and the web engines load some of those.
pub fn own_page(url: &tauri::Url) -> bool {
    is_own_page(url, Os::current(), tauri::is_dev())
}

/// `dev`: the page comes from the dev server (`devUrl` in tauri.conf.json), not from the program.
fn is_own_page(url: &tauri::Url, os: Os, dev: bool) -> bool {
    let own = match os {
        _ if dev => ("http", Some("localhost"), Some(1420)),
        // WebView2 knows no schemes of an app.
        Os::Windows => ("http", Some("tauri.localhost"), None),
        _ => ("tauri", Some("localhost"), None),
    };
    (url.scheme(), url.host_str(), url.port()) == own
}

/// Called on the main thread again and again while a native question is open: hide every window that
/// lies over one and is not RAK's own. The web engine has many, and a script in the page can open most
/// of them, some with any text it likes. From the first call on, `uncovered` runs each time such a
/// window has gone, whoever closed it, and when a question closes that was still covered, before its
/// answer is known. Linux only: elsewhere RAK does not know of these windows.
pub fn uncover_questions(uncovered: fn()) {
    #[cfg(target_os = "linux")]
    linux::uncover_questions(uncovered);
    #[cfg(not(target_os = "linux"))]
    let _ = uncovered;
}

/// The keyboard layout of this process as a KLID number (e.g. 0x0407 for German), sent to
/// RDP servers so the remote side interprets the physical keys like the local keyboard.
/// 0 where unknown (the server then uses its own default).
pub fn keyboard_layout() -> u32 {
    #[cfg(windows)]
    return windows::keyboard_layout_name().and_then(|s| parse_klid(&s)).unwrap_or(0);
    #[cfg(target_os = "macos")]
    return macos::current_input_source_id().map(|s| klid_for_input_source(&s)).unwrap_or(0);
    #[cfg(target_os = "linux")]
    return linux::current_layout().map(|l| klid_for_xkb(&l.layout, &l.variant)).unwrap_or(0);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    0
}

/// XKB layout and variant (Linux, e.g. `de` + `nodeadkeys`) → Windows KLID, for the same
/// languages as [`klid_for_input_source`]. Variants that only change dead keys map to their
/// base language; layouts that move the letters (Dvorak, Colemak, BÉPO, Neo) and all others
/// give 0 (the server's default).
pub fn klid_for_xkb(layout: &str, variant: &str) -> u32 {
    let variant = variant.trim().to_ascii_lowercase();
    if ["dvorak", "colemak", "bepo", "neo", "workman"].iter().any(|v| variant.contains(v)) {
        return 0;
    }
    match (layout.trim().to_ascii_lowercase().as_str(), variant.as_str()) {
        ("ch", v) if v.starts_with("fr") => 0x100C,
        ("de", _) => 0x0407,
        ("ch", _) => 0x0807,
        ("at", _) => 0x0C07,
        ("us", _) => 0x0409,
        ("gb", _) => 0x0809,
        ("fr", _) => 0x040C,
        ("es", _) => 0x040A,
        ("it", _) => 0x0410,
        _ => 0,
    }
}

/// KLID string (8 hex digits, e.g. "00000407") → number.
pub fn parse_klid(s: &str) -> Option<u32> {
    let s = s.trim_end_matches('\0').trim();
    if s.is_empty() {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

/// macOS input source id (e.g. "com.apple.keylayout.German") → Windows KLID. Variants such as
/// `German-DIN-2137` or `Spanish-ISO` map to their base language; layouts without a
/// counterpart (Dvorak, other scripts, input methods) give 0 (the server's default).
pub fn klid_for_input_source(id: &str) -> u32 {
    let Some(name) = id.strip_prefix("com.apple.keylayout.") else {
        return 0;
    };
    match name {
        "German" | "German-DIN-2137" => 0x0407,
        "SwissGerman" => 0x0807,
        "Austrian" => 0x0C07,
        "US" | "ABC" | "USInternational-PC" => 0x0409,
        "British" | "British-PC" => 0x0809,
        "French" | "French-PC" => 0x040C,
        "SwissFrench" => 0x100C,
        "Spanish" | "Spanish-ISO" => 0x040A,
        "Italian" | "Italian-Pro" => 0x0410,
        _ => 0,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg(test)]
mod local_time_tests {
    use super::*;

    #[test]
    fn local_time_is_the_current_wall_clock() {
        let t = local_time();
        assert!(t.year >= 2026, "year was {}", t.year);
        assert!((1..=12).contains(&t.month), "month was {}", t.month);
        assert!((1..=31).contains(&t.day), "day was {}", t.day);
        assert!(t.hour < 24, "hour was {}", t.hour);
        assert!(t.minute < 60, "minute was {}", t.minute);
        assert!(t.second < 61, "second was {}", t.second);
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn klid_strings_parse_as_hex() {
        assert_eq!(parse_klid("00000407"), Some(0x0407));
        assert_eq!(parse_klid("00010409"), Some(0x0001_0409));
        assert_eq!(parse_klid("0000040C\0"), Some(0x040C));
        assert_eq!(parse_klid("xyz"), None);
        assert_eq!(parse_klid(""), None);
    }

    #[test]
    fn input_sources_map_to_klids() {
        let p = "com.apple.keylayout.";
        let cases: &[(&str, u32)] = &[
            ("German", 0x0407),
            ("SwissGerman", 0x0807),
            ("Austrian", 0x0C07),
            ("US", 0x0409),
            ("ABC", 0x0409),
            ("British", 0x0809),
            ("French", 0x040C),
            ("SwissFrench", 0x100C),
            ("Spanish", 0x040A),
            ("Italian", 0x0410),
            ("Dvorak", 0),
            ("Russian", 0),
        ];
        for (name, klid) in cases {
            assert_eq!(klid_for_input_source(&format!("{p}{name}")), *klid, "{name}");
        }
        assert_eq!(klid_for_input_source(""), 0);
    }

    #[test]
    fn windows_display_language_maps_to_a_ui_language() {
        assert_eq!(lang_for_langid(0x0407), "de");
        assert_eq!(lang_for_langid(0x0C07), "de", "Austrian German");
        assert_eq!(lang_for_langid(0x040C), "fr");
        assert_eq!(lang_for_langid(0x0C0A), "es");
        assert_eq!(lang_for_langid(0x0410), "it");
        assert_eq!(lang_for_langid(0x0409), "en");
        assert_eq!(lang_for_langid(0x0411), "en", "Japanese: not translated");
        assert!(["en", "de", "fr", "es", "it"].contains(&os_language()));
    }

    #[test]
    fn input_source_variants_map_to_the_base_language() {
        let p = "com.apple.keylayout.";
        assert_eq!(klid_for_input_source(&format!("{p}German-DIN-2137")), 0x0407);
        assert_eq!(klid_for_input_source(&format!("{p}Spanish-ISO")), 0x040A);
        assert_eq!(klid_for_input_source(&format!("{p}Italian-Pro")), 0x0410);
        assert_eq!(klid_for_input_source(&format!("{p}French-PC")), 0x040C);
        assert_eq!(klid_for_input_source(&format!("{p}British-PC")), 0x0809);
        assert_eq!(klid_for_input_source(&format!("{p}USInternational-PC")), 0x0409);
    }

    #[test]
    fn xkb_layouts_map_to_klids() {
        let cases: &[(&str, &str, u32)] = &[
            ("de", "", 0x0407),
            ("de", "nodeadkeys", 0x0407),
            ("ch", "", 0x0807),
            ("ch", "de_nodeadkeys", 0x0807),
            ("ch", "fr", 0x100C),
            ("ch", "fr_nodeadkeys", 0x100C),
            ("at", "", 0x0C07),
            ("us", "", 0x0409),
            ("us", "intl", 0x0409),
            ("gb", "extd", 0x0809),
            ("fr", "oss", 0x040C),
            ("es", "", 0x040A),
            ("it", "", 0x0410),
            ("us", "dvorak", 0),
            ("us", "colemak", 0),
            ("fr", "bepo", 0),
            ("de", "neo", 0),
            ("ru", "", 0),
            ("", "", 0),
        ];
        for (layout, variant, klid) in cases {
            assert_eq!(klid_for_xkb(layout, variant), *klid, "{layout}({variant})");
        }
    }

    #[test]
    fn foreign_prefixes_map_to_zero() {
        assert_eq!(klid_for_input_source("com.apple.inputmethod.Kotoeri.RomajiTyping"), 0);
        assert_eq!(klid_for_input_source("German"), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keyboard_layout_does_not_crash_on_macos() {
        // Off the main thread here; the app itself calls it on the main thread.
        let id = macos::current_input_source_id();
        assert!(id.as_deref().is_some_and(|s| !s.is_empty()), "input source id was {id:?}");
        let _ = keyboard_layout();
    }

    #[cfg(windows)]
    #[test]
    fn keyboard_layout_is_known_on_windows() {
        assert_ne!(keyboard_layout(), 0);
    }
}

#[cfg(test)]
mod own_page_tests {
    use super::*;

    #[test]
    fn a_window_loads_only_the_page_of_rak() {
        let own = |url: &str| {
            let url = url.parse().unwrap();
            [(Os::Windows, false), (Os::MacOs, false), (Os::Linux, false), (Os::Linux, true)]
                .map(|(os, dev)| is_own_page(&url, os, dev))
        };
        assert_eq!(own("http://tauri.localhost/"), [true, false, false, false]);
        assert_eq!(own("http://tauri.localhost/index.html?a#b"), [true, false, false, false]);
        assert_eq!(own("tauri://localhost"), [false, true, true, false]);
        assert_eq!(own("tauri://localhost/index.html?a#b"), [false, true, true, false]);
        let config: serde_json::Value = serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
        assert_eq!(own(config["build"]["devUrl"].as_str().unwrap()), [false, false, false, true]);
        for other in [
            "https://evil.example/?secret",
            "http://tauri.localhost.evil.example/",
            "http://tauri.localhost@evil.example/",
            "http://tauri.localhost:8080/",
            "http://localhost/",
            "http://127.0.0.1:1420/",
            "tauri://evil.example/",
            "blob:tauri://localhost/0b5ee7b6-6b0b-4b0e-9b0a-1c9e0f7b7d3c",
            "data:text/html,x",
            "about:blank",
            "file:///etc/passwd",
        ] {
            assert_eq!(own(other), [false; 4], "{other}");
        }
    }
}

#[cfg(test)]
mod process_tests {
    use super::*;

    #[test]
    fn this_process_is_alive() {
        assert!(process_alive(std::process::id()));
    }

    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_finished_child_is_not_alive() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("cmd").args(["/C", "exit"]).spawn()
        } else {
            std::process::Command::new("true").spawn()
        }
        .unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!process_alive(pid));
    }
}
