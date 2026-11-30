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
    Other,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Other
        }
    }
}

#[cfg(windows)]
mod windows;
#[cfg(target_os = "macos")]
mod macos;
pub mod webview2;

/// The user's documents folder (Windows: Known Folder "Documents").
pub fn documents_dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    return windows::documents_dir();
    #[cfg(not(windows))]
    std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Documents"))
}

/// Local wall-clock time.
pub fn local_time() -> crate::terminal_log::LocalTime {
    #[cfg(windows)]
    return windows::local_time();
    #[cfg(target_os = "macos")]
    return macos::local_time();
    #[cfg(not(any(windows, target_os = "macos")))]
    crate::terminal_log::LocalTime { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 }
}

/// Show a clear message and quit when the WebView2 Runtime is missing (Windows only).
pub fn require_webview2() {
    #[cfg(windows)]
    windows::require_webview2();
}

/// Report OS session lock and suspend events on `tx`. No-op where unsupported.
pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    #[cfg(windows)]
    windows::spawn_session_watcher(tx);
    #[cfg(target_os = "macos")]
    macos::spawn_session_watcher(tx);
    #[cfg(not(any(windows, target_os = "macos")))]
    drop(tx);
}

/// The keyboard layout of this process as a KLID number (e.g. 0x0407 for German), sent to
/// RDP servers so the remote side interprets the physical keys like the local keyboard.
/// 0 where unknown (the server then uses its own default).
pub fn keyboard_layout() -> u32 {
    #[cfg(windows)]
    return windows::keyboard_layout_name().and_then(|s| parse_klid(&s)).unwrap_or(0);
    #[cfg(not(windows))]
    0
}

/// KLID string (8 hex digits, e.g. "00000407") → number.
pub fn parse_klid(s: &str) -> Option<u32> {
    let s = s.trim_end_matches('\0').trim();
    if s.is_empty() {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

#[cfg(target_os = "macos")]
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

    #[cfg(windows)]
    #[test]
    fn keyboard_layout_is_known_on_windows() {
        assert_ne!(keyboard_layout(), 0);
    }
}
