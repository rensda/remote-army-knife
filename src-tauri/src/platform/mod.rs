//! Everything operating-system specific lives below this module.

use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformEvent {
    /// The user locked the OS session (Win+L, screen lock).
    SessionLocked,
    /// The machine is about to sleep or hibernate.
    Suspending,
}

#[cfg(windows)]
mod windows;

/// Report OS session lock and suspend events on `tx`. No-op where unsupported.
pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    #[cfg(windows)]
    windows::spawn_session_watcher(tx);
    #[cfg(not(windows))]
    drop(tx);
}
