//! Only one RAK per data folder: the single-instance plugin (Windows, Linux) brings an open
//! window to the front; the lock file is the hard guarantee (another session, another PC).

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

use tauri::Manager;

/// The lock file in the data folder. It stays after exit; only the lock on it matters.
pub const LOCK_FILE: &str = "rak.lock";

pub enum LockOutcome {
    /// This process holds the lock for as long as the file is open.
    Acquired(File),
    /// Another RAK holds the lock.
    Busy,
    /// The lock could not be tried (folder unusable, file system without locks).
    Unavailable(std::io::Error),
}

pub fn acquire(data_dir: &Path) -> LockOutcome {
    let file = match OpenOptions::new().create(true).write(true).truncate(false).open(data_dir.join(LOCK_FILE)) {
        Ok(f) => f,
        Err(e) => return LockOutcome::Unavailable(e),
    };
    match file.try_lock() {
        Ok(()) => LockOutcome::Acquired(file),
        Err(TryLockError::WouldBlock) => LockOutcome::Busy,
        Err(TryLockError::Error(e)) => LockOutcome::Unavailable(e),
    }
}

/// The native "already running" dialog text: German, then English.
pub fn already_running_text(data_dir: &Path, os: crate::platform::Os) -> String {
    use crate::platform::Os;
    let (de, en) = match os {
        Os::MacOs => ("einem anderen Fenster, einem anderen Benutzerkonto", "another window, another user account"),
        Os::Linux => ("einer anderen Sitzung", "another session"),
        Os::Windows | Os::Other => ("einer anderen Windows-Sitzung", "another Windows session"),
    };
    let path = crate::commands::dialog_text(&data_dir.display().to_string(), usize::MAX);
    format!(
        "RAK läuft bereits mit diesem Datenordner, in {de} oder auf einem anderen Computer. Beenden Sie es dort zuerst.\n{path}\n\nRAK is already running with this data folder, in {en} or on another computer. Quit it there first."
    )
}

/// Brings the main window back: restored if minimized, shown, focused.
pub fn focus_main(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn second_handle_is_busy_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let first = acquire(dir.path());
        assert!(matches!(first, LockOutcome::Acquired(_)));
        assert!(matches!(acquire(dir.path()), LockOutcome::Busy));
        drop(first);
        assert!(matches!(acquire(dir.path()), LockOutcome::Acquired(_)));
        assert!(dir.path().join(LOCK_FILE).is_file(), "the file stays, only the lock matters");
    }

    #[test]
    fn missing_folder_is_unavailable_not_busy() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(acquire(&dir.path().join("nicht-da")), LockOutcome::Unavailable(_)));
    }

    #[test]
    fn already_running_text_names_folder_and_platform() {
        let path = Path::new("C:\\Users\\René\\AppData\\Roaming\\RAK");
        let win = already_running_text(path, crate::platform::Os::Windows);
        assert!(win.contains("C:\\Users\\René\\AppData\\Roaming\\RAK"), "{win}");
        assert!(win.contains("Windows-Sitzung") && win.contains("Windows session"), "{win}");
        let mac = already_running_text(path, crate::platform::Os::MacOs);
        assert!(mac.contains("Benutzerkonto") && mac.contains("user account"), "{mac}");
        // No single-instance plugin there: the other RAK may be in the same account.
        assert!(mac.contains("anderen Fenster") && mac.contains("another window"), "{mac}");
        let linux = already_running_text(Path::new("/home/rene/.config/RAK"), crate::platform::Os::Linux);
        assert!(linux.contains("/home/rene/.config/RAK"), "{linux}");
        assert!(linux.contains("anderen Sitzung") && linux.contains("another session") && !linux.contains("Windows"), "{linux}");
        let hidden = already_running_text(Path::new("C:\\Data\u{202E}RAK"), crate::platform::Os::Windows);
        assert!(!hidden.contains('\u{202E}'), "hidden characters are left out");
    }
}
