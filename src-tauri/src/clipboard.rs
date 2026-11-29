//! Copy a secret to the clipboard and clear it again after a while, on lock and on exit.

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const AUTOCLEAR_AFTER: Duration = Duration::from_secs(30);

/// The secret we last put on the clipboard and have not cleared yet.
static PENDING: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Put `text` on the clipboard and clear it after `after`. On Windows the entry is kept
/// out of clipboard history and cloud clipboard sync.
pub fn copy_with_autoclear(text: Zeroizing<String>, after: Duration) -> Result<(), arboard::Error> {
    let mut cb = arboard::Clipboard::new()?;
    set_private(&mut cb, &text)?;
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
    std::thread::spawn(move || {
        std::thread::sleep(after);
        clear_pending();
    });
    Ok(())
}

/// Clear the clipboard if it still holds the secret we copied — never wipe something the
/// user copied in the meantime. Called by the timer, when the vault locks and on exit.
pub fn clear_pending() {
    let Some(secret) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let current = cb.get_text().map(Zeroizing::new);
        if current.as_deref().is_ok_and(|c| c.as_str() == secret.as_str()) {
            let _ = cb.clear();
        }
    }
}

/// Whether `text` is the vault secret we copied and have not cleared yet. Remote desktops
/// must not receive it just because their tab got the focus.
pub fn is_pending_secret(text: &str) -> bool {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).as_deref().is_some_and(|s| s.as_str() == text)
}

#[cfg(test)]
pub(crate) fn set_pending_for_test(text: Option<&str>) {
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = text.map(|t| Zeroizing::new(t.to_string()));
}

#[cfg(windows)]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    // Excludes from both the Win+V history and cloud clipboard sync.
    cb.set().exclude_from_monitoring().text(text)
}

#[cfg(not(windows))]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    cb.set_text(text)
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    #[test]
    fn pending_secret_is_recognised_only_while_pending() {
        set_pending_for_test(Some("Tresor-Geheimnis"));
        assert!(is_pending_secret("Tresor-Geheimnis"));
        assert!(!is_pending_secret("etwas anderes"));
        set_pending_for_test(None);
        assert!(!is_pending_secret("Tresor-Geheimnis"));
    }
}
