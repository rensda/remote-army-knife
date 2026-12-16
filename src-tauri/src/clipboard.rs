//! Copy a secret to the clipboard and clear it again after a while, on lock and on exit.

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const AUTOCLEAR_AFTER: Duration = Duration::from_secs(30);

/// The secret we last put on the clipboard and have not cleared yet.
static PENDING: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Linux: the clipboard that put the secret there. On X11 (and XWayland) the owning program
/// serves the text to whoever pastes, and dropping the last `Clipboard` hands the text to a
/// clipboard manager. So it is kept until the secret is cleared.
#[cfg(target_os = "linux")]
static OWNER: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);

/// Put `text` on the clipboard and clear it after `after`. On Windows the entry is kept
/// out of clipboard history and cloud clipboard sync; on macOS it is marked concealed; on
/// Linux it carries the password-manager hint that KDE's Klipper and other clipboard
/// managers honour.
pub fn copy_with_autoclear(text: Zeroizing<String>, after: Duration) -> Result<(), arboard::Error> {
    let mut cb = arboard::Clipboard::new()?;
    set_private(&mut cb, &text)?;
    #[cfg(target_os = "linux")]
    {
        *OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }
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
    #[cfg(target_os = "linux")]
    let owner = OWNER.lock().unwrap_or_else(|e| e.into_inner()).take();
    #[cfg(not(target_os = "linux"))]
    let owner: Option<arboard::Clipboard> = None;
    if let Ok(mut cb) = owner.map(Ok).unwrap_or_else(arboard::Clipboard::new) {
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

#[cfg(target_os = "macos")]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtApple;
    // Plain string plus the community `org.nspasteboard.ConcealedType` marker, so clipboard
    // managers skip the entry.
    cb.set().exclude_from_history().text(text)
}

#[cfg(target_os = "linux")]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    // Adds `x-kde-passwordManagerHint: secret`, the Linux convention for "keep out of the
    // history" (Klipper, CopyQ and others). There is no system-wide clipboard history to opt
    // out of, so this is a hint only.
    cb.set().exclude_from_history().text(text)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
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

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;
    use objc2_app_kit::NSPasteboard;
    use objc2_foundation::NSString;

    /// Touches the real system clipboard (restores the previous text afterwards).
    /// Run manually: `cargo test -p remote-manager clipboard -- --ignored`.
    #[test]
    #[ignore]
    fn copied_password_is_marked_concealed_and_pasteable() {
        let previous = arboard::Clipboard::new().and_then(|mut c| c.get_text()).ok();
        copy_with_autoclear(Zeroizing::new("rak-test-secret".to_string()), Duration::from_secs(3600)).unwrap();

        let pb = NSPasteboard::generalPasteboard();
        let types: Vec<String> =
            pb.types().map(|t| t.iter().map(|s| s.to_string()).collect()).unwrap_or_default();
        let text = pb.stringForType(&NSString::from_str("public.utf8-plain-text")).map(|s| s.to_string());

        // Restore before asserting so a failure does not leave the secret behind.
        set_pending_for_test(None);
        if let Ok(mut c) = arboard::Clipboard::new() {
            let _ = match &previous {
                Some(p) => c.set_text(p.as_str()),
                None => c.clear(),
            };
        }

        assert!(types.iter().any(|t| t == "org.nspasteboard.ConcealedType"), "types: {types:?}");
        assert_eq!(text.as_deref(), Some("rak-test-secret"));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    /// Needs a display (X11 or XWayland, e.g. `xvfb-run`); touches the real clipboard.
    /// Run manually: `cargo test -p remote-manager clipboard -- --ignored`.
    #[test]
    #[ignore]
    fn copied_password_stays_pasteable_until_cleared() {
        copy_with_autoclear(Zeroizing::new("rak-test-secret".to_string()), Duration::from_secs(3600)).unwrap();
        // Another program's view: a separate connection reads what RAK serves.
        let pasted = std::thread::spawn(|| arboard::Clipboard::new().and_then(|mut c| c.get_text())).join().unwrap();
        assert_eq!(pasted.ok().as_deref(), Some("rak-test-secret"));
        clear_pending();
        let after = arboard::Clipboard::new().and_then(|mut c| c.get_text()).unwrap_or_default();
        assert_ne!(after, "rak-test-secret");
    }
}
