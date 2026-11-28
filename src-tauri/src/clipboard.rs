//! Copy a secret to the clipboard and clear it again after a while.

use std::time::Duration;

use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const AUTOCLEAR_AFTER: Duration = Duration::from_secs(30);

/// Put `text` on the clipboard (on Windows excluded from clipboard history and cloud
/// sync) and clear it after `after`, but only if the clipboard still holds exactly
/// this text, so we never wipe something the user copied in the meantime.
pub fn copy_with_autoclear(text: Zeroizing<String>, after: Duration) -> Result<(), arboard::Error> {
    let mut cb = arboard::Clipboard::new()?;
    set_private(&mut cb, &text)?;
    std::thread::spawn(move || {
        std::thread::sleep(after);
        if let Ok(mut cb) = arboard::Clipboard::new() {
            let current = cb.get_text().map(Zeroizing::new);
            if current.as_deref().is_ok_and(|c| c.as_str() == text.as_str()) {
                let _ = cb.clear();
            }
        }
    });
    Ok(())
}

#[cfg(windows)]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    cb.set().exclude_from_history().text(text)
}

#[cfg(not(windows))]
fn set_private(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    cb.set_text(text)
}
