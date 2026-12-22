//! Copy a secret to the clipboard and clear it again after a while, on lock and on exit.

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const AUTOCLEAR_AFTER: Duration = Duration::from_secs(30);

/// How often a failed clear is tried again, and the pause in between.
const CLEAR_TRIES: u32 = 10;
const CLEAR_RETRY: Duration = Duration::from_millis(100);
/// How long the exit waits for the clear.
const EXIT_WAIT: Duration = Duration::from_millis(1500);

/// The secret we last put on the clipboard and have not cleared yet.
static PENDING: Pending = Pending(Mutex::new((0, None)));

/// A counter for each copied secret, and the secret until it is known to be gone.
struct Pending(Mutex<(u64, Option<Zeroizing<String>>)>);

/// What clearing needs from the system clipboard.
trait Board {
    fn text(&mut self) -> Result<String, arboard::Error>;
    fn wipe(&mut self) -> Result<(), arboard::Error>;
}

impl Board for arboard::Clipboard {
    fn text(&mut self) -> Result<String, arboard::Error> {
        self.get_text()
    }
    fn wipe(&mut self) -> Result<(), arboard::Error> {
        self.clear()
    }
}

impl Pending {
    fn lock(&self) -> std::sync::MutexGuard<'_, (u64, Option<Zeroizing<String>>)> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, text: Option<Zeroizing<String>>) {
        let mut p = self.lock();
        *p = (p.0 + 1, text);
    }

    fn is(&self, text: &str) -> bool {
        self.lock().1.as_deref().is_some_and(|s| s.as_str() == text)
    }

    /// Clear `board` if it still holds the secret. `false`: the clipboard could not be read or
    /// cleared (on Windows any program can hold it open); the secret stays pending then, so it
    /// is still recognised and the next try can clear it.
    fn clear(&self, board: Result<&mut impl Board, arboard::Error>) -> bool {
        let (id, secret) = {
            let p = self.lock();
            let Some(secret) = p.1.clone() else { return true };
            (p.0, secret)
        };
        let Ok(board) = board else { return false };
        let gone = match board.text().map(Zeroizing::new) {
            Ok(t) if t.as_str() == secret.as_str() => board.wipe().is_ok(),
            // Something else was copied in the meantime.
            Ok(_) | Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => true,
            Err(_) => false,
        };
        let mut p = self.lock();
        // A secret copied meanwhile has its own number and stays pending.
        if gone && p.0 == id {
            p.1 = None;
        }
        gone
    }
}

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
    PENDING.set(Some(text));
    std::thread::spawn(move || {
        std::thread::sleep(after);
        clear_with_retries();
    });
    Ok(())
}

/// Clear the clipboard if it still holds the secret we copied — never wipe something the
/// user copied in the meantime. Called when the vault locks. Returns at once: another program
/// can hold the clipboard, or (Wayland) never finish handing over its text, and neither may
/// delay the lock screen.
pub fn clear_pending() {
    std::thread::spawn(clear_with_retries);
}

/// [`clear_pending`] on exit: waits for the clear, but not longer than [`EXIT_WAIT`].
pub fn clear_pending_before_exit() {
    run_at_most(EXIT_WAIT, clear_with_retries);
}

/// Run `job` on its own thread and wait for it for at most `limit`. `false`: still running.
fn run_at_most(limit: Duration, job: impl FnOnce() + Send + 'static) -> bool {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        job();
        let _ = done.send(());
    });
    wait.recv_timeout(limit).is_ok()
}

/// One clear at a time; the next one then finds nothing left to do.
fn clear_with_retries() {
    static CLEARING: Mutex<()> = Mutex::new(());
    let _one = CLEARING.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..CLEAR_TRIES {
        if try_clear() {
            return;
        }
        std::thread::sleep(CLEAR_RETRY);
    }
    tracing::warn!("clipboard: the copied secret could not be cleared");
}

fn try_clear() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Taken out, so a read that hangs does not block the next copy.
        let owner = OWNER.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut cb) = owner {
            let cleared = PENDING.clear(Ok(&mut cb));
            if !cleared {
                OWNER.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(cb);
            }
            return cleared;
        }
    }
    match arboard::Clipboard::new() {
        Ok(mut cb) => PENDING.clear(Ok(&mut cb)),
        Err(e) => PENDING.clear(Err::<&mut arboard::Clipboard, _>(e)),
    }
}

/// Whether `text` is the vault secret we copied and have not cleared yet. Remote desktops
/// must not receive it just because their tab got the focus.
pub fn is_pending_secret(text: &str) -> bool {
    PENDING.is(text)
}

#[cfg(test)]
pub(crate) fn set_pending_for_test(text: Option<&str>) {
    PENDING.set(text.map(|t| Zeroizing::new(t.to_string())));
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

    /// `text` on the clipboard; the next `busy` accesses fail as if another program held it.
    struct Fake {
        text: String,
        busy: u32,
    }

    impl Fake {
        fn open(&mut self) -> Result<(), arboard::Error> {
            if self.busy > 0 {
                self.busy -= 1;
                return Err(arboard::Error::ClipboardOccupied);
            }
            Ok(())
        }
    }

    impl Board for Fake {
        fn text(&mut self) -> Result<String, arboard::Error> {
            self.open().map(|()| self.text.clone())
        }
        fn wipe(&mut self) -> Result<(), arboard::Error> {
            self.open().map(|()| self.text.clear())
        }
    }

    fn pending(secret: &str) -> Pending {
        let p = Pending(Mutex::new((0, None)));
        p.set(Some(Zeroizing::new(secret.into())));
        p
    }

    #[test]
    fn secret_stays_marked_until_the_clipboard_is_really_cleared() {
        let p = pending("geheim");
        let mut cb = Fake { text: "geheim".into(), busy: 1 };
        assert!(!p.clear(Ok(&mut cb)), "clipboard held by another program");
        assert!(p.is("geheim"), "still not offered to remote desktops");
        assert!(!p.clear(Err::<&mut Fake, _>(arboard::Error::ClipboardOccupied)), "cannot open it");
        assert!(p.is("geheim"));
        assert!(p.clear(Ok(&mut cb)));
        assert_eq!(cb.text, "");
        assert!(!p.is("geheim"));
    }

    /// Text that cannot be read as UTF-8 is not the secret: nothing to retry.
    #[test]
    fn unreadable_text_of_another_program_counts_as_gone() {
        struct Foreign;
        impl Board for Foreign {
            fn text(&mut self) -> Result<String, arboard::Error> {
                Err(arboard::Error::ConversionFailure)
            }
            fn wipe(&mut self) -> Result<(), arboard::Error> {
                panic!("must not wipe what the user copied")
            }
        }
        let p = pending("geheim");
        assert!(p.clear(Ok(&mut Foreign)));
        assert!(!p.is("geheim"));
    }

    #[test]
    fn a_hanging_clear_does_not_hold_up_the_exit() {
        let (release, hang) = std::sync::mpsc::channel::<()>();
        assert!(!run_at_most(Duration::from_millis(20), move || {
            let _ = hang.recv();
        }));
        drop(release);
        assert!(run_at_most(Duration::from_secs(10), || {}));
    }

    #[test]
    fn text_copied_meanwhile_is_kept() {
        let p = pending("geheim");
        let mut cb = Fake { text: "von Hand kopiert".into(), busy: 0 };
        assert!(p.clear(Ok(&mut cb)));
        assert_eq!(cb.text, "von Hand kopiert");
        assert!(!p.is("geheim"));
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
        let types: Vec<String> = pb.types().map(|t| t.iter().map(|s| s.to_string()).collect()).unwrap_or_default();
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
