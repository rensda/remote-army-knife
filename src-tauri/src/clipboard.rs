//! Copy a secret to the clipboard and clear it again after a while, on lock and on exit.

use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::desktop::clipboard::{off_runtime, COMMAND_LIMIT};

/// How long a copied secret stays on the clipboard.
pub const AUTOCLEAR_AFTER: Duration = Duration::from_secs(30);

/// How often a failed clear is tried again, and the pause in between.
const CLEAR_TRIES: u32 = 10;
const CLEAR_RETRY: Duration = Duration::from_millis(100);
/// How long the exit waits for the clear.
const EXIT_WAIT: Duration = Duration::from_millis(1500);

/// The secret we last put on the clipboard and have not cleared yet.
static PENDING: Pending = Pending::new();

struct Pending(Mutex<Secrets>);

/// The secrets that may be on the clipboard.
struct Secrets {
    /// Counts every change.
    changes: u64,
    /// About to be put there; until that is done, `copied` may still be there.
    copying: Option<Zeroizing<String>>,
    /// Put there, until it is known to be gone. With the number of the copy: the value of
    /// `changes` right after it.
    copied: Option<(u64, Zeroizing<String>)>,
}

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
    const fn new() -> Self {
        Pending(Mutex::new(Secrets { changes: 0, copying: None, copied: None }))
    }

    fn lock(&self) -> MutexGuard<'_, Secrets> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `text` is on the clipboard now. Returns the number of this copy.
    fn set(&self, text: Zeroizing<String>) -> u64 {
        let mut p = self.lock();
        let changes = p.changes + 1;
        *p = Secrets { changes, copying: None, copied: Some((changes, text)) };
        changes
    }

    /// Copy `text` with `copy` and return the number of this copy. The text is marked before: a
    /// remote desktop may read the clipboard at any moment.
    fn copy<E>(&self, text: Zeroizing<String>, copy: impl FnOnce(&str) -> Result<(), E>) -> Result<u64, E> {
        {
            let mut p = self.lock();
            p.changes += 1;
            p.copying = Some(text.clone());
        }
        match copy(&text) {
            Ok(()) => Ok(self.set(text)),
            Err(e) => {
                self.lock().copying = None;
                Err(e)
            }
        }
    }

    fn is(&self, text: &str) -> bool {
        let p = self.lock();
        p.copying.iter().chain(p.copied.iter().map(|(_, s)| s)).any(|s| s.as_str() == text)
    }

    /// Whether a secret may be on the clipboard.
    #[cfg(target_os = "linux")]
    fn any(&self) -> bool {
        let p = self.lock();
        p.copying.is_some() || p.copied.is_some()
    }

    /// The text that `read` gets from the clipboard if it is none of the secrets. Also `None` if
    /// they have changed meanwhile: it may be the one that has just been cleared.
    fn read_other(&self, read: impl FnOnce() -> Option<String>) -> Option<String> {
        let before = self.lock().changes;
        let text = read()?;
        (!self.is(&text) && self.lock().changes == before).then_some(text)
    }

    /// Clear `board` if it still holds the secret; with `only`, not if the secret is from another
    /// copy than this one. `false`: the clipboard could not be read or cleared (on Windows any
    /// program can hold it open); the secret stays pending then, so it is still recognised and
    /// the next try can clear it.
    fn clear(&self, only: Option<u64>, board: Result<&mut impl Board, arboard::Error>) -> bool {
        let Some((id, secret)) = self.lock().copied.clone() else { return true };
        if only.is_some_and(|only| only != id) {
            return true;
        }
        let Ok(board) = board else { return false };
        let gone = match board.text().map(Zeroizing::new) {
            Ok(t) if t.as_str() == secret.as_str() => board.wipe().is_ok(),
            // Something else was copied in the meantime.
            Ok(_) | Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => true,
            Err(_) => false,
        };
        let mut p = self.lock();
        // A secret copied meanwhile has its own number and stays pending.
        if gone && p.copied.as_ref().is_some_and(|(copy, _)| *copy == id) {
            p.changes += 1;
            p.copied = None;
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
    let copy = PENDING.copy(text, |text| {
        let mut cb = arboard::Clipboard::new()?;
        set_private(&mut cb, text)?;
        #[cfg(target_os = "linux")]
        {
            *OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
        }
        Ok::<_, arboard::Error>(())
    })?;
    std::thread::spawn(move || {
        std::thread::sleep(after);
        // A secret copied since has its own time.
        clear_with_retries(Some(copy));
    });
    Ok(())
}

/// [`copy_with_autoclear`] for a command. `false`: not copied; if that was only because another
/// program held the clipboard for too long, a secret that gets there later is cleared at once.
pub async fn copy_off_runtime(text: Zeroizing<String>) -> bool {
    static TURN: Semaphore = Semaphore::const_new(1);
    let copy = || copy_with_autoclear(text, AUTOCLEAR_AFTER).is_ok();
    off_runtime(&TURN, COMMAND_LIMIT, copy, || clear_with_retries(None)).await.unwrap_or(false)
}

/// Clear the clipboard if it still holds the secret we copied — never wipe something the
/// user copied in the meantime. Called when the vault locks. Returns at once: another program
/// can hold the clipboard, or (Wayland) never finish handing over its text, and neither may
/// delay the lock screen.
pub fn clear_pending() {
    std::thread::spawn(|| clear_with_retries(None));
}

/// [`clear_pending`] on exit: waits for the clear, but not longer than [`EXIT_WAIT`].
pub fn clear_pending_before_exit() {
    run_at_most(EXIT_WAIT, || clear_with_retries(None));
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

/// One clear at a time; the next one then finds nothing left to do. `only`: see [`Pending::clear`].
fn clear_with_retries(only: Option<u64>) {
    static CLEARING: Mutex<()> = Mutex::new(());
    let _one = turn(&CLEARING);
    for _ in 0..CLEAR_TRIES {
        if try_clear(only) {
            return;
        }
        std::thread::sleep(CLEAR_RETRY);
    }
    tracing::warn!("clipboard: the copied secret could not be cleared");
}

/// Wait for the clear that runs, but no longer than it takes with all its tries: one that hangs
/// (see [`clear_pending`]) must not keep every later secret on the clipboard.
fn turn(clearing: &Mutex<()>) -> Option<MutexGuard<'_, ()>> {
    for _ in 0..CLEAR_TRIES {
        match clearing.try_lock() {
            Ok(turn) => return Some(turn),
            Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(CLEAR_RETRY),
        }
    }
    None
}

fn try_clear(only: Option<u64>) -> bool {
    #[cfg(target_os = "linux")]
    {
        // Taken out, so a read that hangs does not block the next copy.
        let owner = OWNER.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut cb) = owner {
            let cleared = PENDING.clear(only, Ok(&mut cb));
            // Kept as well if it may serve another secret, one copied since.
            if !cleared || PENDING.any() {
                OWNER.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(cb);
            }
            return cleared;
        }
    }
    match arboard::Clipboard::new() {
        Ok(mut cb) => PENDING.clear(only, Ok(&mut cb)),
        Err(e) => PENDING.clear(only, Err::<&mut arboard::Clipboard, _>(e)),
    }
}

/// Whether `text` is the vault secret we copied and have not cleared yet. Remote desktops
/// must not receive it just because their tab got the focus.
pub fn is_pending_secret(text: &str) -> bool {
    PENDING.is(text)
}

/// The text that `read` gets from the clipboard, if it is no such secret, not even one that is
/// cleared at this moment.
pub fn read_other_than_secret(read: impl FnOnce() -> Option<String>) -> Option<String> {
    PENDING.read_other(read)
}

/// Run `f` while `text` is marked as a copied vault secret. One test at a time, and as a copy that
/// is still going on: the tests that lock a vault clear what has been copied.
#[cfg(test)]
pub(crate) fn with_secret_for_test(text: &str, f: impl FnOnce()) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let _ = PENDING.copy(Zeroizing::new(text.to_string()), |_| {
        f();
        Err(())
    });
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
        with_secret_for_test("Tresor-Passwort", || {
            assert!(is_pending_secret("Tresor-Passwort"));
            assert!(!is_pending_secret("etwas anderes"));
        });
        assert!(!is_pending_secret("Tresor-Passwort"));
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
        let p = Pending::new();
        p.set(Zeroizing::new(secret.into()));
        p
    }

    #[test]
    fn secret_stays_marked_until_the_clipboard_is_really_cleared() {
        let p = pending("geheim");
        let mut cb = Fake { text: "geheim".into(), busy: 1 };
        assert!(!p.clear(None, Ok(&mut cb)), "clipboard held by another program");
        assert!(p.is("geheim"), "still not offered to remote desktops");
        assert!(!p.clear(None, Err::<&mut Fake, _>(arboard::Error::ClipboardOccupied)), "cannot open it");
        assert!(p.is("geheim"));
        assert!(p.clear(None, Ok(&mut cb)));
        assert_eq!(cb.text, "");
        assert!(!p.is("geheim"));
    }

    #[test]
    fn a_secret_is_marked_before_it_is_on_the_clipboard() {
        let p = pending("alt");
        let copy = |text: &str| {
            assert!(p.is(text), "a remote desktop could read it from now on");
            assert!(p.is("alt"), "still there until now");
            Ok::<_, ()>(())
        };
        p.copy(Zeroizing::new("neu".into()), copy).unwrap();
        assert!(p.is("neu"));
        assert!(!p.is("alt"));
        p.copy(Zeroizing::new("nicht kopiert".into()), |_| Err(())).unwrap_err();
        assert!(p.is("neu"), "still there");
        assert!(!p.is("nicht kopiert"));
    }

    /// The 30 seconds of a copy clear only what this copy put there.
    #[test]
    fn every_copy_has_its_own_time() {
        let p = Pending::new();
        let mut cb = Fake { text: String::new(), busy: 0 };
        let copy = |cb: &mut Fake, text: &str| {
            let put = |t: &str| {
                cb.text = t.into();
                Ok::<_, ()>(())
            };
            p.copy(Zeroizing::new(text.into()), put).unwrap()
        };
        let first = copy(&mut cb, "eins");
        let second = copy(&mut cb, "zwei");
        let again = copy(&mut cb, "zwei");
        for earlier in [first, second] {
            assert!(p.clear(Some(earlier), Ok(&mut cb)), "nothing left to do for it");
            assert_eq!(cb.text, "zwei");
            assert!(p.is("zwei"), "still a secret");
        }
        // A copy that fails leaves the last one, and its time, as they are.
        p.copy(Zeroizing::new("drei".into()), |_| Err(())).unwrap_err();
        assert!(p.clear(Some(again), Ok(&mut cb)));
        assert_eq!(cb.text, "");
        assert!(!p.is("zwei"));
        copy(&mut cb, "vier");
        assert!(p.clear(None, Ok(&mut cb)), "a lock clears every copy");
        assert_eq!(cb.text, "");
    }

    /// The clipboard is read, and before RAK looks what it got, the 30 seconds are over.
    #[test]
    fn a_secret_that_is_cleared_while_it_is_read_is_not_taken_for_other_text() {
        let p = pending("geheim");
        assert_eq!(p.read_other(|| Some("geheim".into())), None);
        let read = || {
            let mut cb = Fake { text: "geheim".into(), busy: 0 };
            let text = cb.text.clone();
            assert!(p.clear(None, Ok(&mut cb)));
            Some(text)
        };
        assert_eq!(p.read_other(read), None);
        assert_eq!(p.read_other(|| Some("anderes".into())).as_deref(), Some("anderes"));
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
        assert!(p.clear(None, Ok(&mut Foreign)));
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
    fn a_hanging_clear_does_not_stop_the_later_ones() {
        let clearing = Mutex::new(());
        let hung = turn(&clearing);
        assert!(hung.is_some());
        std::thread::scope(|s| {
            let later = s.spawn(|| turn(&clearing).is_none());
            assert!(later.join().unwrap(), "goes ahead without its turn");
            let next = s.spawn(|| turn(&clearing).is_some());
            drop(hung);
            assert!(next.join().unwrap(), "waits for a clear that ends");
        });
    }

    #[test]
    fn text_copied_meanwhile_is_kept() {
        let p = pending("geheim");
        let mut cb = Fake { text: "von Hand kopiert".into(), busy: 0 };
        assert!(p.clear(None, Ok(&mut cb)));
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
        PENDING.lock().copied = None;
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

    fn pasted() -> Option<String> {
        // Another program's view: a separate connection reads what RAK serves.
        std::thread::spawn(|| arboard::Clipboard::new().and_then(|mut c| c.get_text()).ok()).join().unwrap()
    }

    /// Like the test below: needs a display, and `--test-threads=1` for the two of them.
    #[test]
    #[ignore]
    fn the_second_of_two_passwords_has_its_full_time() {
        copy_with_autoclear(Zeroizing::new("rak-test-first".to_string()), Duration::from_millis(500)).unwrap();
        copy_with_autoclear(Zeroizing::new("rak-test-second".to_string()), Duration::from_secs(3)).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(pasted().as_deref(), Some("rak-test-second"), "the time of the first one is over");
        std::thread::sleep(Duration::from_secs(3));
        assert_eq!(pasted(), None);
        assert!(!is_pending_secret("rak-test-second"));
    }

    /// Needs a display (X11 or XWayland, e.g. `xvfb-run`); touches the real clipboard.
    /// Run manually: `cargo test -p remote-manager clipboard -- --ignored --test-threads=1`.
    #[test]
    #[ignore]
    fn copied_password_stays_pasteable_until_cleared() {
        copy_with_autoclear(Zeroizing::new("rak-test-secret".to_string()), Duration::from_secs(3600)).unwrap();
        assert_eq!(pasted().as_deref(), Some("rak-test-secret"));
        clear_pending();
        // The clear has a thread of its own.
        let start = std::time::Instant::now();
        while is_pending_secret("rak-test-secret") && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(pasted().as_deref(), Some("rak-test-secret"));
    }
}
