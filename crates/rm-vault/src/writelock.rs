//! Exclusive write lock `<vault>.writing`, held while a shared vault is read, merged and
//! written, so that two writers never interleave.
//!
//! The file is created with `create_new`, which is atomic on SMB shares too. It holds
//! `Benutzer@Rechner`, process id and time in ms, nothing secret. A crashed writer leaves
//! it behind: it counts as stale once *this process* has seen the same content for
//! [`STALE_AFTER`]. Its modification time comes from the file server's clock and is not
//! compared with ours.
//!
//! Like the advisory lock ([`crate::lockfile`]), anybody who can write to the shared folder can
//! put anything at its place: only a plain file of at most [`MAX_LOCK_BYTES`] is read.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::lockfile::MAX_LOCK_BYTES;
use crate::model::now_ms;
use crate::VaultError;

/// How long a writer waits for the lock before reporting [`VaultError::Busy`].
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Pause between two attempts.
pub const RETRY: Duration = Duration::from_millis(100);
/// A lock whose content we have seen unchanged this long was left by a crashed writer.
pub const STALE_AFTER: Duration = Duration::from_secs(30);
/// The longest holder name reported (characters): the UI shows it as it is.
const MAX_HOLDER: usize = 128;

/// Per lock file: the content seen and when this process first saw it. Kept across
/// attempts, so a writer that keeps retrying takes over a stale lock in the end.
static OBSERVED: Mutex<BTreeMap<PathBuf, (Vec<u8>, Instant)>> = Mutex::new(BTreeMap::new());

pub fn writing_path(vault: &Path) -> PathBuf {
    let mut s: OsString = vault.as_os_str().to_owned();
    s.push(".writing");
    PathBuf::from(s)
}

/// A held write lock. Dropping it removes the lock file, unless someone took it over
/// meanwhile (we hung for longer than [`STALE_AFTER`]).
#[derive(Debug)]
pub struct WriteLock {
    path: PathBuf,
    content: Vec<u8>,
}

impl WriteLock {
    /// Whether the lock file still holds our content. A writer that hung for longer than
    /// [`STALE_AFTER`] may have lost it to a colleague: [`VaultError::Busy`] names the
    /// holder now (`"?"` if the lock is gone or unreadable).
    pub fn check_held(&self) -> Result<(), VaultError> {
        match read_lock(&self.path) {
            Ok(c) if c == self.content => Ok(()),
            Ok(c) => Err(VaultError::Busy { holder: holder_of(&c) }),
            Err(_) => Err(VaultError::Busy { holder: holder_of(&[]) }),
        }
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        if read_lock(&self.path).is_ok_and(|c| c == self.content) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Take the write lock of `vault` for `who`, retrying every [`RETRY`] for up to
/// `timeout`; then [`VaultError::Busy`] names the holder.
pub fn acquire(vault: &Path, who: &str, timeout: Duration) -> Result<WriteLock, VaultError> {
    acquire_with(vault, who, timeout, STALE_AFTER, Instant::now)
}

/// [`acquire`] with the stale limit and the clock given (tests). `now` measures both the
/// timeout and how long a lock has been seen unchanged.
pub fn acquire_with(
    vault: &Path,
    who: &str,
    timeout: Duration,
    stale_after: Duration,
    now: impl Fn() -> Instant,
) -> Result<WriteLock, VaultError> {
    let path = writing_path(vault);
    let start = now();
    loop {
        let refused = match File::create_new(&path) {
            Ok(f) => return take(f, path, who),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
            // Windows: a lock file that is being deleted refuses access until its last
            // handle is closed. Retry; report it only if it lasts.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Some(e),
            Err(e) => return Err(e.into()),
        };
        let held = read_lock(&path).ok();
        if let Some(c) = &held {
            // Two waiters taking over the same stale lock at the same moment is not
            // guarded against: it needs a crash and two writers within a few ms.
            if observed_for(&path, c, now()) >= stale_after && fs::remove_file(&path).is_ok() {
                forget(&path);
                continue;
            }
        }
        if now().saturating_duration_since(start) >= timeout {
            return Err(match (held, refused) {
                (None, Some(e)) => e.into(),
                (held, _) => VaultError::Busy { holder: holder_of(held.as_deref().unwrap_or_default()) },
            });
        }
        thread::sleep(RETRY);
    }
}

/// Fill the lock file just created: who, process, time taken.
fn take(mut f: File, path: PathBuf, who: &str) -> Result<WriteLock, VaultError> {
    let content = format!("{who}\n{}\n{}\n", std::process::id(), now_ms()).into_bytes();
    if let Err(e) = f.write_all(&content) {
        drop(f);
        let _ = fs::remove_file(&path);
        return Err(e.into());
    }
    forget(&path);
    Ok(WriteLock { path, content })
}

/// The content of the lock file `path`. Whatever is no lock (a link, a pipe, a folder, a file
/// over [`MAX_LOCK_BYTES`]) reads as empty: held by `"?"`, and stale after [`STALE_AFTER`] like
/// any other. It must neither block nor fill the memory: while a save runs, the app cannot even
/// lock the vault.
fn read_lock(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(Vec::new());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // For a pipe or link put there since: opening does not wait for a writer, nor follow.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(Vec::new());
    }
    let mut content = Vec::new();
    file.take(MAX_LOCK_BYTES + 1).read_to_end(&mut content)?;
    if content.len() as u64 > MAX_LOCK_BYTES {
        content.clear();
    }
    Ok(content)
}

/// How long this process has seen `content` in the lock file `path`: zero at first
/// sight and whenever it changed.
fn observed_for(path: &Path, content: &[u8], now: Instant) -> Duration {
    let mut seen = OBSERVED.lock().unwrap_or_else(PoisonError::into_inner);
    match seen.get(path) {
        Some((c, since)) if c == content => now.saturating_duration_since(*since),
        _ => {
            seen.insert(path.to_path_buf(), (content.to_vec(), now));
            Duration::ZERO
        }
    }
}

fn forget(path: &Path) {
    OBSERVED.lock().unwrap_or_else(PoisonError::into_inner).remove(path);
}

/// The first line of a lock file (`Benutzer@Rechner`), at most [`MAX_HOLDER`] characters and
/// without control characters; `"?"` if there is none.
fn holder_of(content: &[u8]) -> String {
    let text = String::from_utf8_lossy(content);
    let first = text.lines().next().unwrap_or_default().trim();
    let who: String = first.chars().filter(|c| !c.is_control()).take(MAX_HOLDER).collect();
    if who.is_empty() {
        "?".into()
    } else {
        who
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::SystemTime;

    use super::*;

    fn vault(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("team.rmvault")
    }

    /// A lock left by another writer, with the modification time `mtime`.
    fn foreign_lock(vault: &Path, content: &str, mtime: SystemTime) {
        let lock = writing_path(vault);
        fs::write(&lock, content).unwrap();
        File::options().write(true).open(&lock).unwrap().set_modified(mtime).unwrap();
    }

    fn holder(r: Result<WriteLock, VaultError>) -> String {
        match r {
            Err(VaultError::Busy { holder }) => holder,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn second_acquire_waits_then_reports_busy() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let _a = acquire(&p, "a@pc1", TIMEOUT).unwrap();
        let t = Instant::now();
        assert_eq!(holder(acquire(&p, "b@pc2", Duration::from_millis(300))), "a@pc1");
        assert!(t.elapsed() >= Duration::from_millis(300), "{:?}", t.elapsed());
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    #[test]
    fn released_lock_can_be_taken() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let a = acquire(&p, "a@pc1", TIMEOUT).unwrap();
        assert!(writing_path(&p).exists());
        drop(a);
        assert!(!writing_path(&p).exists());
        let b = acquire(&p, "b@pc2", Duration::ZERO).unwrap();

        // Released while someone waits: the waiter gets it.
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(b);
        });
        let _c = acquire(&p, "c@pc3", TIMEOUT).unwrap();
        release.join().unwrap();
        assert!(fs::read_to_string(writing_path(&p)).unwrap().starts_with("c@pc3\n"));
    }

    #[test]
    fn stale_lock_is_taken_over_after_30s_observed_across_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        // An hour old by the file server's clock: that alone does not make it stale.
        foreign_lock(&p, "b@pc2\n4711\n1\n", SystemTime::now() - Duration::from_secs(3600));
        let offset = Cell::new(Duration::ZERO);
        let clock = || Instant::now() + offset.get();

        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::from_millis(200), STALE_AFTER, clock)), "b@pc2");
        offset.set(Duration::from_secs(20));
        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "b@pc2");
        // The holder changed meanwhile: watching starts again.
        foreign_lock(&p, "c@pc3\n42\n2\n", SystemTime::now());
        offset.set(Duration::from_secs(31));
        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "c@pc3");
        offset.set(Duration::from_secs(55));
        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "c@pc3");
        offset.set(Duration::from_secs(62));
        let _l = acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock).unwrap();
        assert!(fs::read_to_string(writing_path(&p)).unwrap().starts_with("a@pc1\n"));
    }

    #[test]
    fn lock_with_future_time_is_taken_over_after_30s_observed() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        foreign_lock(&p, "b@pc2\n4711\n1\n", SystemTime::now() + Duration::from_secs(3600));
        let start = Instant::now();
        let offset = Cell::new(Duration::ZERO);
        let clock = || start + offset.get();

        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "b@pc2");
        offset.set(Duration::from_secs(29));
        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "b@pc2");
        offset.set(Duration::from_secs(30));
        let _l = acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock).unwrap();
        assert!(fs::read_to_string(writing_path(&p)).unwrap().starts_with("a@pc1\n"));
    }

    #[test]
    fn lock_file_contains_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let _l = acquire(&p, "a@pc1", TIMEOUT).unwrap();
        let text = fs::read_to_string(writing_path(&p)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text:?}");
        assert_eq!(lines[0], "a@pc1");
        assert_eq!(lines[1], std::process::id().to_string());
        assert!(lines[2].parse::<i64>().unwrap() > 0, "time in ms");
    }

    #[test]
    fn lock_taken_over_meanwhile_is_not_removed_by_the_old_holder() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let old = acquire(&p, "a@pc1", TIMEOUT).unwrap();
        fs::write(writing_path(&p), "b@pc2\n42\n2\n").unwrap();
        drop(old);
        assert_eq!(fs::read_to_string(writing_path(&p)).unwrap(), "b@pc2\n42\n2\n");
    }

    #[test]
    fn a_huge_lock_file_is_not_read_and_goes_stale() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        // Sparse: takes no space, but reading it would take the memory.
        File::create(writing_path(&p)).unwrap().set_len(256 << 20).unwrap();
        let start = Instant::now();
        let offset = Cell::new(Duration::ZERO);
        let clock = || start + offset.get();
        let h = holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock));
        assert!(h == "?", "{} bytes", h.len());
        assert!(OBSERVED.lock().unwrap()[&writing_path(&p)].0.len() as u64 <= MAX_LOCK_BYTES, "no copy is kept");
        offset.set(STALE_AFTER);
        let _l = acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock).unwrap();
        assert!(fs::read_to_string(writing_path(&p)).unwrap().starts_with("a@pc1\n"));
    }

    #[test]
    fn a_long_holder_name_is_cut() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        foreign_lock(&p, &format!("{}\u{7}\n1\n1\n", "ä".repeat(1500)), SystemTime::now());
        assert_eq!(holder(acquire(&p, "a@pc1", Duration::ZERO)), "ä".repeat(MAX_HOLDER));
        foreign_lock(&p, "\0\0\0", SystemTime::now());
        assert_eq!(holder(acquire(&p, "a@pc1", Duration::ZERO)), "?", "nothing to show");
    }

    #[test]
    fn a_folder_in_its_place_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        fs::create_dir(writing_path(&p)).unwrap();
        let start = Instant::now();
        let offset = Cell::new(Duration::ZERO);
        for secs in [0, 60] {
            offset.set(Duration::from_secs(secs));
            assert!(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, || start + offset.get()).is_err());
        }
        assert!(writing_path(&p).is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_followed_and_goes_stale() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let secret = dir.path().join("elsewhere.txt");
        fs::write(&secret, "not a lock").unwrap();
        std::os::unix::fs::symlink(&secret, writing_path(&p)).unwrap();
        let start = Instant::now();
        let offset = Cell::new(Duration::ZERO);
        let clock = || start + offset.get();
        assert_eq!(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock)), "?");
        offset.set(STALE_AFTER);
        let _l = acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock).unwrap();
        assert!(fs::read_to_string(writing_path(&p)).unwrap().starts_with("a@pc1\n"));
        assert_eq!(fs::read_to_string(&secret).unwrap(), "not a lock");
    }

    /// Opening a pipe without a writer waits for one, forever.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_its_place_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let p = vault(&dir);
        let pipe = |path: &Path| assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        // On another thread, so a wait fails the test instead of hanging it.
        thread::spawn(move || {
            let lock = writing_path(&p);
            pipe(&lock);
            let start = Instant::now();
            let offset = Cell::new(Duration::ZERO);
            let clock = || start + offset.get();
            tx.send(holder(acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock))).unwrap();
            offset.set(STALE_AFTER);
            let ours = acquire_with(&p, "a@pc1", Duration::ZERO, STALE_AFTER, clock).unwrap();
            // Put there while we hold the lock: not ours any more, and left alone.
            fs::remove_file(&lock).unwrap();
            pipe(&lock);
            tx.send(format!("{:?}", ours.check_held())).unwrap();
            drop(ours);
            tx.send(lock.exists().to_string()).unwrap();
            drop(dir);
        });
        let next = || rx.recv_timeout(Duration::from_secs(20)).expect("blocked");
        assert_eq!(next(), "?");
        assert_eq!(next(), r#"Err(Busy { holder: "?" })"#);
        assert_eq!(next(), "true");
    }
}
