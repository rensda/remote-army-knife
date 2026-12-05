//! Advisory lock file `<vault>.lock` naming the machine and process that has a vault open,
//! and when it last said so.
//!
//! Format: `<host>\n<pid>\n<unix ms>\n`. RAK up to 1.7 wrote only the first two lines; readers
//! accept both. The holder renews the time while the vault stays open ([`heartbeat`]), so a
//! lock whose time is far from now was left behind by a PC that crashed, was switched off or
//! whose cloud sync never removed it.
//!
//! It is only a hint for the UI ("in use by …"). It never blocks opening, because lock
//! files survive crashes and get copied around by cloud sync tools. Real protection
//! against lost updates is the conflict check in [`crate::UnlockedVault::save`].
//!
//! Anybody who can write to the shared folder can put anything at the lock's place, without
//! the master password. So only a plain file counts as a lock (a symbolic link never does),
//! only its first [`MAX_LOCK_BYTES`] are read, a time from [`LATEST_MS`] on counts as none,
//! and writing replaces whatever is there through a rename instead of writing into it.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// A lock whose time is at most this far from now (either way, for clocks that differ)
/// counts as held: three missed renewals of five minutes.
pub const FRESH_MS: i64 = 15 * 60 * 1000;

/// A lock is a few dozen bytes; nothing beyond this many is read.
pub const MAX_LOCK_BYTES: u64 = 4096;

/// 2100-01-01 UTC (Unix ms). A lock time or file time from here on is no real one, and the UI
/// cannot show every such value (`9e18` is beyond a JavaScript date): it counts as none.
pub const LATEST_MS: i64 = 4_102_444_800_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHolder {
    pub host: String,
    pub pid: u32,
    /// When the holder last wrote the lock (Unix ms); `None` for a lock of RAK 1.7 or older.
    pub at: Option<i64>,
}

/// How much a lock says about its holder now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Renewed within [`FRESH_MS`]: the vault is open there.
    Open,
    /// Not renewed for longer: left behind.
    Stale,
    /// Written without a time (RAK 1.7 or older), which never renews it: its age says nothing.
    Legacy,
}

pub fn lock_path(vault: &Path) -> PathBuf {
    let mut s: OsString = vault.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// A lock or file time worth showing: after 1970 and before [`LATEST_MS`].
fn plausible(t: i64) -> bool {
    t > 0 && t < LATEST_MS
}

/// The lock file of `vault` if it is a plain file. A symbolic link is never a lock: one in the
/// shared folder can point anywhere on the reader's PC.
fn plain_lock(vault: &Path) -> Option<PathBuf> {
    let path = lock_path(vault);
    fs::symlink_metadata(&path).ok()?.file_type().is_file().then_some(path)
}

pub fn read(vault: &Path) -> Option<LockHolder> {
    let mut bytes = Vec::new();
    fs::File::open(plain_lock(vault)?).ok()?.take(MAX_LOCK_BYTES).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().map(str::trim);
    let host = lines.next()?.to_string();
    let pid = lines.next()?.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    let at = lines.next().and_then(|l| l.parse::<i64>().ok()).filter(|&t| plausible(t));
    Some(LockHolder { host, pid, at })
}

/// Name `host` (this computer, from the app's platform layer) and this process as holder,
/// as of now.
pub fn write(vault: &Path, host: &str) -> io::Result<()> {
    write_at(vault, host, crate::now_ms())
}

/// Name `host` and this process as holder, as of `at_ms`. Written like the vault, to a temp
/// file renamed over the lock: the rename replaces a symbolic link at the lock's place instead
/// of writing to its target.
pub fn write_at(vault: &Path, host: &str, at_ms: i64) -> io::Result<()> {
    let text = format!("{}\n{}\n{}\n", host, std::process::id(), at_ms);
    crate::store::write_atomic(&lock_path(vault), text.as_bytes())
}

/// Remove the lock file if it is ours (`host`, this process). Errors are ignored: a stale
/// lock is harmless.
pub fn remove(vault: &Path, host: &str) {
    if read(vault).is_some_and(|h| is_mine(&h, host)) {
        let _ = fs::remove_file(lock_path(vault));
    }
}

pub fn freshness(holder: &LockHolder, now_ms: i64) -> Freshness {
    match holder.at {
        None => Freshness::Legacy,
        Some(at) if (now_ms - at).abs() <= FRESH_MS => Freshness::Open,
        Some(_) => Freshness::Stale,
    }
}

/// The lock file's modification time (Unix ms), if it is a plain file with a time after 1970
/// and before [`LATEST_MS`].
pub fn modified_ms(vault: &Path) -> Option<i64> {
    let modified = fs::symlink_metadata(plain_lock(vault)?).ok()?.modified().ok()?;
    let ms = i64::try_from(modified.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
    plausible(ms).then_some(ms)
}

/// Does the lock name this process on `host`?
pub fn is_mine(holder: &LockHolder, host: &str) -> bool {
    holder.host == host && holder.pid == std::process::id()
}

/// Renew our lock while the vault is open. Writes (and returns `true`) when there is no lock,
/// it is ours, or it is stale. A fresh lock of another holder is left as it is, and so is a
/// lock without a time: our unlock overwrote whatever was there, so it was written since by
/// RAK 1.7 or older, which has the vault open and never renews it.
pub fn heartbeat(vault: &Path, host: &str, now_ms: i64) -> io::Result<bool> {
    let take = match read(vault) {
        None => true,
        Some(h) => is_mine(&h, host) || freshness(&h, now_ms) == Freshness::Stale,
    };
    if take {
        write_at(vault, host, now_ms)?;
    }
    Ok(take)
}
