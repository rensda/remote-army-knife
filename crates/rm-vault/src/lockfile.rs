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

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// A lock whose time is at most this far from now (either way, for clocks that differ)
/// counts as held: three missed renewals of five minutes.
pub const FRESH_MS: i64 = 15 * 60 * 1000;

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

pub fn read(vault: &Path) -> Option<LockHolder> {
    let text = fs::read_to_string(lock_path(vault)).ok()?;
    let mut lines = text.lines().map(str::trim);
    let host = lines.next()?.to_string();
    let pid = lines.next()?.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    let at = lines.next().and_then(|l| l.parse::<i64>().ok()).filter(|&t| t > 0);
    Some(LockHolder { host, pid, at })
}

/// Name `host` (this computer, from the app's platform layer) and this process as holder,
/// as of now.
pub fn write(vault: &Path, host: &str) -> io::Result<()> {
    write_at(vault, host, crate::now_ms())
}

/// Name `host` and this process as holder, as of `at_ms`.
pub fn write_at(vault: &Path, host: &str, at_ms: i64) -> io::Result<()> {
    fs::write(lock_path(vault), format!("{}\n{}\n{}\n", host, std::process::id(), at_ms))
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

/// The lock file's modification time (Unix ms), if it exists.
pub fn modified_ms(vault: &Path) -> Option<i64> {
    let modified = fs::metadata(lock_path(vault)).ok()?.modified().ok()?;
    Some(modified.duration_since(UNIX_EPOCH).ok()?.as_millis() as i64)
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
