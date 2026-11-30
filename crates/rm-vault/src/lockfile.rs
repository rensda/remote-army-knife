//! Advisory lock file `<vault>.lock` naming the machine and process that has a vault open.
//!
//! It is only a hint for the UI ("in use by …"). It never blocks opening, because lock
//! files survive crashes and get copied around by cloud sync tools. Real protection
//! against lost updates is the conflict check in [`crate::UnlockedVault::save`].

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHolder {
    pub host: String,
    pub pid: u32,
}

pub fn lock_path(vault: &Path) -> PathBuf {
    let mut s: OsString = vault.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

pub fn read(vault: &Path) -> Option<LockHolder> {
    let text = fs::read_to_string(lock_path(vault)).ok()?;
    let mut lines = text.lines();
    let host = lines.next()?.trim().to_string();
    let pid = lines.next()?.trim().parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some(LockHolder { host, pid })
}

/// Name `host` (this computer, from the app's platform layer) and this process as holder.
pub fn write(vault: &Path, host: &str) -> io::Result<()> {
    fs::write(lock_path(vault), format!("{}\n{}\n", host, std::process::id()))
}

/// Remove the lock file if it is ours (`host`, this process). Errors are ignored: a stale
/// lock is harmless.
pub fn remove(vault: &Path, host: &str) {
    if read(vault).is_some_and(|h| h.pid == std::process::id() && h.host == host) {
        let _ = fs::remove_file(lock_path(vault));
    }
}
