use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use rm_vault::lockfile::{self, Freshness, LockHolder, FRESH_MS};

const NOW: i64 = 10_000_000_000;

fn vault() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("v.rmvault");
    (dir, p)
}

fn put(p: &std::path::Path, text: &str) {
    fs::write(lockfile::lock_path(p), text).unwrap();
}

fn holder(at: Option<i64>) -> LockHolder {
    LockHolder { host: "X".into(), pid: 1, at }
}

#[test]
fn write_puts_host_pid_and_time_on_three_lines() {
    let (_d, p) = vault();
    let me = std::process::id();
    lockfile::write_at(&p, "PC-01", 1_000).unwrap();
    assert_eq!(fs::read_to_string(lockfile::lock_path(&p)).unwrap(), format!("PC-01\n{me}\n1000\n"));
    assert_eq!(lockfile::read(&p), Some(LockHolder { host: "PC-01".into(), pid: me, at: Some(1_000) }));
}

#[test]
fn write_uses_the_current_time() {
    let (_d, p) = vault();
    let before = rm_vault::now_ms();
    lockfile::write(&p, "PC-01").unwrap();
    let at = lockfile::read(&p).unwrap().at.unwrap();
    assert!(at >= before && at <= rm_vault::now_ms(), "{at}");
}

#[test]
fn read_accepts_the_two_line_lock_of_rak_1_7() {
    let (_d, p) = vault();
    put(&p, "X\n1\n");
    assert_eq!(lockfile::read(&p), Some(holder(None)));
}

#[test]
fn read_accepts_crlf() {
    let (_d, p) = vault();
    put(&p, "X\r\n1\r\n1000\r\n");
    assert_eq!(lockfile::read(&p), Some(holder(Some(1_000))));
}

#[test]
fn a_bad_time_counts_as_none() {
    let (_d, p) = vault();
    for third in ["abc", "0", "-5", ""] {
        put(&p, &format!("X\n1\n{third}\n"));
        assert_eq!(lockfile::read(&p), Some(holder(None)), "third line {third:?}");
    }
}

#[test]
fn freshness_has_a_15_minute_window_both_ways() {
    assert_eq!(FRESH_MS, 15 * 60 * 1000);
    assert_eq!(lockfile::freshness(&holder(Some(NOW)), NOW), Freshness::Open);
    assert_eq!(lockfile::freshness(&holder(Some(NOW - FRESH_MS)), NOW), Freshness::Open);
    assert_eq!(lockfile::freshness(&holder(Some(NOW - FRESH_MS - 1)), NOW), Freshness::Stale);
    assert_eq!(lockfile::freshness(&holder(Some(NOW + FRESH_MS)), NOW), Freshness::Open);
    assert_eq!(lockfile::freshness(&holder(Some(NOW + FRESH_MS + 1)), NOW), Freshness::Stale);
    assert_eq!(lockfile::freshness(&holder(None), NOW), Freshness::Legacy);
}

#[test]
fn is_mine_needs_this_host_and_this_process() {
    let me = std::process::id();
    let h = |host: &str, pid| LockHolder { host: host.into(), pid, at: Some(NOW) };
    assert!(lockfile::is_mine(&h("PC-01", me), "PC-01"));
    assert!(!lockfile::is_mine(&h("PC-01", me + 1), "PC-01"));
    assert!(!lockfile::is_mine(&h("PC-02", me), "PC-01"));
}

#[test]
fn heartbeat_writes_a_missing_lock() {
    let (_d, p) = vault();
    assert!(lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    let h = lockfile::read(&p).unwrap();
    assert_eq!((h.host.as_str(), h.at), ("PC-01", Some(NOW)));
}

#[test]
fn heartbeat_renews_the_own_lock() {
    let (_d, p) = vault();
    lockfile::write_at(&p, "PC-01", 1).unwrap();
    assert!(lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    assert_eq!(lockfile::read(&p).unwrap().at, Some(NOW));
}

#[test]
fn heartbeat_leaves_a_fresh_foreign_lock() {
    let (_d, p) = vault();
    let text = format!("OTHER\n4242\n{}\n", NOW - 60_000);
    put(&p, &text);
    assert!(!lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    assert_eq!(fs::read_to_string(lockfile::lock_path(&p)).unwrap(), text);
}

#[test]
fn heartbeat_leaves_a_fresh_lock_of_another_process_on_this_host() {
    let (_d, p) = vault();
    let text = format!("PC-01\n{}\n{NOW}\n", std::process::id() + 1);
    put(&p, &text);
    assert!(!lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    assert_eq!(fs::read_to_string(lockfile::lock_path(&p)).unwrap(), text);
}

#[test]
fn heartbeat_replaces_a_stale_foreign_lock() {
    let (_d, p) = vault();
    put(&p, &format!("OTHER\n4242\n{}\n", NOW - FRESH_MS - 1));
    assert!(lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    let h = lockfile::read(&p).unwrap();
    assert_eq!((h.host.as_str(), h.at), ("PC-01", Some(NOW)));
}

#[test]
fn heartbeat_leaves_a_legacy_foreign_lock() {
    // Our own unlock overwrites any lock, so a two-line lock found later was written after
    // that by RAK 1.7 or older, which has the vault open now: its warning must stay.
    let (_d, p) = vault();
    put(&p, "OTHER\n4242\n");
    assert!(!lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    assert_eq!(fs::read_to_string(lockfile::lock_path(&p)).unwrap(), "OTHER\n4242\n");
}

#[test]
fn a_time_from_2100_on_counts_as_none() {
    // A time the UI cannot show (`9e18`) must not reach it: anybody who can write to the
    // shared folder can put one there.
    let (_d, p) = vault();
    for third in ["4102444800000", "9000000000000000000"] {
        put(&p, &format!("X\n1\n{third}\n"));
        assert_eq!(lockfile::read(&p), Some(holder(None)), "third line {third:?}");
    }
    put(&p, "X\n1\n4102444799999\n");
    assert_eq!(lockfile::read(&p), Some(holder(Some(4_102_444_799_999))));
}

#[test]
fn read_looks_at_the_first_4_kib_only() {
    let (_d, p) = vault();
    put(&p, &format!("{}\n1\n", "H".repeat(5000)));
    assert_eq!(lockfile::read(&p), None);
    put(&p, &format!("X\n1\n1000\n{}", "j".repeat(10_000)));
    assert_eq!(lockfile::read(&p), Some(holder(Some(1_000))));
}

#[test]
fn write_leaves_no_temp_file() {
    let (d, p) = vault();
    lockfile::write_at(&p, "PC-01", NOW).unwrap();
    lockfile::write_at(&p, "PC-01", NOW + 1).unwrap();
    let names: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, [lockfile::lock_path(&p).file_name().unwrap().to_owned()]);
}

/// Make the lock file of `p` a symbolic link to a file outside the vault folder.
#[cfg(unix)]
fn link_lock_to_outside(p: &std::path::Path, content: &str) -> (tempfile::TempDir, PathBuf) {
    let other = tempfile::tempdir().unwrap();
    let target = other.path().join("precious.txt");
    fs::write(&target, content).unwrap();
    std::os::unix::fs::symlink(&target, lockfile::lock_path(p)).unwrap();
    (other, target)
}

#[cfg(unix)]
fn lock_is_a_plain_file(p: &std::path::Path) -> bool {
    fs::symlink_metadata(lockfile::lock_path(p)).unwrap().file_type().is_file()
}

#[cfg(unix)]
#[test]
fn write_replaces_a_symlinked_lock_instead_of_writing_through_it() {
    let (_d, p) = vault();
    let (_o, target) = link_lock_to_outside(&p, "precious\n");
    lockfile::write_at(&p, "PC-01", NOW).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "precious\n");
    assert!(lock_is_a_plain_file(&p));
    assert_eq!(lockfile::read(&p).unwrap().at, Some(NOW));
}

#[cfg(unix)]
#[test]
fn heartbeat_replaces_a_symlinked_lock_instead_of_writing_through_it() {
    let (_d, p) = vault();
    let (_o, target) = link_lock_to_outside(&p, "precious\n");
    assert!(lockfile::heartbeat(&p, "PC-01", NOW).unwrap());
    assert_eq!(fs::read_to_string(&target).unwrap(), "precious\n");
    assert!(lock_is_a_plain_file(&p));
}

#[cfg(unix)]
#[test]
fn a_symlinked_lock_counts_as_none() {
    // Even one that points at a well-formed, fresh lock: only a plain file is a lock.
    let (_d, p) = vault();
    let (_o, _target) = link_lock_to_outside(&p, &format!("OTHER\n4242\n{NOW}\n"));
    assert_eq!(lockfile::read(&p), None);
    assert_eq!(lockfile::modified_ms(&p), None);
}

#[test]
fn modified_ms_from_2100_on_counts_as_none() {
    let (_d, p) = vault();
    put(&p, "X\n1\n");
    let f = fs::File::options().write(true).open(lockfile::lock_path(&p)).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_millis(4_102_444_800_000)).unwrap();
    drop(f);
    assert_eq!(lockfile::modified_ms(&p), None);
}

#[test]
fn modified_ms_is_the_lock_files_time() {
    let (_d, p) = vault();
    assert_eq!(lockfile::modified_ms(&p), None);
    put(&p, "X\n1\n");
    let f = fs::File::options().write(true).open(lockfile::lock_path(&p)).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000)).unwrap();
    drop(f);
    assert_eq!(lockfile::modified_ms(&p), Some(1_700_000_000_000));
}

/// Somebody swaps the lock for a named pipe and back all the time, also right after a look at it.
/// Opening a pipe waits for its other end, and RAK reads the lock while it locks the vault.
#[cfg(unix)]
#[test]
fn a_pipe_swapped_in_for_the_lock_is_not_waited_for() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (d, p) = vault();
    let (plain, pipe, next) = (d.path().join("plain"), d.path().join("pipe"), d.path().join("next"));
    fs::write(&plain, "X\n1\n").unwrap();
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
    put(&p, "X\n1\n");
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let (stopped, lock) = (stop.clone(), lockfile::lock_path(&p));
    let swapping = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            for from in [&pipe, &plain] {
                fs::hard_link(from, &next).unwrap();
                fs::rename(&next, &lock).unwrap();
            }
        }
    });
    // On another thread, so a wait fails the test instead of hanging it.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let end = std::time::Instant::now() + Duration::from_secs(1);
        let mut read = 0;
        while std::time::Instant::now() < end {
            read += usize::from(lockfile::read(&p).is_some());
        }
        tx.send(read)
    });
    let read = rx.recv_timeout(Duration::from_secs(20));
    stop.store(true, Ordering::Relaxed);
    swapping.join().unwrap();
    assert!(read.expect("it waits") > 0);
}
