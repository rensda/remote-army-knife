//! Notice a colleague's save on the shared vault file and take it over in the background.

use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rm_vault::{file_stamp, lockfile, now_ms, FileStamp};
use tauri::{AppHandle, Emitter, Manager};

use crate::commands::AppState;
use crate::service::{lock_host, RefreshOutcome, VaultService};

/// How often the vault file is looked at.
const INTERVAL: Duration = Duration::from_secs(3);

/// How often the own lock file is renewed while a vault is unlocked; other PCs count a lock
/// as held for three of these (`rm_vault::lockfile::FRESH_MS`).
const HEARTBEAT: Duration = Duration::from_secs(5 * 60);

/// What the UI is told after a poll.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// `vault-refreshed`: a colleague's save was taken over.
    Refreshed { by: Option<String>, at: i64 },
    /// `vault-password-changed`: the file needs the new master password.
    PasswordChanged,
    /// `vault-rolled-back`: the file was put back below this PC's high-water mark.
    RolledBack { file: u64, mark: u64 },
    /// `vault-save-problem`: after a repaired rollback the own change could not be written.
    SaveProblem { code: String },
}

/// The file's content if it differs from `last` (size or modification time) and can be
/// read. The stamp is taken before reading, so a write during the read is noticed by the
/// next poll. Any IO error (file missing, being replaced) is no news, nor is a file too large
/// to be a vault: only its size is looked at.
pub fn probe(path: &Path, last: Option<FileStamp>) -> Option<(Vec<u8>, FileStamp)> {
    let stamp = file_stamp(path).ok()?;
    if last == Some(stamp) {
        return None;
    }
    let bytes = rm_vault::read_vault_file(path).ok()?;
    Some((bytes, stamp))
}

/// One poll. The service lock is held only for the two short in-memory steps, never while
/// the file is read. `last_reported`: the file stamp for which a password change or a
/// rollback was reported already, so it is reported once per file state and not at every
/// poll.
pub fn tick(svc: &Mutex<VaultService>, last_reported: &mut Option<FileStamp>) -> Option<Event> {
    let (path, last) = svc.lock().unwrap_or_else(|e| e.into_inner()).watch_target()?;
    let (bytes, stamp) = probe(&path, last)?;
    let outcome = svc.lock().unwrap_or_else(|e| e.into_inner()).apply_refresh(&bytes, stamp).ok()?;
    let event = match outcome {
        RefreshOutcome::Unchanged => return None,
        RefreshOutcome::Updated { by } => return Some(Event::Refreshed { by, at: now_ms() }),
        RefreshOutcome::PasswordChanged => Event::PasswordChanged,
        RefreshOutcome::RolledBack { file, mark } => Event::RolledBack { file, mark },
        RefreshOutcome::SaveProblem { code } => return Some(Event::SaveProblem { code }),
    };
    if *last_reported == Some(stamp) {
        return None;
    }
    *last_reported = Some(stamp);
    Some(event)
}

/// Renew the open vault's lock file as of `now_ms` (`rm_vault::lockfile::heartbeat`). The
/// service lock is held only to ask for the path, never while the file is written; errors
/// are ignored, as a missing lock is only a missing hint.
pub fn heartbeat(svc: &Mutex<VaultService>, now_ms: i64) {
    heartbeat_with(svc, now_ms, || {});
}

/// [`heartbeat`], with `before_write` run between asking for the path and writing (where a
/// lock of the vault can happen). If the vault was locked or another one opened meanwhile,
/// the lock just written is removed again, so no lock outlives its vault.
pub(crate) fn heartbeat_with(svc: &Mutex<VaultService>, now_ms: i64, before_write: impl FnOnce()) {
    let Some(path) = svc.lock().unwrap_or_else(|e| e.into_inner()).lock_target() else { return };
    before_write();
    let wrote = lockfile::heartbeat(&path, lock_host(), now_ms).unwrap_or(false);
    if wrote && svc.lock().unwrap_or_else(|e| e.into_inner()).lock_target().as_deref() != Some(path.as_path()) {
        lockfile::remove(&path, lock_host());
    }
}

/// Start the poll thread.
pub fn spawn(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last_reported = None;
        let mut last_beat = Instant::now();
        loop {
            std::thread::sleep(INTERVAL);
            let state = app.state::<AppState>();
            if last_beat.elapsed() >= HEARTBEAT {
                heartbeat(&state.svc, now_ms());
                last_beat = Instant::now();
            }
            match tick(&state.svc, &mut last_reported) {
                Some(Event::Refreshed { by, at }) => {
                    let _ = app.emit("vault-refreshed", serde_json::json!({ "by": by, "at": at }));
                }
                Some(Event::PasswordChanged) => {
                    let _ = app.emit("vault-password-changed", ());
                }
                Some(Event::RolledBack { file, mark }) => {
                    let _ = app.emit("vault-rolled-back", serde_json::json!({ "file": file, "mark": mark }));
                }
                Some(Event::SaveProblem { code }) => {
                    let _ = app.emit("vault-save-problem", serde_json::json!({ "code": code, "who": null }));
                }
                None => {}
            }
            // A rollback repaired by the poll saves like a command does: the same notices.
            let (names, raised) = notices(&state.svc);
            if !names.is_empty() {
                let _ = app.emit("vault-restored", serde_json::json!({ "names": names }));
            }
            if raised {
                let _ = app.emit("vault-format-raised", ());
            }
        }
    });
}

/// What a save of the poll left to report (restored records, file converted to a newer
/// format), each only once; the commands report theirs the same way (`saving`).
fn notices(svc: &Mutex<VaultService>) -> (Vec<String>, bool) {
    let mut svc = svc.lock().unwrap_or_else(|e| e.into_inner());
    (svc.take_restored(), svc.take_format_raised())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::next_file_time;
    use rm_vault::KdfParams;
    use std::fs;

    #[test]
    fn probe_returns_nothing_for_an_unchanged_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.rmvault");
        fs::write(&p, b"abc").unwrap();
        let stamp = file_stamp(&p).unwrap();
        assert!(probe(&p, Some(stamp)).is_none());
        assert_eq!(probe(&p, None), Some((b"abc".to_vec(), stamp)));
    }

    #[test]
    fn probe_returns_bytes_after_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.rmvault");
        fs::write(&p, b"abc").unwrap();
        let old = file_stamp(&p).unwrap();
        fs::write(&p, b"abcdef").unwrap();
        let (bytes, stamp) = probe(&p, Some(old)).unwrap();
        assert_eq!(bytes, b"abcdef");
        assert_ne!(stamp, old);
    }

    #[test]
    fn probe_needs_no_service_lock() {
        // No service parameter: it works from path and stamp alone; a missing file is no news.
        let dir = tempfile::tempdir().unwrap();
        assert!(probe(&dir.path().join("missing.rmvault"), None).is_none());
    }

    #[test]
    fn probe_does_not_read_a_file_above_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.rmvault");
        fs::File::create(&p).unwrap().set_len(rm_vault::MAX_VAULT_BYTES + 1).unwrap();
        assert!(probe(&p, None).is_none());
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        mine: Mutex<VaultService>,
        theirs: VaultService,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.rmvault");
        let mut mine = VaultService::new(dir.path().join("data-a"), Some(KdfParams::MIN));
        mine.vault_create(&path, "master").unwrap();
        let mut theirs = VaultService::new(dir.path().join("data-b"), Some(KdfParams::MIN));
        theirs.vault_open(&path, "master").unwrap();
        Fixture { _dir: dir, mine: Mutex::new(mine), theirs }
    }

    fn vault_path(f: &Fixture) -> std::path::PathBuf {
        std::path::PathBuf::from(f.mine.lock().unwrap().vault_status().path.unwrap())
    }

    #[test]
    fn heartbeat_renews_the_own_lock() {
        let f = fixture();
        let path = vault_path(&f);
        lockfile::write_at(&path, lock_host(), 1).unwrap();
        heartbeat(&f.mine, 9_000_000_000);
        assert_eq!(lockfile::read(&path).unwrap().at, Some(9_000_000_000));
    }

    #[test]
    fn heartbeat_runs_with_an_unsaved_change() {
        // The poll skips a vault with an unsaved change; the lock must be renewed anyway.
        let f = fixture();
        let path = vault_path(&f);
        f.mine.lock().unwrap().mark_unsaved_for_test();
        lockfile::write_at(&path, lock_host(), 1).unwrap();
        heartbeat(&f.mine, 9_000_000_000);
        assert_eq!(lockfile::read(&path).unwrap().at, Some(9_000_000_000));
    }

    #[test]
    fn heartbeat_leaves_a_fresh_foreign_lock() {
        let f = fixture();
        let path = vault_path(&f);
        let now = rm_vault::now_ms();
        fs::write(lockfile::lock_path(&path), format!("OTHER-PC\n4242\n{now}\n")).unwrap();
        heartbeat(&f.mine, now + 60_000);
        let h = lockfile::read(&path).unwrap();
        assert_eq!((h.host.as_str(), h.at), ("OTHER-PC", Some(now)));
    }

    #[test]
    fn heartbeat_does_nothing_while_locked() {
        let f = fixture();
        let path = vault_path(&f);
        f.mine.lock().unwrap().vault_lock();
        let _ = fs::remove_file(lockfile::lock_path(&path));
        heartbeat(&f.mine, rm_vault::now_ms());
        assert_eq!(lockfile::read(&path), None);
    }

    #[test]
    fn a_lock_written_while_the_vault_was_locked_is_removed() {
        let f = fixture();
        let path = vault_path(&f);
        let _ = fs::remove_file(lockfile::lock_path(&path));
        heartbeat_with(&f.mine, rm_vault::now_ms(), || f.mine.lock().unwrap().vault_lock());
        assert_eq!(lockfile::read(&path), None);
    }

    #[test]
    fn heartbeat_survives_a_missing_folder() {
        let f = fixture();
        let path = vault_path(&f);
        let folder = path.parent().unwrap().to_path_buf();
        fs::remove_dir_all(&folder).unwrap();
        heartbeat(&f.mine, rm_vault::now_ms());
        assert!(!folder.exists());
    }

    #[test]
    fn tick_reports_a_colleagues_save_once() {
        let mut f = fixture();
        let mut pw = None;
        assert_eq!(tick(&f.mine, &mut pw), None, "nothing changed yet");
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        let Some(Event::Refreshed { by, at }) = tick(&f.mine, &mut pw) else { panic!("expected a refresh") };
        assert!(by.is_some() && at > 0);
        assert_eq!(f.mine.lock().unwrap().tree().unwrap().folders.len(), 1);
        assert_eq!(tick(&f.mine, &mut pw), None, "the same file is not reported again");
    }

    /// Whether the next poll reads the file.
    fn reads(f: &Fixture) -> bool {
        let (path, last) = f.mine.lock().unwrap().watch_target().unwrap();
        probe(&path, last).is_some()
    }

    #[test]
    fn a_damaged_file_is_not_read_at_every_poll() {
        let mut f = fixture();
        let mut seen = None;
        let path = vault_path(&f);
        let good = fs::read(&path).unwrap();
        fs::write(&path, b"not a vault").unwrap();
        // A few times: it may be half written, and the clock of a share may be coarse.
        for _ in 0..3 {
            assert!(reads(&f));
            assert_eq!(tick(&f.mine, &mut seen), None);
        }
        assert!(!reads(&f), "given up until it changes");
        // The state in memory is kept, and the difference still counts for a save.
        assert!(f.mine.lock().unwrap().folder_save(None, None, "Meins".into(), None, None).is_err());

        fs::write(&path, &good).unwrap();
        assert!(reads(&f));
        next_file_time();
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
        assert!(!reads(&f), "taken over");
        next_file_time();
        f.theirs.folder_save(None, None, "Neuer".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })), "the poll goes on as before");
    }

    #[test]
    fn a_file_with_another_password_or_put_back_is_not_read_at_every_poll() {
        for put_back in [false, true] {
            let mut f = fixture();
            let mut seen = None;
            let path = vault_path(&f);
            next_file_time();
            if put_back {
                let older = fs::read(&path).unwrap();
                f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
                assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
                next_file_time();
                fs::write(&path, &older).unwrap();
            } else {
                f.theirs.vault_change_password("master", "neu").unwrap();
            }
            for i in 0..3 {
                assert!(reads(&f));
                assert_eq!(tick(&f.mine, &mut seen).is_some(), i == 0, "reported once");
            }
            assert!(!reads(&f), "put_back={put_back}");
            // The user goes on, and the poll with the next change of the file.
            next_file_time();
            if put_back {
                f.mine.lock().unwrap().vault_write_back().unwrap();
            } else {
                f.mine.lock().unwrap().vault_reopen("neu").unwrap();
            }
            assert_eq!(tick(&f.mine, &mut seen), None);
            assert!(!reads(&f), "the own state");
            f.theirs.vault_reload(if put_back { "master" } else { "neu" }).unwrap();
            next_file_time();
            f.theirs.folder_save(None, None, "Neuer".into(), None, None).unwrap();
            assert!(reads(&f), "put_back={put_back}");
        }
    }

    #[test]
    fn a_refused_file_put_back_right_after_the_write_back_is_read_again() {
        let mut f = fixture();
        let mut seen = None;
        let path = vault_path(&f);
        let older = (fs::read(&path).unwrap(), fs::metadata(&path).unwrap().modified().unwrap());
        // The same bytes with the same time, as a copy in Explorer or `cp -p` gives them.
        let put_back = || {
            fs::write(&path, &older.0).unwrap();
            fs::File::options().write(true).open(&path).unwrap().set_modified(older.1).unwrap();
        };
        next_file_time();
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
        put_back();
        for _ in 0..3 {
            tick(&f.mine, &mut seen);
        }
        assert!(!reads(&f), "given up");
        f.mine.lock().unwrap().vault_write_back().unwrap();
        assert!(!f.mine.lock().unwrap().vault_status().unsaved);
        put_back();
        assert!(reads(&f));
        tick(&f.mine, &mut seen);
        assert!(f.mine.lock().unwrap().vault_status().unsaved, "the newer state is only on this PC again");
    }

    #[test]
    fn password_changed_is_reported_once() {
        let mut f = fixture();
        let mut pw = None;
        f.theirs.vault_change_password("master", "neu").unwrap();
        assert_eq!(tick(&f.mine, &mut pw), Some(Event::PasswordChanged));
        assert_eq!(tick(&f.mine, &mut pw), None);
        assert_eq!(tick(&f.mine, &mut pw), None);
        // the vault is still usable and the user continues with the new password
        f.mine.lock().unwrap().vault_reopen("neu").unwrap();
        assert_eq!(tick(&f.mine, &mut pw), None);
        // and what the colleague saves next arrives again, without a save here in between
        next_file_time();
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut pw), Some(Event::Refreshed { .. })));
        assert_eq!(f.mine.lock().unwrap().tree().unwrap().folders.len(), 1);
    }

    #[test]
    fn rollback_event_is_reported_once() {
        let mut f = fixture();
        let mut seen = None;
        let path = std::path::PathBuf::from(f.mine.lock().unwrap().vault_status().path.unwrap());
        let older = fs::read(&path).unwrap();
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
        let mark = rm_vault::peek(&fs::read(&path).unwrap()).unwrap().revision;

        next_file_time();
        fs::write(&path, &older).unwrap();
        let file = rm_vault::peek(&older).unwrap().revision;

        assert_eq!(tick(&f.mine, &mut seen), Some(Event::RolledBack { file, mark }));
        assert_eq!(tick(&f.mine, &mut seen), None);
        assert_eq!(tick(&f.mine, &mut seen), None);
        assert_eq!(f.mine.lock().unwrap().tree().unwrap().folders.len(), 1, "the newer state stays in memory");
        // Written back: nothing is reported again, and the colleague takes it over.
        f.mine.lock().unwrap().vault_write_back().unwrap();
        assert_eq!(tick(&f.mine, &mut seen), None);
        let stamp = file_stamp(&path).unwrap();
        let out = f.theirs.apply_refresh(&fs::read(&path).unwrap(), stamp).unwrap();
        assert!(matches!(out, RefreshOutcome::Updated { .. }), "{out:?}");
    }

    #[test]
    fn after_a_rollback_the_colleagues_repair_is_reported_as_a_refresh() {
        let mut f = fixture();
        let mut seen = None;
        let path = std::path::PathBuf::from(f.mine.lock().unwrap().vault_status().path.unwrap());
        let older = fs::read(&path).unwrap();
        f.theirs.folder_save(None, None, "Neu".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
        next_file_time();
        fs::write(&path, &older).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::RolledBack { .. })));
        let stamp = file_stamp(&path).unwrap();
        let out = f.theirs.apply_refresh(&older, stamp).unwrap();
        assert!(matches!(out, RefreshOutcome::RolledBack { .. }), "{out:?}");

        // The colleague writes back; the poll here takes it over and says so.
        f.theirs.vault_write_back().unwrap();
        f.theirs.folder_save(None, None, "Danach".into(), None, None).unwrap();
        assert!(matches!(tick(&f.mine, &mut seen), Some(Event::Refreshed { .. })));
        assert_eq!(f.mine.lock().unwrap().tree().unwrap().folders.len(), 2);
        assert!(!f.mine.lock().unwrap().vault_status().unsaved);
        assert_eq!(tick(&f.mine, &mut seen), None);
    }
}
