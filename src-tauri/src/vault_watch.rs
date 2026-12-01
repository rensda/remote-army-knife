//! Notice a colleague's save on the shared vault file and take it over in the background.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use rm_vault::{file_stamp, now_ms, FileStamp};
use tauri::{AppHandle, Emitter, Manager};

use crate::commands::AppState;
use crate::service::{RefreshOutcome, VaultService};

/// How often the vault file is looked at.
const INTERVAL: Duration = Duration::from_secs(3);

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
/// next poll. Any IO error (file missing, being replaced) is no news.
pub fn probe(path: &Path, last: Option<FileStamp>) -> Option<(Vec<u8>, FileStamp)> {
    let stamp = file_stamp(path).ok()?;
    if last == Some(stamp) {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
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

/// Start the poll thread.
pub fn spawn(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last_reported = None;
        loop {
            std::thread::sleep(INTERVAL);
            let state = app.state::<AppState>();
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
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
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
