//! Session recording (terminal logs).

use super::*;

/// One question about a recording folder at a time. Not [`crate::hostkeys::TRUST_TURN`]: a
/// question about a folder left open must not keep other connections waiting for theirs.
static LOG_DIR_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Text of the core's own question before recordings go to a folder that the vault names for
/// the session and this PC has not allowed (German, English).
pub fn log_dir_question(q: &crate::service::LogDirQuestion) -> String {
    let (name, by) = (dialog_text(&q.name, DIALOG_NAME_MAX), dialog_text(&q.changed_by, DIALOG_NAME_MAX));
    // In full: the end of a path matters most.
    let dir = dialog_text(&q.dir, usize::MAX);
    let (de, en) = match dir == q.dir {
        true => ("", ""),
        false => (
            "\nAchtung: Der Name des Ordners enthält unsichtbare Zeichen.",
            "\nWarning: the name of the folder contains invisible characters.",
        ),
    };
    // A vault of one person does not say who changed a session.
    let (by_de, by_en) = match by.as_str() {
        "?" => Default::default(),
        by => (format!("\nSitzung zuletzt geändert von: {by}"), format!("\nSession last changed by: {by}")),
    };
    format!(
        "Aufzeichnungen der Sitzung „{name}“ in diesem Ordner speichern?\n{dir}{de}{by_de}\n\n\
         Der Ordner steht im Tresor. Wer ihn lesen kann, liest alles mit, was die Sitzung anzeigt. Bis Sie zustimmen, \
         zeichnet RAK im Standardordner dieses PCs auf.\n\n\
         Save the recordings of the session \"{name}\" in this folder?\n{dir}{en}{by_en}\n\n\
         The folder is set in the vault. Whoever can read it can read everything the session shows. Until you agree, \
         RAK records to the default folder of this PC."
    )
}

/// Whether an answer about a recording folder is remembered. A yes always is ([`native_confirm`]
/// takes none that came too early); a no right after the question could be read (`open`) was typed
/// for the terminal (Enter) or meant for the dialog on top, so the next recording asks again.
fn log_dir_answer(yes: bool, open: Duration) -> Option<bool> {
    (yes || open >= YES_AFTER).then_some(yes)
}

/// The recording `path` of `tab` runs in the default folder because the session's own one is not
/// allowed on this PC yet: ask (`ask` shows the text; `None`: no answer to remember) and, if
/// the user agrees, go on with it there. The connection and the recording do not wait for
/// this. Answered meanwhile (another tab, the connection before), it is not asked again.
async fn settle_log_dir<F>(state: &AppState, tab: &str, session_id: &str, path: &Path, ask: impl FnOnce(String) -> F)
where
    F: std::future::Future<Output = Option<bool>>,
{
    let _turn = LOG_DIR_TURN.lock().await;
    // Over already, or the vault is locked: the next recording asks.
    if !state.logs.records_to(tab, path) {
        return;
    }
    let Ok(question) = state.svc().session_log_dir_question(session_id) else { return };
    if let Some(q) = question {
        let Some(allowed) = ask(log_dir_question(&q)).await else { return };
        if state.svc().session_log_dir_answer(&q, allowed).is_err() {
            return;
        }
    }
    let dir = state.svc().session_log_dir(session_id);
    if let Ok(Some(dir)) = dir {
        let _ = state.logs.move_to(tab, path, &dir);
    }
}

/// Open the recording file of `tab` in `dir`, unless its window was closed meanwhile (the folder
/// dialog stays open without it): `log.cancelled`.
fn open_log(
    state: &AppState,
    tab: &str,
    target: &crate::terminal_log::LogTarget,
    dir: &Path,
    secrets: Vec<Zeroizing<String>>,
) -> Res<PathBuf> {
    let started = state.logs.start(tab, target, dir, secrets, crate::platform::local_time(), env!("CARGO_PKG_VERSION"));
    let path = started.map_err(|_| CommandError::new("log.start_failed"))?;
    // Only now: a window that closes from here on finds the recording.
    if !state.window_open(&target.window) {
        state.logs.stop(tab, "tab closed", crate::platform::local_time());
        return Err(CommandError::new("log.cancelled"));
    }
    Ok(path)
}

/// The part of [`terminal_log_start`] without windows: `pick` shows the folder dialog, opened in
/// the folder it gets (`None`: cancelled). Returns the file, and whether the session's own
/// folder still has to be asked about.
async fn start_log<F>(
    state: &AppState,
    tab_id: &str,
    target: &crate::terminal_log::LogTarget,
    choose_folder: bool,
    pick: impl FnOnce(PathBuf) -> F,
) -> Res<(PathBuf, bool)>
where
    F: std::future::Future<Output = Option<PathBuf>>,
{
    let check_unlocked = || match state.svc().vault_status().unlocked {
        true => Ok(()),
        false => Err(CommandError::locked()),
    };
    // Also for a tab without a session, which needs nothing from the vault.
    check_unlocked()?;
    let (dir, unanswered, secrets, name) = match target.session_id.as_deref() {
        Some(id) => {
            let svc = state.svc();
            let detail = svc.session_get(id)?;
            let unanswered = !choose_folder && svc.session_log_dir_question(id)?.is_some();
            (svc.session_log_dir(id)?, unanswered, svc.session_log_secrets(id)?, Some(detail.summary.name))
        }
        None => (None, false, Vec::new(), None),
    };
    let default_dir = dir.unwrap_or_else(|| state.log_dir.lock().unwrap_or_else(|e| e.into_inner()).clone());
    let dir = if choose_folder {
        let start = state.last_log_pick.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(default_dir);
        let Some(picked) = pick(start).await else {
            return Err(CommandError::new("log.cancelled"));
        };
        // The dialog stays open when the vault locks.
        check_unlocked()?;
        *state.last_log_pick.lock().unwrap_or_else(|e| e.into_inner()) = Some(picked.clone());
        picked
    } else {
        default_dir
    };
    let target = crate::terminal_log::LogTarget { session_name: name.or(target.session_name.clone()), ..target.clone() };
    Ok((open_log(state, tab_id, &target, &dir, secrets)?, unanswered))
}

/// Start recording a terminal tab. The folder is the session's, if this PC allowed it, or the
/// default folder, or — with `choose_folder` ("Start Session Log" from the tab menu) — the one
/// the user picks in a native dialog opened here: a path never comes from the UI. A folder of
/// the session that nobody at this PC set or allowed is asked about in a native dialog while
/// the recording already runs ([`settle_log_dir`]). The stored secrets of the session are
/// masked in every line. Refused while the vault is locked: a recording started then would write
/// down what the lock screen hides (one that already runs goes on, see [`AppState::lock_vault`]).
#[tauri::command]
pub async fn terminal_log_start(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    target: crate::terminal_log::LogTarget,
    choose_folder: bool,
) -> Res<String> {
    let pick = |start: PathBuf| {
        let _ = std::fs::create_dir_all(&start);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut dialog = app.dialog().file().set_directory(&start);
        if let Some(w) = main_window(&app) {
            dialog = dialog.set_parent(&w);
        }
        dialog.pick_folder(move |r| {
            native_dialog_closed();
            let _ = tx.send(r);
        });
        async { rx.await.ok().flatten().and_then(|p| p.into_path().ok()) }
    };
    let target = crate::terminal_log::LogTarget { window: window.label().to_string(), ..target };
    let (path, unanswered) = start_log(&state, &tab_id, &target, choose_folder, pick).await?;
    if let (true, Some(id)) = (unanswered, target.session_id) {
        let (app, path) = (app.clone(), path.clone());
        tauri::async_runtime::spawn(async move {
            let ask = |text: String| async {
                let (yes, open) = native_answer(&app, Some(&window), text, "Hier aufzeichnen", "Standardordner").await;
                log_dir_answer(yes, open)
            };
            settle_log_dir(&app.state::<AppState>(), &tab_id, &id, &path, ask).await;
        });
    }
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command(async)]
pub fn terminal_log_write(state: State<'_, AppState>, tab_id: String, lines: Vec<crate::terminal_log::LogLine>) -> Res<()> {
    state.log_write(&tab_id, &lines).map_err(|_| CommandError::new("log.write_failed"))
}

/// `reason`: "disconnected", "closed" (tab closed) or "stopped" (by the user).
#[tauri::command(async)]
pub fn terminal_log_stop(state: State<'_, AppState>, tab_id: String, reason: String) {
    let text = match reason.as_str() {
        "disconnected" => "disconnected",
        "closed" => "tab closed",
        _ => "recording stopped",
    };
    state.logs.stop(&tab_id, text, crate::platform::local_time());
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_vault::KdfParams;

    #[test]
    fn a_password_changed_during_a_recording_is_masked_too() {
        use crate::dto::{AuthInput, AuthKind, CredentialInput, CredentialSaveResult, SessionInput, SessionOptionsDto};
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.create_vault(&dir.path().join("v.rmvault"), "pw", state.locks_so_far()).unwrap();
        let cred_input = |id: Option<String>, pw: &str| CredentialInput {
            id,
            name: "A".into(),
            username: "u".into(),
            password: Some(pw.into()),
            notes: String::new(),
            allow_duplicate: false,
            base_modified_ms: None,
            overwrite: false,
        };
        let CredentialSaveResult::Saved { id: cred } = state.svc().credential_save(cred_input(None, "Altes-Geheimnis")).unwrap()
        else {
            panic!()
        };
        let session = state
            .svc()
            .session_save(SessionInput {
                id: None,
                folder_id: None,
                name: "s".into(),
                protocol: rm_vault::Protocol::Ssh,
                host: "h".into(),
                port: 22,
                username: None,
                favorite: false,
                notes: String::new(),
                auth: AuthInput {
                    kind: AuthKind::Credential,
                    password: None,
                    private_key: None,
                    passphrase: None,
                    credential_id: Some(cred.clone()),
                },
                options: SessionOptionsDto::default(),
                base_modified_ms: None,
                overwrite: false,
                shown: None,
                picked_jump: None,
            })
            .unwrap();
        let target = crate::terminal_log::LogTarget {
            session_id: Some(session.clone()),
            session_name: None,
            protocol: "ssh".into(),
            host: "h".into(),
            port: 22,
            user: None,
            window: "main".into(),
        };
        let at = crate::platform::local_time();
        let secrets = state.svc().session_log_secrets(&session).unwrap();
        let path = state.logs.start("t1", &target, dir.path(), secrets, at, "1.1.0").unwrap();
        state.svc().credential_save(cred_input(Some(cred), "Neues-Geheimnis")).unwrap();
        state.log_write("t1", &["Neues-Geheimnis".into(), "Altes-Geheimnis".into()]).unwrap();
        state.logs.stop("t1", "disconnected", at);
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains("Geheimnis"), "{text}");
    }

    /// An open team vault with a Telnet session "tel" whose recording folder a colleague set.
    struct Recorded {
        dir: tempfile::TempDir,
        state: AppState,
        session: String,
        /// The colleague's folder, and the default one of this PC.
        folder: PathBuf,
        default: PathBuf,
    }

    fn colleagues_folder() -> Recorded {
        use crate::dto::{AuthInput, AuthKind, SessionInput, SessionOptionsDto};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.rmvault");
        let (folder, default) = (dir.path().join("shared"), dir.path().join("logs"));
        std::fs::create_dir(&folder).unwrap();
        let mut colleague = VaultService::new(dir.path().join("data-colleague"), Some(KdfParams::MIN));
        colleague.vault_create(&path, "pw").unwrap();
        let options =
            SessionOptionsDto { log_enabled: true, log_dir: Some(folder.to_string_lossy().into_owned()), ..Default::default() };
        let auth = AuthInput { kind: AuthKind::None, password: None, private_key: None, passphrase: None, credential_id: None };
        let session = colleague
            .session_save(SessionInput {
                id: None,
                folder_id: None,
                name: "tel".into(),
                protocol: rm_vault::Protocol::Telnet,
                host: "h".into(),
                port: 23,
                username: None,
                favorite: false,
                notes: String::new(),
                auth,
                options,
                base_modified_ms: None,
                overwrite: false,
                shown: None,
                picked_jump: None,
            })
            .unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_open(&path, "pw").unwrap();
        Recorded { dir, state, session, folder, default }
    }

    impl Recorded {
        /// Tab `tab` records the session in the default folder.
        fn start(&self, tab: &str) -> PathBuf {
            let target = crate::terminal_log::LogTarget {
                session_id: Some(self.session.clone()),
                session_name: None,
                protocol: "telnet".into(),
                host: tab.into(),
                port: 23,
                user: None,
                window: "main".into(),
            };
            self.state.logs.start(tab, &target, &self.default, Vec::new(), crate::platform::local_time(), "1.1.0").unwrap()
        }

        /// [`settle_log_dir`] with `answer` (`None`: one that is not remembered); returns how
        /// often it asked.
        async fn settle(&self, tab: &str, path: &Path, answer: Option<bool>) -> usize {
            let mut asked = 0;
            settle_log_dir(&self.state, tab, &self.session, path, |text| {
                assert!(text.contains(&*self.folder.to_string_lossy()), "{text}");
                asked += 1;
                async move { answer }
            })
            .await;
            asked
        }

        fn recordings(&self, dir: &Path) -> usize {
            std::fs::read_dir(dir).unwrap().count()
        }
    }

    #[test]
    fn a_recording_ends_with_its_window_and_none_starts_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let spec =
            TabWindowSpec { protocol: rm_vault::Protocol::Telnet, title: "h".into(), session_id: None, target: None, kind: None };
        let target = crate::terminal_log::LogTarget {
            session_id: None,
            session_name: None,
            protocol: "telnet".into(),
            host: "h".into(),
            port: 23,
            user: None,
            window: state.remember_tab_window(spec),
        };
        let path = open_log(&state, "t1", &target, dir.path(), Vec::new()).unwrap();
        state.close_window(&target.window);
        assert!(!state.logs.is_recording("t1"));
        assert!(std::fs::read_to_string(path).unwrap().ends_with("(tab closed)\r\n"));
        // The folder dialog was still open.
        assert_eq!(open_log(&state, "t1", &target, dir.path(), Vec::new()).unwrap_err().code, "log.cancelled");
        assert!(!state.logs.is_recording("t1"));
        // The main window is no tab window.
        let main = crate::terminal_log::LogTarget { window: "main".into(), ..target };
        assert!(open_log(&state, "t1", &main, dir.path(), Vec::new()).is_ok());
    }

    #[tokio::test]
    async fn a_yes_moves_the_running_recording_and_is_asked_once() {
        let r = colleagues_folder();
        let (a, b) = (r.start("t1"), r.start("t2"));
        // Two tabs of the session: the answer to the first question holds for both.
        assert_eq!(r.settle("t1", &a, Some(true)).await, 1);
        assert_eq!(r.settle("t2", &b, Some(true)).await, 0);
        assert_eq!((r.recordings(&r.folder), r.recordings(&r.default)), (2, 0));
        assert_eq!(r.state.svc().session_log_dir(&r.session).unwrap(), Some(r.folder.clone()));
    }

    #[tokio::test]
    async fn a_no_keeps_the_recording_in_the_default_folder() {
        let r = colleagues_folder();
        let a = r.start("t1");
        assert_eq!(r.settle("t1", &a, Some(false)).await, 1);
        assert!(r.state.logs.records_to("t1", &a));
        // Not again on the next connection.
        let again = r.start("t1");
        assert_eq!(r.settle("t1", &again, Some(true)).await, 0);
        assert_eq!(r.recordings(&r.folder), 0);
    }

    #[tokio::test]
    async fn a_recording_that_is_over_or_an_unclear_answer_settles_nothing() {
        let r = colleagues_folder();
        let a = r.start("t1");
        assert_eq!(r.settle("t1", &a, None).await, 1);
        assert!(r.state.svc().session_log_dir_question(&r.session).unwrap().is_some(), "the next recording asks");
        r.state.logs.stop("t1", "disconnected", crate::platform::local_time());
        assert_eq!(r.settle("t1", &a, Some(true)).await, 0);
        // Locked while the question was open.
        let b = r.start("t2");
        settle_log_dir(&r.state, "t2", &r.session, &b, |_| async {
            r.state.svc().vault_lock();
            Some(true)
        })
        .await;
        assert!(r.state.logs.records_to("t2", &b));
        assert_eq!(r.recordings(&r.folder), 0);
        r.state.svc().vault_open(&r.dir.path().join("v.rmvault"), "pw").unwrap();
        assert!(r.state.svc().session_log_dir_question(&r.session).unwrap().is_some());
    }

    #[tokio::test]
    async fn a_locked_vault_starts_no_recording_and_ends_none() {
        let r = colleagues_folder();
        *r.state.log_dir.lock().unwrap() = r.default.clone();
        // A quick connect: no session, so nothing else needs the vault.
        let target = crate::terminal_log::LogTarget {
            session_id: None,
            session_name: None,
            protocol: "ssh".into(),
            host: "h".into(),
            port: 22,
            user: None,
            window: "main".into(),
        };
        let picked = r.dir.path().join("picked");
        let choose = |_| async { Some(picked.clone()) };
        let code = |e: Res<(PathBuf, bool)>| e.unwrap_err().code;
        let (running, _) = start_log(&r.state, "t1", &target, false, choose).await.unwrap();

        // Locked while the folder dialog was open: the folder chosen then counts for nothing.
        let lock_meanwhile = |_| async {
            r.state.lock_vault();
            Some(picked.clone())
        };
        assert_eq!(code(start_log(&r.state, "t2", &target, true, lock_meanwhile).await), "vault.locked");
        assert_eq!(*r.state.last_log_pick.lock().unwrap(), None);

        // Locked from the start: no dialog at all.
        let no_dialog = |_| async { panic!("asked for a folder") };
        assert_eq!(code(start_log(&r.state, "t2", &target, true, no_dialog).await), "vault.locked");
        assert_eq!(code(start_log(&r.state, "t1", &target, false, choose).await), "vault.locked");
        assert!(!picked.exists());

        // The one that ran goes on.
        r.state.log_write("t1", &["after the lock".into()]).unwrap();
        assert!(std::fs::read_to_string(running).unwrap().contains("after the lock"));
        assert_eq!(r.recordings(&r.default), 1);

        r.state.svc().vault_open(&r.dir.path().join("v.rmvault"), "pw").unwrap();
        let (path, _) = start_log(&r.state, "t2", &target, true, choose).await.unwrap();
        assert_eq!(path.parent(), Some(picked.as_path()));
        assert_eq!(*r.state.last_log_pick.lock().unwrap(), Some(picked.clone()));
    }

    #[test]
    fn a_no_right_after_the_question_opened_is_not_remembered() {
        assert_eq!(log_dir_answer(false, Duration::from_millis(200)), None);
        assert_eq!(log_dir_answer(false, YES_AFTER), Some(false));
        assert_eq!(log_dir_answer(true, YES_AFTER), Some(true));
    }

    #[test]
    fn log_dir_question_names_session_folder_and_who() {
        let q = |dir: &str| crate::service::LogDirQuestion {
            session: rm_vault::Uuid::nil(),
            name: "web\u{202E}01".into(),
            dir: dir.into(),
            changed_by: "kollege@pc2\nx".into(),
        };
        let long = format!("/srv/{}/logs", "a".repeat(300));
        let text = log_dir_question(&q(&long));
        for part in ["web01", long.as_str(), "kollege@pc2"] {
            assert_eq!(text.matches(part).count(), 2, "{part}, German and English: {text}");
        }
        assert!(!text.contains("unsichtbare") && !text.contains("invisible"), "{text}");
        assert!(text.lines().all(|l| !l.starts_with(' ') && l != "x"), "{text}");
        let text = log_dir_question(&q("/srv/lo\ngs"));
        assert!(text.contains("unsichtbare Zeichen") && text.contains("invisible characters"), "{text}");
        // A vault of one person does not say who changed a session.
        let text = log_dir_question(&crate::service::LogDirQuestion { changed_by: "?".into(), ..q("/srv/logs") });
        assert!(!text.contains("geändert von") && !text.contains("changed by"), "{text}");
    }
}
