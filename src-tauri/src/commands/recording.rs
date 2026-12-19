//! Session recording (terminal logs).

use super::*;

/// Start recording a terminal tab. The folder is the session's (or the default) folder, or —
/// with `choose_folder` ("Start Session Log" from the tab menu) — the one the user picks in a
/// native dialog opened here: a path never comes from the UI. The stored secrets of the
/// session are masked in every line.
#[tauri::command]
pub async fn terminal_log_start(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    target: crate::terminal_log::LogTarget,
    choose_folder: bool,
) -> Res<String> {
    let (dir, secrets, name) = match target.session_id.as_deref() {
        Some(id) => {
            let svc = state.svc();
            let detail = svc.session_get(id)?;
            (svc.session_log_dir(id)?, svc.session_log_secrets(id)?, Some(detail.summary.name))
        }
        None => (None, Vec::new(), None),
    };
    let default_dir = dir.unwrap_or_else(|| state.log_dir.lock().unwrap_or_else(|e| e.into_inner()).clone());
    let dir = if choose_folder {
        let start = state.last_log_pick.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or(default_dir);
        let _ = std::fs::create_dir_all(&start);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut dialog = app.dialog().file().set_directory(&start);
        if let Some(w) = main_window(&app) {
            dialog = dialog.set_parent(&w);
        }
        dialog.pick_folder(move |r| {
            let _ = tx.send(r);
        });
        let Some(picked) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else {
            return Err(CommandError::new("log.cancelled"));
        };
        *state.last_log_pick.lock().unwrap_or_else(|e| e.into_inner()) = Some(picked.clone());
        picked
    } else {
        default_dir
    };
    let target = crate::terminal_log::LogTarget { session_name: name.or(target.session_name.clone()), ..target };
    let path = state
        .logs
        .start(&tab_id, &target, &dir, secrets, crate::platform::local_time(), env!("CARGO_PKG_VERSION"))
        .map_err(|_| CommandError::new("log.start_failed"))?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command(async)]
pub fn terminal_log_write(state: State<'_, AppState>, tab_id: String, lines: Vec<String>) -> Res<()> {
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
            })
            .unwrap();
        let target = crate::terminal_log::LogTarget {
            session_id: Some(session.clone()),
            session_name: None,
            protocol: "ssh".into(),
            host: "h".into(),
            port: 22,
            user: None,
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
}
