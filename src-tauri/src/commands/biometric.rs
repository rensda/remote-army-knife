//! Biometric unlock (Windows Hello, Touch ID).

use super::*;

/// Whether Windows Hello or Touch ID can be offered here, and whether the vault file at
/// `path` (the open vault without one) is enrolled on this PC.
#[tauri::command(async)]
pub fn biometric_status(
    state: State<'_, AppState>,
    bio: State<'_, crate::biometric::Biometric>,
    path: Option<PathBuf>,
) -> Res<crate::biometric::flow::BiometricStatus> {
    if let Some(p) = &path {
        state.check_path("open", p)?;
    }
    Ok(crate::biometric::flow::status(&state.svc, bio.provider.as_ref(), path.as_deref()))
}

/// Turn biometric unlock on for the open vault. `password`: its master password, checked
/// by the core. `lang`: the UI language, picks one of the core's fixed prompt texts.
#[tauri::command]
pub async fn biometric_enable(app: AppHandle, password: String, lang: String) -> Res<()> {
    let password = Zeroizing::new(password);
    // Argon2 and the system prompt: off the async workers, never under the service lock.
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let bio = app.state::<crate::biometric::Biometric>();
        crate::biometric::flow::enroll(&state.svc, bio.provider.as_ref(), &password, &lang)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?
}

/// Turn biometric unlock off for the open vault (no password: it only removes a way in).
#[tauri::command(async)]
pub fn biometric_disable(state: State<'_, AppState>, bio: State<'_, crate::biometric::Biometric>) -> Res<()> {
    crate::biometric::flow::disable(&state.svc, bio.provider.as_ref())
}

/// Unlock the vault file at `path` with Windows Hello or Touch ID: the same open path as
/// `vault_open` after the prompt.
#[tauri::command]
pub async fn biometric_unlock(app: AppHandle, path: PathBuf, lang: String) -> Res<OpenResult> {
    app.state::<AppState>().check_path("open", &path)?;
    let handle = app.clone();
    let r = tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        let bio = handle.state::<crate::biometric::Biometric>();
        // As `open_vault`: the previous vault's secrets go, and the unlock gate is held for the open.
        let before_open = || {
            state.forget_vault_secrets();
            state.gate()
        };
        let r = crate::biometric::flow::unlock(&state.svc, bio.provider.as_ref(), &path, &lang, before_open);
        state.touch();
        r
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?;
    if r.is_ok() {
        let _ = app.emit("vault-unlocked", ());
    }
    r
}

/// The open vault's key changed (own password change, a colleague's taken over): an
/// enrolment made for the earlier key goes at once (spec 21).
pub(super) fn biometric_after_key_change(app: &AppHandle, state: &AppState) {
    let bio = app.state::<crate::biometric::Biometric>();
    crate::biometric::flow::drop_stale(&state.svc, bio.provider.as_ref());
}
