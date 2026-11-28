//! Thin Tauri command wrappers around [`VaultService`]. All logic lives in the service.
//! Commands are `async` so Argon2 and the unlock back-off never block the UI thread.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use tauri::State;
use zeroize::Zeroizing;

use crate::clipboard;
use crate::dto::*;
use crate::service::VaultService;
use crate::settings::Settings;

pub struct AppState {
    pub svc: Mutex<VaultService>,
    pub last_activity: Mutex<Instant>,
}

impl AppState {
    pub fn new(svc: VaultService) -> Self {
        AppState { svc: Mutex::new(svc), last_activity: Mutex::new(Instant::now()) }
    }

    pub fn last_activity(&self) -> Instant {
        *self.last_activity.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    pub fn svc(&self) -> MutexGuard<'_, VaultService> {
        // A panic while holding the lock must not brick the app; the service state
        // itself stays consistent because every mutation ends in an explicit save.
        self.svc.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type Res<T> = Result<T, CommandError>;

#[tauri::command(async)]
pub fn vault_status(state: State<'_, AppState>) -> VaultStatus {
    state.svc().vault_status()
}

#[tauri::command(async)]
pub fn vault_create(state: State<'_, AppState>, path: PathBuf, password: String) -> Res<VaultStatus> {
    let password = Zeroizing::new(password);
    let r = state.svc().vault_create(&path, &password);
    state.touch();
    r
}

#[tauri::command(async)]
pub fn vault_open(state: State<'_, AppState>, path: PathBuf, password: String) -> Res<OpenResult> {
    let password = Zeroizing::new(password);
    let r = state.svc().vault_open(&path, &password);
    state.touch();
    r
}

#[tauri::command(async)]
pub fn activity_ping(state: State<'_, AppState>) {
    state.touch();
}

/// Seconds until auto-lock, `None` if auto-lock is off or the vault is locked.
#[tauri::command(async)]
pub fn autolock_remaining(state: State<'_, AppState>) -> Option<u32> {
    let svc = state.svc();
    if !svc.vault_status().unlocked {
        return None;
    }
    let minutes = svc.settings_get().autolock_minutes;
    drop(svc);
    crate::autolock::remaining_secs(state.last_activity(), Instant::now(), minutes)
}

#[tauri::command(async)]
pub fn vault_lock(state: State<'_, AppState>) {
    state.svc().vault_lock();
    clipboard::clear_pending();
}

#[tauri::command(async)]
pub fn vault_save(state: State<'_, AppState>) -> Res<()> {
    state.svc().vault_save()
}

#[tauri::command(async)]
pub fn vault_change_password(state: State<'_, AppState>, old: String, new: String) -> Res<()> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    state.svc().vault_change_password(&old, &new)
}

#[tauri::command(async)]
pub fn vault_export(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.svc().vault_export(&dest)
}

#[tauri::command(async)]
pub fn vault_save_as_copy(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.svc().vault_save_as_copy(&dest)
}

#[tauri::command(async)]
pub fn vault_reload(state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    state.svc().vault_reload(&password)
}

#[tauri::command(async)]
pub fn tree(state: State<'_, AppState>) -> Res<TreeDto> {
    state.svc().tree()
}

#[tauri::command(async)]
pub fn session_get(state: State<'_, AppState>, id: String) -> Res<SessionDetail> {
    state.svc().session_get(&id)
}

#[tauri::command(async)]
pub fn session_save(state: State<'_, AppState>, input: SessionInput) -> Res<String> {
    state.svc().session_save(input)
}

#[tauri::command(async)]
pub fn session_delete(state: State<'_, AppState>, id: String) -> Res<()> {
    state.svc().session_delete(&id)
}

#[tauri::command(async)]
pub fn session_duplicate(state: State<'_, AppState>, id: String) -> Res<String> {
    state.svc().session_duplicate(&id)
}

#[tauri::command(async)]
pub fn session_move(state: State<'_, AppState>, id: String, folder_id: Option<String>) -> Res<()> {
    state.svc().session_move(&id, folder_id)
}

#[tauri::command(async)]
pub fn folder_save(
    state: State<'_, AppState>,
    id: Option<String>,
    parent_id: Option<String>,
    name: String,
) -> Res<String> {
    state.svc().folder_save(id, parent_id, name)
}

#[tauri::command(async)]
pub fn folder_delete(state: State<'_, AppState>, id: String) -> Res<()> {
    state.svc().folder_delete(&id)
}

#[tauri::command(async)]
pub fn reveal_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<String> {
    Ok(state.svc().reveal_secret(&id, field)?.expose().to_string())
}

#[tauri::command(async)]
pub fn copy_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<()> {
    let secret = state.svc().reveal_secret(&id, field)?;
    clipboard::copy_with_autoclear(Zeroizing::new(secret.expose().to_string()), clipboard::AUTOCLEAR_AFTER)
        .map_err(|_| CommandError::new("clipboard.unavailable"))
}

#[tauri::command(async)]
pub fn settings_get(state: State<'_, AppState>) -> Settings {
    state.svc().settings_get()
}

#[tauri::command(async)]
pub fn settings_set(state: State<'_, AppState>, settings: Settings) -> Res<()> {
    state.svc().settings_set(settings)
}
