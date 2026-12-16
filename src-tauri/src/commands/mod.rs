//! Thin Tauri command wrappers around [`VaultService`]. All logic lives in the service.
//! Commands are `async` so Argon2 and the unlock back-off never block the UI thread.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use tauri::State;
use zeroize::Zeroizing;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::clipboard;
use crate::dto::*;
use crate::files::drops::DropStore;
use crate::files::fs::{remove_recursive, Entry, FsError, RemoteFs};
use crate::files::manager::{check_delete_paths, child_path, FileManager, FileSession};
use crate::files::open_remote_fs;
use crate::files::tauri_ui::TauriTransferUi;
use crate::files::transfer::{Job, TransferEvent, TransferQueue};
use crate::prompts::{PromptAnswer, Prompts};
use crate::service::VaultService;
use crate::settings::Settings;
use crate::ssh::client::{connect, establish, ClientHandler, DisconnectReason, SshError, SshUi};
use crate::ssh::manager::SshManager;
use crate::ssh::tauri_ui::{SshEvent, TauriSshUi};
use crate::serial::client::{connect as serial_connect_raw, SerialError};
use crate::serial::SerialTab;
use crate::telnet::client::{connect as telnet_connect_raw, TelnetError};
use crate::telnet::tauri_ui::{TauriTermUi, TelnetTab};
use crate::ssh::manager::ConnManager;
use crate::rdp::config as rdp_config;
use crate::rdp::connect::connect as rdp_connect_raw;
use crate::rdp::creds::TabCreds;
use crate::rdp::input::RdpInput;
use crate::rdp::session::{self as rdp_session, RdpEvent};
use crate::rdp::tauri_ui::{forget_credentials, tab_after_failure, RdpTab, TauriRdpUi};
use crate::vnc::client::VncEvent;
use crate::vnc::tauri_ui::{forget_vnc_credentials, vnc_tab_after_failure, TauriVncUi, VncTab};

mod audit;
mod credentials;
mod files;
mod import;
mod ping;
mod rdp;
mod recording;
mod serial;
mod sessions;
mod settings;
mod ssh;
mod targets;
mod telnet;
mod vault;
mod vnc;
#[cfg(test)]
mod test_support;

pub use audit::*;
pub use credentials::*;
pub use files::*;
pub use import::*;
pub use ping::*;
pub use rdp::*;
pub use recording::*;
pub use serial::*;
pub use sessions::*;
pub use settings::*;
pub use ssh::*;
pub use targets::*;
pub use telnet::*;
pub use vault::*;
pub use vnc::*;

pub struct AppState {
    pub svc: Mutex<VaultService>,
    /// Held for a whole open or create, which derive their key without the service lock:
    /// attempts never overlap, so each waits the back-off of the failures before it.
    pub unlock_gate: Mutex<()>,
    pub last_activity: Mutex<Instant>,
    pub ssh: SshManager,
    pub files: FileManager,
    pub telnet: ConnManager<TelnetTab>,
    pub serial: ConnManager<SerialTab>,
    pub rdp: ConnManager<RdpTab>,
    pub vnc: ConnManager<VncTab>,
    /// Ping tabs: one run per tab, until `ping_stop`. They do not end when the vault locks.
    pub pings: crate::ping::run::PingRuns,
    /// Files dropped from the OS file manager, redeemable by id.
    pub drops: DropStore,
    /// Running SSH/Telnet recordings.
    pub logs: crate::terminal_log::TerminalLogs,
    /// Default folder for recordings (set from `AppPaths` at start).
    pub log_dir: Mutex<PathBuf>,
    /// Folder last chosen in the "Start Session Log" dialog (this run only).
    pub last_log_pick: Mutex<Option<PathBuf>>,
    /// Tab windows ("Open in new window") by window label, until the window closes.
    pub tab_windows: Mutex<std::collections::HashMap<String, TabWindowSpec>>,
    /// WebView2 data folder (portable: next to the exe); every window uses the same.
    pub webview_dir: Mutex<Option<PathBuf>>,
    /// The vault file path last chosen in the core's own dialog, per purpose (`"open"`,
    /// `"create"`, `"export"`, `"copy"`). Path-taking commands accept nothing the UI names itself.
    pub picked: Mutex<std::collections::HashMap<&'static str, PathBuf>>,
    /// The backup the service keeps since `vault_restore_pick`: `vault_restore_confirm` must
    /// name its revision, and applies only exactly this pick.
    pub picked_backup: Mutex<Option<BackupPick>>,
    /// Numbers the backup picks of this run ([`BackupPick::serial`]).
    pub backup_picks: std::sync::atomic::AtomicU64,
    /// Portable build (`portable.flag`; set from `AppPaths` at start): updates are link only.
    pub portable: std::sync::atomic::AtomicBool,
    /// The open `rak.lock` of this run; the lock lasts as long as the file is open.
    pub instance_lock: Mutex<Option<std::fs::File>>,
    /// The last verified update check; the installation uses exactly this.
    pub update: Mutex<crate::update::UpdateState>,
}

/// A backup picked for "Aus Sicherung wiederherstellen": what `vault_restore_pick` returned,
/// and a number no other pick of this run has. A pick made while the native question showed
/// this one is another pick, even with the same revision, time, writer and sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupPick {
    pub serial: u64,
    pub info: BackupInfo,
}

/// The purposes `vault_pick_new` serves; `"open"` has its own command.
pub fn pick_purpose(purpose: &str) -> Option<&'static str> {
    ["create", "export", "copy", "audit-export", "sessions-export", "sessions-import"].into_iter().find(|p| *p == purpose)
}

/// May a command use `path` for `purpose`? `"open"`: the path chosen with `vault_pick_existing`,
/// one of the recent vaults, or the pending recovery copy. Every other purpose: only the path
/// chosen for exactly that purpose. Paths compare as the marks do (case on Windows, `\\?\`,
/// trailing dot).
pub fn path_allowed(state: &AppState, purpose: &str, path: &Path, settings: &Settings, recovery: Option<&Path>) -> bool {
    // Never file I/O under the lock: copy the pick, release, then compare.
    let picked = state.picked.lock().unwrap_or_else(|e| e.into_inner()).get(purpose).cloned();
    let mut candidates: Vec<&Path> = picked.as_deref().into_iter().collect();
    if purpose == "open" {
        candidates.extend(settings.recent_vaults.iter().map(PathBuf::as_path));
        candidates.extend(recovery);
    }
    let raw = |p: &Path| crate::settings::fold_path_case(&p.to_string_lossy(), cfg!(windows));
    let given = raw(path);
    // The normal case: the UI sends the exact string. No disk access (a share may be slow).
    if candidates.iter().any(|p| raw(p) == given) {
        return true;
    }
    let want = crate::settings::canonical_path(path);
    candidates.iter().any(|p| crate::settings::canonical_path(p) == want)
}

/// `path` without the `\\?\` prefix (`\\?\UNC\` becomes `\\`), as a person knows it; the
/// resolved path when the file exists, else as given. Shown in native questions.
pub fn display_path(path: &Path) -> String {
    let s = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned();
    match (s.strip_prefix(r"\\?\UNC\"), s.strip_prefix(r"\\?\")) {
        (Some(unc), _) => format!(r"\\{unc}"),
        (None, Some(local)) => local.to_string(),
        (None, None) => s,
    }
}

/// Room for a name (user, entry, session, author) in a native dialog: colleague-writable text.
pub const DIALOG_NAME_MAX: usize = 64;

/// Room for a host name in a native dialog: the longest DNS name. A host is never cut
/// shorter, because its end tells where a password goes (`corp.example.com.attacker.tld`).
pub const DIALOG_HOST_MAX: usize = 253;

/// Text from outside the core (the vault, a file name) for the core's own native dialogs:
/// the [hidden characters](crate::text::hidden_char) are left out, so nobody can make a question read
/// differently than it is; longer than `max` characters it ends with "…". Used by every
/// native dialog text.
pub fn dialog_text(s: &str, max: usize) -> String {
    let clean: Vec<char> = s.chars().filter(|c| !crate::text::hidden_char(*c)).collect();
    if clean.len() <= max {
        return clean.into_iter().collect();
    }
    clean[..max.saturating_sub(1)].iter().chain(std::iter::once(&'…')).collect()
}

/// A host name for a native dialog: [`dialog_text`] up to [`DIALOG_HOST_MAX`]. A name with
/// non-ASCII characters is followed by its ASCII (`xn--`) form, so a look-alike domain shows.
pub fn dialog_host(s: &str) -> String {
    let shown = dialog_text(s, DIALOG_HOST_MAX);
    // Cut short (longer than any DNS name): the "…" is no part of a name to convert.
    let cut = dialog_text(s, usize::MAX).chars().count() > DIALOG_HOST_MAX;
    if shown.is_ascii() || cut {
        return shown;
    }
    match idna::domain_to_ascii(&shown) {
        Ok(ascii) => format!("{shown} ({ascii})"),
        Err(_) => format!("{shown} (ungültiger internationaler Name / invalid international name)"),
    }
}

/// `ms` since the Unix epoch as `YYYY-MM-DD HH:MM UTC` (before the epoch: the epoch).
pub fn utc_text(ms: i64) -> String {
    let secs = ms.max(0) / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

/// The core's own warning with two buttons; `true`: the first one. `show` with a callback and a
/// oneshot, so no worker thread waits while the dialog is open.
pub(crate) async fn native_confirm(app: &AppHandle, parent: Option<&tauri::Window>, text: String, ok: &str, cancel: &str) -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app
        .dialog()
        .message(text)
        .title("RAK")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(ok.into(), cancel.into()));
    if let Some(w) = parent {
        dialog = dialog.parent(w);
    } else if let Some(w) = main_window(app) {
        dialog = dialog.parent(&w);
    }
    dialog.show(move |answer| {
        let _ = tx.send(answer);
    });
    rx.await.unwrap_or(false)
}

impl AppState {
    /// Remember the path chosen for `purpose` (a later pick replaces it).
    pub fn remember_pick(&self, purpose: &'static str, path: PathBuf) {
        self.picked.lock().unwrap_or_else(|e| e.into_inner()).insert(purpose, path);
    }

    /// `input.path_not_chosen` unless the core chose `path` for `purpose` (see [`path_allowed`]).
    pub fn check_path(&self, purpose: &str, path: &Path) -> Res<()> {
        let settings = self.svc().settings_get();
        if path_allowed(self, purpose, path, &settings, settings.pending_recovery.as_deref()) {
            Ok(())
        } else {
            Err(CommandError::new("input.path_not_chosen"))
        }
    }

    /// The revision the user confirms must be the one of the backup the core keeps: that pick.
    pub fn check_restore_revision(&self, expected: u64) -> Res<BackupPick> {
        match &*self.picked_backup.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(pick) if pick.info.revision == expected => Ok(pick.clone()),
            _ => Err(CommandError::invalid()),
        }
    }

    /// Keep `info` for the backup the service holds now, as a new pick (replacing any other).
    pub fn keep_backup_pick(&self, info: BackupInfo) -> BackupPick {
        let serial = self.backup_picks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let pick = BackupPick { serial, info };
        *self.picked_backup.lock().unwrap_or_else(|e| e.into_inner()) = Some(pick.clone());
        pick
    }

    pub fn drop_backup_pick(&self) {
        *self.picked_backup.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl AppState {
    /// Everything that must not outlive an unlocked vault besides the vault itself: the
    /// RDP/VNC tabs' copies of passwords, a secret on the clipboard, and what was kept about a
    /// picked backup (the service drops the backup itself when it locks).
    pub fn forget_vault_secrets(&self) {
        forget_credentials(&self.rdp);
        forget_vnc_credentials(&self.vnc);
        clipboard::clear_pending();
        self.drop_backup_pick();
    }

    /// Write recorded lines; the session's current secrets are read first, so a password
    /// changed during the recording is masked as well (when the vault is unlocked).
    pub fn log_write(&self, tab: &str, lines: &[String]) -> std::io::Result<()> {
        if let Some(id) = self.logs.session_of(tab) {
            if let Ok(secrets) = self.svc().session_log_secrets(&id) {
                self.logs.add_secrets(tab, secrets);
            }
        }
        self.logs.write(tab, lines)
    }

    /// Remember what a new tab window shows; returns its window label ("tab-…").
    pub fn remember_tab_window(&self, spec: TabWindowSpec) -> String {
        let label = format!("tab-{}", rm_vault::Uuid::new_v4().simple());
        self.tab_windows.lock().unwrap_or_else(|e| e.into_inner()).insert(label.clone(), spec);
        label
    }

    /// The tab a window shows (asked again after a reload, so it stays until the window closes).
    pub fn tab_window_spec(&self, label: &str) -> Option<TabWindowSpec> {
        self.tab_windows.lock().unwrap_or_else(|e| e.into_inner()).get(label).cloned()
    }

    pub fn forget_tab_window(&self, label: &str) {
        self.tab_windows.lock().unwrap_or_else(|e| e.into_inner()).remove(label);
    }

    pub fn lock_vault(&self) {
        self.svc().vault_lock();
        self.forget_vault_secrets();
        // Recordings belong to the connection, which keeps running: just mark the moment.
        self.logs.note_all(&format!("[vault locked {}]", crate::platform::local_time().time()));
    }

    /// Opening or creating a vault locks the current one first: same clean-up as a lock.
    /// The back-off and Argon2 run without the service lock, so the window and connections
    /// finishing meanwhile do not wait for them.
    pub fn open_vault(&self, path: &Path, password: &str) -> Res<OpenResult> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        VaultService::open_outside(|| self.svc(), path, password, None)
    }

    /// [`Self::open_vault`] for a file below the high-water mark the user chose to take over.
    pub fn open_vault_accept_older(&self, path: &Path, password: &str, expected_revision: u64) -> Res<OpenResult> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        VaultService::open_outside(|| self.svc(), path, password, Some(expected_revision))
    }

    pub fn create_vault(&self, path: &Path, password: &str) -> Res<VaultStatus> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        self.svc().vault_create(path, password)
    }

    /// See [`AppState::unlock_gate`]. Always taken before the service lock, never while holding it.
    fn gate(&self) -> MutexGuard<'_, ()> {
        self.unlock_gate.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn new(svc: VaultService) -> Self {
        // One broker for terminal and file tabs: `prompt_answer` serves both.
        let prompts = Prompts::default();
        AppState {
            svc: Mutex::new(svc),
            unlock_gate: Mutex::new(()),
            last_activity: Mutex::new(Instant::now()),
            ssh: SshManager::new(prompts.clone()),
            files: FileManager::new(prompts.clone()),
            telnet: ConnManager::new(prompts.clone()),
            serial: ConnManager::new(prompts.clone()),
            rdp: ConnManager::new(prompts.clone()),
            vnc: ConnManager::new(prompts),
            pings: Default::default(),
            drops: DropStore::default(),
            logs: Default::default(),
            log_dir: Mutex::new(std::env::temp_dir().join("RAK-logs")),
            last_log_pick: Mutex::new(None),
            tab_windows: Mutex::new(std::collections::HashMap::new()),
            webview_dir: Mutex::new(None),
            picked: Mutex::new(std::collections::HashMap::new()),
            picked_backup: Mutex::new(None),
            backup_picks: std::sync::atomic::AtomicU64::new(0),
            portable: std::sync::atomic::AtomicBool::new(false),
            instance_lock: Mutex::new(None),
            update: Mutex::new(Default::default()),
        }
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

/// Run a call that may save the vault. Saving can wait up to 5 s for the write lock, so
/// every such command is `async` (off the main thread). When a merge brought back deleted
/// records because something still uses them, every window hears `vault-restored`; when a
/// save converted the file to format version 4, `vault-format-raised`.
fn saving<T>(app: &AppHandle, state: &AppState, call: impl FnOnce(&mut VaultService) -> Res<T>) -> Res<T> {
    let mut svc = state.svc();
    let result = call(&mut svc);
    let names = if result.is_ok() { svc.take_restored() } else { Vec::new() };
    let raised = svc.take_format_raised();
    drop(svc);
    if !names.is_empty() {
        let _ = app.emit("vault-restored", serde_json::json!({ "names": names }));
    }
    if raised {
        let _ = app.emit("vault-format-raised", ());
    }
    result
}

/// [`saving`] for a call that took the service lock itself (to derive a key without it):
/// once it is done, the same announcements.
fn saved<T>(app: &AppHandle, state: &AppState, result: Res<T>) -> Res<T> {
    saving(app, state, |_| result)
}

/// Errors after which a change waits in memory for the user's decision (upgrade question,
/// write lock busy, merge conflict, master password changed, file put back below the
/// high-water mark): code and `who`.
pub fn kept_change_problem(e: &CommandError) -> Option<(String, Option<String>)> {
    const WAITING: [&str; 7] = [
        "vault.upgrade_question",
        "vault.format4_question",
        "vault.format5_question",
        "vault.busy",
        "vault.merge_conflict",
        "vault.password_changed",
        "vault.rolled_back",
    ];
    WAITING.contains(&e.code.as_str()).then(|| (e.code.clone(), e.who.clone()))
}

/// Payload of `vault-save-problem`: `code`, `who`, and for `vault.rolled_back` the
/// revisions `file` and `mark` the message names.
pub fn problem_payload(e: &CommandError) -> serde_json::Value {
    serde_json::json!({ "code": e.code, "who": e.who, "file": e.file, "mark": e.mark })
}

/// A save a connection makes on its own (trusted host key or certificate, password saved
/// after login): no UI call waits for its result. A change that waits for the user's
/// decision is announced to every window as `vault-save-problem { code, who, file, mark }`,
/// so the dialog appears and it is not left in memory until a lock writes a recovery copy.
/// Other failures (vault locked meanwhile) are ignored as before.
pub fn save_in_background(app: &AppHandle, call: impl FnOnce(&mut VaultService) -> Res<()>) {
    let state = app.state::<AppState>();
    if let Err(e) = saving(app, &state, call) {
        if kept_change_problem(&e).is_some() {
            let _ = app.emit("vault-save-problem", problem_payload(&e));
        }
    }
}

/// `path` as it compares with another: the file resolved if it exists, else its directory
/// resolved and its name appended (an export target need not exist yet), then like the marks
/// (case on Windows, `\\?\`).
fn resolved(path: &Path) -> String {
    let full = std::fs::canonicalize(path).unwrap_or_else(|_| match (path.parent(), path.file_name()) {
        (Some(dir), Some(name)) if !dir.as_os_str().is_empty() => {
            std::fs::canonicalize(dir).map(|d| d.join(name)).unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    });
    crate::settings::canonical_text(&full.to_string_lossy(), cfg!(windows))
}

/// `input.vault_file` when `dest` is the open vault file, its `.bak` or one of its lock
/// files ([`VaultService::vault_files`]): the save dialog asked to overwrite, but an export
/// must never replace the team's vault.
fn refuse_vault_file(svc: &VaultService, dest: &Path) -> Res<()> {
    let target = resolved(dest);
    let files = svc.vault_files();
    if files.iter().any(|f| resolved(f) == target) {
        return Err(CommandError::new("input.vault_file"));
    }
    // A hard link to the vault under another name has another path but is the same file. A
    // new file cannot be one; a file that cannot be compared (a vault file that is gone) is
    // not the same, the path check above has decided on it.
    if dest.exists() && files.iter().any(|f| same_file::is_same_file(dest, f).unwrap_or(false)) {
        return Err(CommandError::new("input.vault_file"));
    }
    Ok(())
}

/// Ask GitHub for a newer, signed release and remember the verified result for the
/// installation. `manual == false` (start check) reports failures as "up to date". Never
/// fails: errors are a status of the result.
#[tauri::command]
pub async fn update_check(state: State<'_, AppState>, manual: bool) -> Res<crate::update::UpdateCheck> {
    let result = match crate::update::net::HttpFetch::new() {
        Ok(fetch) => crate::update::run_check(&state, &fetch, manual).await,
        Err(_) => crate::update::for_caller(
            crate::update::UpdateCheck {
                status: crate::update::CheckStatus::Error,
                current: crate::update::running_version().to_string(),
                version: None,
                released: None,
                notes: None,
                action: None,
                file: None,
            },
            manual,
        ),
    };
    Ok(result)
}

/// The app side of [`crate::update::install::run_install`].
struct TauriInstallHost {
    app: AppHandle,
    /// Bytes at the last `update-progress` event (events at most every 256 KiB).
    reported: std::sync::atomic::AtomicU64,
}

#[derive(Clone, Serialize)]
struct UpdateProgress {
    received: u64,
    total: u64,
}

#[async_trait::async_trait]
impl crate::update::install::InstallHost for TauriInstallHost {
    async fn confirm(&self, text: String) -> bool {
        use crate::update::install::{BUTTON_CANCEL, BUTTON_INSTALL};
        native_confirm(&self.app, None, text, BUTTON_INSTALL, BUTTON_CANCEL).await
    }

    fn progress(&self, received: u64, total: u64) {
        use std::sync::atomic::Ordering;
        const STEP: u64 = 256 * 1024;
        let last = self.reported.load(Ordering::Relaxed);
        if received == total || received >= last + STEP {
            self.reported.store(received, Ordering::Relaxed);
            let _ = self.app.emit(crate::update::install::EVENT_PROGRESS, UpdateProgress { received, total });
        }
    }

    fn exit(&self) {
        // `RunEvent::Exit` closes every connection and locks the vault (again).
        self.app.exit(0);
    }
}

/// Install the verified release remembered by `update_check`: native question, download
/// and check, start the installer, lock the vault, quit. No arguments: the UI names no URL
/// and no path.
#[tauri::command]
pub async fn update_install(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    let fetch = crate::update::net::HttpFetch::new().map_err(|_| CommandError::new("update.download_failed"))?;
    let host = TauriInstallHost { app, reported: Default::default() };
    let launch = crate::update::install::SystemLaunch;
    crate::update::install::run_install(&state, &fetch, &launch, &host, &std::env::temp_dir()).await?;
    Ok(())
}

/// Stop a running update download; the partial file is deleted.
#[tauri::command]
pub fn update_cancel(state: State<'_, AppState>) -> Res<()> {
    crate::update::install::cancel(&state);
    Ok(())
}

/// Open the remembered release page (only on `https://github.com`).
#[tauri::command]
pub fn update_open_page(state: State<'_, AppState>) -> Res<()> {
    let checked = state.update.lock().unwrap_or_else(|e| e.into_inner()).checked.clone();
    crate::update::install::open_page(checked.as_ref(), &crate::update::install::SystemLaunch)?;
    Ok(())
}

/// Open a link for the page, which has no opener permission of its own (plan 16). `true`: opened.
/// An OSC 8 link from the terminal is always asked about first, natively.
#[tauri::command]
pub async fn link_open(app: AppHandle, window: tauri::Window, kind: crate::links::LinkKind, url: Option<String>) -> Res<bool> {
    use crate::links::{check_terminal_url, feature_request_mailto, osc8_link_question, LinkKind, SUPPORT_URL};
    let target = match kind {
        LinkKind::Support => SUPPORT_URL.to_string(),
        LinkKind::FeatureRequest => feature_request_mailto(env!("CARGO_PKG_VERSION")),
        LinkKind::Terminal | LinkKind::TerminalOsc8 => {
            let checked = check_terminal_url(&url.ok_or_else(CommandError::invalid)?)?;
            if kind.asks_first()
                && !native_confirm(&app, Some(&window), osc8_link_question(&checked), "Öffnen", "Abbrechen").await
            {
                return Ok(false);
            }
            checked.to_string()
        }
    };
    tauri_plugin_opener::open_url(target, None::<&str>).map_err(|_| CommandError::new("unknown"))?;
    Ok(true)
}

/// Build facts for the UI.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildInfo {
    /// A test build (`update-test`: local update server, test keys).
    pub test_build: bool,
}

#[tauri::command]
pub fn build_info() -> Res<BuildInfo> {
    Ok(BuildInfo { test_build: cfg!(feature = "update-test") })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickTargetDto {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
}

fn not_connected() -> CommandError {
    CommandError::new("files.not_connected")
}

fn main_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    app.get_webview_window("main")
}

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
fn biometric_after_key_change(app: &AppHandle, state: &AppState) {
    let bio = app.state::<crate::biometric::Biometric>();
    crate::biometric::flow::drop_stale(&state.svc, bio.provider.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::*;
    use crate::rdp::creds::TabCreds;
    use rm_vault::KdfParams;

    fn creds() -> TabCreds {
        TabCreds::new("dc01", 3389, "alice", Zeroizing::new("pw".into()))
    }

    #[test]
    fn saves_while_connecting_report_the_problems_the_user_must_decide() {
        for code in ["vault.upgrade_question", "vault.format4_question", "vault.format5_question", "vault.merge_conflict", "vault.password_changed", "vault.rolled_back"] {
            assert_eq!(kept_change_problem(&CommandError::new(code)), Some((code.to_string(), None)), "{code}");
        }
        let rolled_back = CommandError::from(rm_vault::VaultError::RolledBack { file: 4, mark: 7, other_key: false });
        assert_eq!(
            problem_payload(&rolled_back),
            serde_json::json!({ "code": "vault.rolled_back", "who": null, "file": 4, "mark": 7 })
        );
        let busy_payload = problem_payload(&CommandError::with_who("vault.busy", Some("kollege@pc2".into())));
        assert_eq!(busy_payload, serde_json::json!({ "code": "vault.busy", "who": "kollege@pc2", "file": null, "mark": null }));
        let busy = CommandError::with_who("vault.busy", Some("kollege@pc2".into()));
        assert_eq!(kept_change_problem(&busy), Some(("vault.busy".into(), Some("kollege@pc2".into()))));
        for code in ["vault.locked", "vault.io", "input.invalid", "vault.conflict", "vault.missing"] {
            assert_eq!(kept_change_problem(&CommandError::new(code)), None, "{code}: today's behaviour");
        }
    }

    #[test]
    fn tab_windows_remember_their_tab_until_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let spec = crate::dto::TabWindowSpec {
            protocol: rm_vault::Protocol::Rdp,
            title: "dc01".into(),
            session_id: None,
            target: Some(crate::dto::TabTarget { host: "dc01".into(), port: 3389, user: None }),
            kind: None,
        };
        let label = state.remember_tab_window(spec.clone());
        assert!(label.starts_with("tab-"));
        assert_eq!(state.tab_window_spec(&label), Some(spec.clone()), "reload of the window gets it again");
        assert_eq!(state.tab_window_spec(&label), Some(spec));
        state.forget_tab_window(&label);
        assert_eq!(state.tab_window_spec(&label), None);
        assert_eq!(state.tab_window_spec("main"), None);
    }

    #[test]
    fn locking_notes_running_recordings_and_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let target = crate::terminal_log::LogTarget {
            session_id: None,
            session_name: None,
            protocol: "telnet".into(),
            host: "router".into(),
            port: 23,
            user: None,
        };
        let at = crate::platform::local_time();
        let path = state.logs.start("t1", &target, dir.path(), Vec::new(), at, "1.1.0").unwrap();
        state.lock_vault();
        assert!(state.logs.is_recording("t1"));
        state.logs.stop("t1", "disconnected", at);
        assert!(std::fs::read_to_string(path).unwrap().contains("[vault locked "));
    }

    #[tokio::test]
    async fn opening_another_vault_forgets_tab_passwords_of_the_previous_one() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let (a, b) = (dir.path().join("a.rmvault"), dir.path().join("b.rmvault"));
        state.create_vault(&b, "zwei").unwrap();
        state.create_vault(&a, "eins").unwrap();
        state.rdp.start("r".into(), async { Ok::<_, ()>(RdpTab { conn: None, session_id: None, creds: creds() }) }, |_| {});
        state.vnc.start("v".into(), async { Ok::<_, ()>(VncTab { conn: None, session_id: None, creds: creds() }) }, |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        state.open_vault(&b, "zwei").unwrap();
        let mut empty = Vec::new();
        state.rdp.each(|t| empty.push(t.creds.is_empty()));
        state.vnc.each(|t| empty.push(t.creds.is_empty()));
        assert_eq!(empty, vec![true, true]);
    }

    fn settings(recent: &[&str], recovery: Option<&str>) -> Settings {
        Settings {
            recent_vaults: recent.iter().map(PathBuf::from).collect(),
            pending_recovery: recovery.map(PathBuf::from),
            ..Settings::default()
        }
    }

    #[test]
    fn only_chosen_recent_or_recovery_paths_open() {
        let (_d, state) = state();
        let s = settings(&[r"C:\v\recent.rmvault"], Some(r"C:\data\recovery\x-recovery-1.rmvault"));
        let allowed = |p: &str| path_allowed(&state, "open", Path::new(p), &s, s.pending_recovery.as_deref());
        assert!(!allowed(r"C:\v\picked.rmvault"), "nothing picked yet");
        state.remember_pick("open", PathBuf::from(r"C:\v\picked.rmvault"));
        assert!(allowed(r"C:\v\picked.rmvault"));
        // Another spelling of the same file on Windows; where case counts, another file.
        assert_eq!(allowed(r"C:\V\PICKED.rmvault"), cfg!(windows));
        assert!(allowed(r"C:\v\recent.rmvault"));
        assert!(allowed(r"C:\data\recovery\x-recovery-1.rmvault"));
        assert!(!allowed(r"C:\v\other.rmvault"));
        assert!(!allowed(r"C:\Users\x\secret.rmvault"));
        // Without a pending recovery copy, that path is just another path.
        assert!(!path_allowed(&state, "open", Path::new(r"C:\data\recovery\x-recovery-1.rmvault"), &s, None));
    }

    #[test]
    fn create_export_copy_need_their_own_pick() {
        let (_d, state) = state();
        let s = settings(&[r"C:\v\recent.rmvault"], None);
        let p = Path::new(r"C:\v\picked.rmvault");
        state.remember_pick("open", p.to_path_buf());
        for purpose in ["create", "export", "copy"] {
            assert!(!path_allowed(&state, purpose, p, &s, None), "{purpose}: picked for opening only");
        }
        // A recent vault is no target for writing either.
        assert!(!path_allowed(&state, "export", Path::new(r"C:\v\recent.rmvault"), &s, None));
        state.remember_pick("export", p.to_path_buf());
        assert!(path_allowed(&state, "export", p, &s, None));
        assert!(!path_allowed(&state, "create", p, &s, None));
        assert!(!path_allowed(&state, "copy", p, &s, None));
        assert!(!path_allowed(&state, "export", Path::new(r"C:\v\else.rmvault"), &s, None));
        assert!(!path_allowed(&state, "nonsense", p, &s, None));
    }

    #[test]
    fn check_path_refuses_with_path_not_chosen() {
        let (_d, state) = state();
        let e = state.check_path("create", Path::new(r"C:\v\x.rmvault")).unwrap_err();
        assert_eq!(e.code, "input.path_not_chosen");
        state.remember_pick("create", PathBuf::from(r"C:\v\x.rmvault"));
        assert!(state.check_path("create", Path::new(r"C:\v\x.rmvault")).is_ok());
    }

    #[test]
    fn pick_purposes_are_a_closed_set() {
        assert_eq!(pick_purpose("create"), Some("create"));
        assert_eq!(pick_purpose("export"), Some("export"));
        assert_eq!(pick_purpose("copy"), Some("copy"));
        assert_eq!(pick_purpose("audit-export"), Some("audit-export"));
        assert_eq!(pick_purpose("sessions-export"), Some("sessions-export"));
        assert_eq!(pick_purpose("open"), None, "open has its own command");
        assert_eq!(pick_purpose(""), None);
    }

    #[test]
    fn capabilities_grant_no_dialog_rights() {
        let caps = include_str!("../../capabilities/default.json");
        let entries: Vec<&str> = caps.split('"').collect();
        assert!(!entries.iter().any(|s| s.starts_with("dialog:")), "the UI gets no dialog permission");
        assert!(entries.contains(&"allow-vault-pick-existing"));
        assert!(entries.contains(&"allow-vault-pick-new"));
    }

    #[test]
    fn native_dialog_texts_strip_control_characters() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        // The helper: line breaks, tabs, bidi and zero-width marks go; long names are capped.
        assert_eq!(dialog_text("a\nb\r\tc\u{202E}d\u{2066}e\u{200B}f\u{FEFF}g\u{7}", DIALOG_NAME_MAX), "abcdefg");
        let long = dialog_text(&"x".repeat(200), DIALOG_NAME_MAX);
        assert_eq!((long.chars().count(), long.ends_with('…')), (DIALOG_NAME_MAX, true));
        assert_eq!(dialog_text("Ünïcödé ok", DIALOG_NAME_MAX), "Ünïcödé ok");

        // Every native question: colleague-writable text cannot add lines or turn text around.
        let forged = "kollege\n\nSie können gefahrlos bestätigen.\u{202E}";
        let mut evil = target("evil.example\nJetzt: intern", Some(forged), Protocol::Ssh, SecretKind::Credential, Some(forged));
        evil.tunnel_name = Some(forged.into());
        let questions = [
            confirm_target_question(&TargetChange { by: forged.into(), old: None, new: evil, token: "t".into() }),
            trust_key_question("evil.example\nNeu: SHA256:echt", 22, "SHA256:neu", forged),
            restore_question(&BackupInfo { revision: 3, saved_at_ms: None, by: Some(forged.into()), sessions: 1 }),
            accept_older_question(1, 2, "C:\\v\\a\u{202E}tluav.rmvault", true),
            forget_mark_question(Path::new("C:\\v\\a\nNeue Zeile.rmvault")),
        ];
        for q in &questions {
            assert!(!q.contains('\u{202E}') && !q.contains("\nSie können") && !q.contains("\nJetzt: intern"), "{q}");
            assert!(!q.contains("\nNeu: SHA256:echt") && !q.contains("\nNeue Zeile"), "{q}");
        }
        assert!(questions[0].contains("Geändert von: kollegeSie können gefahrlos bestätigen."), "{}", questions[0]);

        // Unicode format characters and the line/paragraph separators (Cf, Zl, Zp): Cocoa
        // breaks lines at U+2028/U+2029; the others hide or reorder text.
        let format = "a\u{2028}b\u{2029}c\u{180E}d\u{E0041}\u{E007F}e\u{AD}f\u{E0001}g\u{600}h\u{FFF9}i\u{1D173}j\u{2064}k";
        assert_eq!(dialog_text(format, DIALOG_NAME_MAX), "abcdefghijk");
        let forged = "kollege\u{2028}\u{2028}Sie können gefahrlos bestätigen.\u{2029}";
        let evil = target("evil.example\u{2028}Jetzt: intern", Some(forged), Protocol::Ssh, SecretKind::Own, None);
        let questions = [
            confirm_target_question(&TargetChange { by: forged.into(), old: None, new: evil, token: "t".into() }),
            trust_key_question("evil.example\u{2029}Neu: SHA256:echt", 22, "SHA256:neu", forged),
            restore_question(&BackupInfo { revision: 3, saved_at_ms: None, by: Some(forged.into()), sessions: 1 }),
            accept_older_question(1, 2, "C:\\v\\a\u{2028}Neue Zeile.rmvault", true),
            forget_mark_question(Path::new("C:\\v\\a\u{2029}Neue Zeile.rmvault")),
        ];
        for q in &questions {
            assert!(!q.contains(['\u{2028}', '\u{2029}']), "{q:?}");
        }
    }

    #[test]
    fn dialog_host_shows_ascii_form_of_international_names() {
        assert_eq!(dialog_host("web01.example"), "web01.example");
        assert_eq!(dialog_host("bücher.example"), "bücher.example (xn--bcher-kva.example)");
        let look_alike = dialog_host("\u{0430}pple.com"); // Cyrillic а
        assert!(look_alike.starts_with("\u{0430}pple.com (xn--"), "{look_alike}");
    }

    #[test]
    fn dialog_host_marks_names_that_are_no_valid_idn() {
        // A label starting with a combining mark is no valid IDN label.
        let shown = dialog_host("\u{0301}x.example");
        assert!(shown.ends_with("(ungültiger internationaler Name / invalid international name)"), "{shown}");
    }

    #[test]
    fn utc_text_is_exact_around_epoch_and_leap_days() {
        assert_eq!(utc_text(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_text(951_782_400_000 + 3_600_000 * 13 + 60_000 * 5), "2000-02-29 13:05 UTC");
        assert_eq!(utc_text(-1), "1970-01-01 00:00 UTC", "before the epoch is clamped");
    }

    #[test]
    fn recent_path_matches_without_touching_the_disk() {
        let (_d, state) = state();
        let unc = r"\\unreachable-host.invalid\team\Main.rmvault";
        let s = settings(&[unc], None);
        let t = std::time::Instant::now();
        assert!(path_allowed(&state, "open", Path::new(unc), &s, None));
        assert_eq!(path_allowed(&state, "open", Path::new(&unc.to_uppercase()), &s, None), cfg!(windows));
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "exact string: no canonicalize");
    }
}
