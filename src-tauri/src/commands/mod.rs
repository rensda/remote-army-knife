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

/// Text of the question before an older file replaces the team's state (German, English, file).
pub fn accept_older_question(file: u64, mark: u64, path: &str, format4: bool) -> String {
    let path = dialog_text(path, usize::MAX);
    // A team vault still at format 3 is converted by the write-back: this one question covers that too.
    let (de4, en4) = if format4 {
        (
            " Dieser Tresor wird dabei für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn danach nicht \
             mehr öffnen, bis sie aktualisieren.",
            " The vault is converted for RAK 1.5 in the process. Colleagues with RAK 1.4 or older cannot open it \
             afterwards until they update.",
        )
    } else {
        ("", "")
    };
    format!(
        "Diese Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision {file} statt {mark}). Übernehmen ersetzt \
         den Stand für das ganze Team.{de4}\n\nThis vault file is older than the last known state (revision {file} instead of \
         {mark}). Taking it over replaces the state for the whole team.{en4}\n\n{path}"
    )
}

/// [`accept_older_question`] for the vault file at `path` as it is now: with the format-4
/// sentence when it is a team vault below format 4 (RAK 1.4), which the write-back converts.
pub fn accept_older_question_for(file: u64, mark: u64, path: &Path) -> String {
    let format4 = std::fs::read(path).is_ok_and(|b| rm_vault::is_old_team_file(&b));
    accept_older_question(file, mark, &display_path(path), format4)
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

/// Text of the question before a backup replaces the vault's content for the team.
pub fn restore_question(info: &BackupInfo) -> String {
    let when = info.saved_at_ms.map_or_else(|| "?".to_string(), utc_text);
    let by = dialog_text(info.by.as_deref().unwrap_or("?"), DIALOG_NAME_MAX);
    let rev = info.revision;
    format!(
        "Die Sicherung (Revision {rev}, gespeichert {when} von {by}) ersetzt den Inhalt des Tresors für das ganze \
         Team.\n\nThe backup (revision {rev}, saved {when} by {by}) replaces the vault's content for the whole team."
    )
}

/// The file name the save dialog for `purpose` proposes: a plain file name with an extension
/// that fits the purpose, or its fallback (`connections.rmvault` for a vault, `sitzungen.xml`
/// for a session export, `aenderungsprotokoll.csv` or `.json` for the change log). The UI
/// only suggests a name; a path (UNC share, drive, directories, `..`) must never get through,
/// and an export never proposes a vault's name (the dialog opens next to the team vault).
pub fn suggested_file_name(purpose: &str, name: &str) -> String {
    let lower = name.to_lowercase();
    let (fallback, extensions): (&str, &[&str]) = match purpose {
        "sessions-export" => ("sitzungen.xml", &[".xml"]),
        "audit-export" if lower.ends_with(".json") => ("aenderungsprotokoll.json", &[".json"]),
        "audit-export" => ("aenderungsprotokoll.csv", &[".csv", ".json"]),
        _ => ("connections.rmvault", &[]),
    };
    let plain = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.chars().any(|c| matches!(c, '\\' | '/' | ':') || c.is_control())
        && (extensions.is_empty() || extensions.iter().any(|e| lower.ends_with(e)));
    if plain {
        name.to_string()
    } else {
        fallback.to_string()
    }
}

/// The restore waits for the answer to the format question and is repeated with the same pick.
fn restore_is_repeated(e: &CommandError) -> bool {
    matches!(e.code.as_str(), "vault.format4_question" | "vault.format5_question")
}

/// Apply the kept backup if it is still exactly the pick the user confirmed in the native
/// question (`shown`), not just one with the same revision. Runs under the service lock.
pub fn restore_if_confirmed(state: &AppState, svc: &mut VaultService, shown: &BackupPick) -> Res<()> {
    if state.picked_backup.lock().unwrap_or_else(|e| e.into_inner()).as_ref() != Some(shown) {
        return Err(CommandError::invalid());
    }
    let r = svc.vault_restore_confirm();
    // After the format-4 or format-5 question the restore is repeated with the same pick.
    if !r.as_ref().err().is_some_and(restore_is_repeated) {
        state.drop_backup_pick();
    }
    r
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

#[tauri::command(async)]
pub fn vault_status(state: State<'_, AppState>) -> VaultStatus {
    state.svc().vault_status()
}

/// Minimum length of a new master password: 12 Unicode characters after NFC normalisation
/// (the same normalisation the key derivation applies). Checked at the command boundary only,
/// so service-level tests and existing vaults with shorter passwords keep working.
pub fn master_password_ok(pw: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    pw.nfc().count() >= 12
}

#[tauri::command(async)]
pub fn vault_create(app: AppHandle, state: State<'_, AppState>, path: PathBuf, password: String) -> Res<VaultStatus> {
    let password = Zeroizing::new(password);
    state.check_path("create", &path)?;
    if !master_password_ok(&password) {
        return Err(CommandError::new("vault.password_too_short"));
    }
    let r = state.create_vault(&path, &password);
    state.touch();
    if r.is_ok() {
        let _ = app.emit("vault-unlocked", ());
    }
    r
}

#[tauri::command(async)]
pub fn vault_open(app: AppHandle, state: State<'_, AppState>, path: PathBuf, password: String) -> Res<OpenResult> {
    let password = Zeroizing::new(password);
    state.check_path("open", &path)?;
    let r = state.open_vault(&path, &password);
    state.touch();
    if r.is_ok() {
        let _ = app.emit("vault-unlocked", ());
    }
    r
}

/// After `vault.rolled_back` with `otherKey: false` and the user's second confirmation: open
/// the older file anyway and write it back at once above the high-water mark.
/// `expected_revision`: the `file` revision the user confirmed; any other file there now is
/// refused with `vault.rolled_back` and its values. Replacing the state of the whole team is
/// irreversible, so the core asks in a native dialog of its own first (a script in the UI alone
/// cannot confirm it). `None`: the user said no, nothing changed.
#[tauri::command]
pub async fn vault_open_accept_older(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    path: PathBuf,
    password: String,
    expected_revision: u64,
) -> Res<Option<OpenResult>> {
    let password = Zeroizing::new(password);
    state.check_path("open", &path)?;
    // No mark: there is nothing to take over.
    let mark = state.svc().settings_get().mark_for_path(&crate::settings::canonical_path(&path));
    let mark = mark.ok_or_else(CommandError::invalid)?.revision;
    let question = accept_older_question_for(expected_revision, mark, &path);
    if !native_confirm(&app, Some(&window), question, "Übernehmen", "Abbrechen").await {
        return Ok(None);
    }
    let handle = app.clone();
    // Argon2 and the back-off sleep: off the async workers.
    let r = tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        let r = state.open_vault_accept_older(&path, &password, expected_revision);
        state.touch();
        r
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?;
    if r.is_ok() {
        let raised = state.svc().take_format_raised();
        let _ = app.emit("vault-unlocked", ());
        if raised {
            let _ = app.emit("vault-format-raised", ());
        }
    }
    r.map(Some)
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
pub fn vault_lock(app: AppHandle, state: State<'_, AppState>) {
    state.lock_vault();
    // tab windows cover themselves
    let _ = app.emit("vault-locked", ());
}

/// The user saw where unsaved changes were kept and wants the notice gone.
#[tauri::command(async)]
pub fn vault_recovery_dismiss(state: State<'_, AppState>) {
    state.svc().recovery_dismiss();
}

/// The user read that `settings.json` could not be read and this PC's rollback protection and
/// confirmed targets were reset: vaults open again.
#[tauri::command(async)]
pub fn settings_reset_acknowledge(state: State<'_, AppState>) {
    state.svc().settings_reset_acknowledge();
}

#[tauri::command(async)]
pub fn vault_save(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_save())
}

/// Records both sides changed differently (after `vault.merge_conflict`).
#[tauri::command(async)]
pub fn vault_conflicts(state: State<'_, AppState>) -> Vec<MergeConflictDto> {
    state.svc().vault_conflicts()
}

#[tauri::command(async)]
pub fn vault_resolve(app: AppHandle, state: State<'_, AppState>, picks: Vec<PickDto>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_resolve(picks))
}

/// The answer to `vault.upgrade_question`.
#[tauri::command(async)]
pub fn vault_team_upgrade(app: AppHandle, state: State<'_, AppState>, accept: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_team_upgrade(accept))
}

/// The answer to `vault.format4_question` or `vault.format5_question` (plan 13). No writes nothing; the change waits.
#[tauri::command(async)]
pub fn vault_format4_upgrade(app: AppHandle, state: State<'_, AppState>, accept: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_format4_upgrade(accept))
}

/// Text of the core's own question before "Hinweis gesehen" after a failed audit check
/// (`seq`: the entry the check stopped at). German and English, like the other questions.
pub fn audit_acknowledge_question(warning: &AuditWarningDto) -> String {
    let seq = warning.seq;
    let (de, en) = if warning.kind == "broken" {
        (format!("Das Änderungsprotokoll ist ab Eintrag Nr. {seq} verändert."), format!("The change log was altered from entry no. {seq} on."))
    } else {
        (
            format!("Der zuletzt gesehene Eintrag Nr. {seq} fehlt im Änderungsprotokoll oder wurde verändert."),
            format!("The last seen entry no. {seq} is missing from the change log or was altered."),
        )
    };
    format!(
        "{de} Bestätigen vermerkt diesen Befund im Protokoll, und RAK prüft danach ab dem aktuellen Stand.\n\n\
         {en} Confirming records this finding in the log, and RAK checks from the current state on."
    )
}

/// The warning the user confirmed is still the one the vault shows (another window may
/// have acknowledged it, or a new check changed it meanwhile). Runs under the service lock.
pub fn acknowledge_if_shown(svc: &mut VaultService, shown: &AuditWarningDto) -> Res<()> {
    if svc.vault_status().audit_warning.as_ref() != Some(shown) {
        return Err(CommandError::invalid());
    }
    svc.audit_acknowledge()
}

/// The user's answer to [`audit_acknowledge_question`]: "Abbrechen" is `audit.cancelled`
/// (nothing logged, nothing saved, the mark stays); "Bestätigen" acknowledges the warning
/// if it is still the one shown.
pub fn acknowledge_answer(svc: &mut VaultService, shown: &AuditWarningDto, confirmed: bool) -> Res<()> {
    if !confirmed {
        return Err(CommandError::new("audit.cancelled"));
    }
    acknowledge_if_shown(svc, shown)
}

/// "Hinweis gesehen" after a failed audit check (plan 13). The core asks in a native dialog
/// of its own first: the acknowledgement moves this PC's chain mark, and a script in the UI
/// alone must not silence the warning. On "Abbrechen": `audit.cancelled`, nothing changes.
/// Without a warning: `input.invalid`.
#[tauri::command]
pub async fn audit_acknowledge(app: AppHandle, window: tauri::Window, state: State<'_, AppState>) -> Res<()> {
    let shown = state.svc().vault_status().audit_warning.ok_or_else(CommandError::invalid)?;
    let confirmed = native_confirm(&app, Some(&window), audit_acknowledge_question(&shown), "Bestätigen", "Abbrechen").await;
    let handle = app.clone();
    // Saving can wait for the write lock: off the async workers.
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| acknowledge_answer(svc, &shown, confirmed))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?
}

/// The audit log, newest first, narrowed down by `filter` (plan 13).
#[tauri::command(async)]
pub fn audit_list(state: State<'_, AppState>, filter: AuditFilter) -> Res<Vec<AuditEntryDto>> {
    state.svc().audit_list(&filter)
}

/// The distinct writers in the audit log, for the filter.
#[tauri::command(async)]
pub fn audit_who(state: State<'_, AppState>) -> Res<Vec<String>> {
    state.svc().audit_who()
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

/// Writes the filtered audit log to `dest` (a path from the core's own "audit-export" dialog)
/// as `"csv"` or `"json"`.
pub fn audit_export_to(state: &AppState, filter: &AuditFilter, format: &str, dest: &Path) -> Res<()> {
    state.check_path("audit-export", dest)?;
    let svc = state.svc();
    refuse_vault_file(&svc, dest)?;
    let bytes = crate::audit_cmd::export_bytes(&svc, filter, format)?;
    drop(svc);
    std::fs::write(dest, bytes).map_err(|_| CommandError::new("vault.io"))
}

/// Writes the session tree (or the subtree of folder `folder_id`) as XML to `dest`, a path
/// from the core's own "sessions-export" dialog. No secrets are in the file.
pub fn sessions_export_to(state: &AppState, folder_id: Option<&str>, dest: &Path) -> Res<()> {
    state.check_path("sessions-export", dest)?;
    let xml = {
        let svc = state.svc();
        refuse_vault_file(&svc, dest)?;
        svc.sessions_export_xml(folder_id)?
    };
    std::fs::write(dest, xml).map_err(|_| CommandError::new("vault.io"))
}

#[tauri::command(async)]
pub fn sessions_export(state: State<'_, AppState>, dest: PathBuf, folder_id: Option<String>) -> Res<()> {
    sessions_export_to(&state, folder_id.as_deref(), &dest)
}

/// The session list at `path` (a file from the core's own "sessions-import" dialog), at most
/// one byte more than the parser accepts (it reports the size).
pub fn read_import_file(state: &AppState, path: &Path) -> Res<Vec<u8>> {
    use std::io::Read;
    state.check_path("sessions-import", path)?;
    let io = |_| CommandError::new("vault.io");
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(crate::sessions_xml::MAX_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(io)?;
    Ok(bytes)
}

pub fn sessions_import_preview_from(state: &AppState, path: &Path, mode: ImportMode, scope_folder_id: Option<&str>) -> Res<ImportPreviewDto> {
    let bytes = read_import_file(state, path)?;
    state.svc().sessions_import_preview(path, &bytes, mode, scope_folder_id)
}

/// What importing the session list at `path` would change (plan 13); nothing changes yet.
/// `scope_folder_id`: the folder a folder export was made of (the file must hold exactly it).
#[tauri::command(async)]
pub fn sessions_import_preview(state: State<'_, AppState>, path: PathBuf, mode: ImportMode, scope_folder_id: Option<String>) -> Res<ImportPreviewDto> {
    sessions_import_preview_from(&state, &path, mode, scope_folder_id.as_deref())
}

/// How many names of records to be deleted the native question lists.
const IMPORT_DELETE_NAMES: usize = 5;

/// The first [`IMPORT_DELETE_NAMES`] of `names` for a native dialog, "…" for more.
fn import_names(names: &[String]) -> String {
    let mut list: Vec<String> = names.iter().take(IMPORT_DELETE_NAMES).map(|s| format!("„{}“", dialog_text(s, DIALOG_NAME_MAX))).collect();
    if names.len() > IMPORT_DELETE_NAMES {
        list.push("…".into());
    }
    list.join(", ")
}

/// Text of the core's own question before an import deletes records or removes stored
/// passwords and keys (German, English): each group with its count and first names.
pub fn import_confirm_question(c: &crate::import::Confirmation) -> String {
    let (mut de, mut en) = (Vec::new(), Vec::new());
    if !c.deleted.is_empty() {
        let (n, list) = (c.deleted.len(), import_names(&c.deleted));
        de.push(format!("Der Import löscht {n} Einträge, die in der Datei fehlen: {list}."));
        en.push(format!("The import deletes {n} entries missing from the file: {list}."));
    }
    if !c.secrets_removed.is_empty() {
        let (n, list) = (c.secrets_removed.len(), import_names(&c.secrets_removed));
        de.push(format!("Bei {n} Sitzungen wird das gespeicherte Passwort bzw. der Schlüssel entfernt: {list}."));
        en.push(format!("{n} sessions lose their stored password or key: {list}."));
    }
    format!(
        "{} Das lässt sich nur über eine Sicherung rückgängig machen.\n\n{} Only a backup can undo this.",
        de.join(" "),
        en.join(" ")
    )
}

/// The user's answer to [`import_confirm_question`] (asked only when `asked` is not
/// empty): "Abbrechen" is `import.cancelled`, nothing changes. Otherwise the import is applied.
pub fn import_answer(svc: &mut VaultService, token: &str, bytes: &[u8], asked: &crate::import::Confirmation, confirmed: bool) -> Res<ImportResultDto> {
    if !asked.is_empty() && !confirmed {
        return Err(CommandError::new("import.cancelled"));
    }
    svc.sessions_import_apply(token, bytes, asked)
}

/// Applies the import preview `token` (plan 13). The file is read again; another file or
/// vault state than the preview saw is `import.stale`; unsaved own changes `import.unsaved`.
/// Deleting records or removing stored passwords and keys asks in a native dialog of the core
/// first, with the counts and the first names; "Abbrechen": `import.cancelled`.
#[tauri::command]
pub async fn sessions_import_apply(app: AppHandle, window: tauri::Window, token: String) -> Res<ImportResultDto> {
    let handle = app.clone();
    let check = token.clone();
    // File and share access off the async workers.
    let (bytes, asked) = tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        let path = state.svc().import_pending_path(&check)?;
        let bytes = read_import_file(&state, &path)?;
        let asked = state.svc().sessions_import_confirmation(&check, &bytes)?;
        Ok::<_, CommandError>((bytes, asked))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    let confirmed = asked.is_empty() || native_confirm(&app, Some(&window), import_confirm_question(&asked), "Importieren", "Abbrechen").await;
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| import_answer(svc, &token, &bytes, &asked, confirmed))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))?
}

#[tauri::command(async)]
pub fn audit_export(state: State<'_, AppState>, filter: AuditFilter, format: String, dest: PathBuf) -> Res<()> {
    audit_export_to(&state, &filter, &format, &dest)
}

#[tauri::command(async)]
pub fn tree_collapsed(state: State<'_, AppState>) -> Res<Vec<String>> {
    state.svc().tree_collapsed()
}

#[tauri::command(async)]
pub fn tree_set_collapsed(state: State<'_, AppState>, ids: Vec<String>) -> Res<()> {
    state.svc().tree_set_collapsed(ids)
}

#[tauri::command(async)]
pub fn audit_policy_get(state: State<'_, AppState>) -> Res<AuditPolicyDto> {
    state.svc().audit_policy_get()
}

/// The user's answer to the question before a retention is lowered. `asked` is the number of
/// entries the question named (`None`: nothing was asked). "Abbrechen" is `audit.cancelled`,
/// nothing changes. The plan is worked out again under the lock: if it now deletes entries
/// that were not asked about, or more than were, the policy changed meanwhile
/// (`audit.policy_changed`) and nothing is saved. Fewer or none is fine.
pub fn policy_answer(svc: &mut VaultService, max_age_days: u32, max_entries: u32, asked: Option<usize>, confirmed: bool) -> Res<()> {
    if !confirmed {
        return Err(CommandError::new("audit.cancelled"));
    }
    if let Some(going) = svc.audit_policy_plan(max_age_days, max_entries)? {
        if asked.is_none_or(|asked| going > asked) {
            return Err(CommandError::new("audit.policy_changed"));
        }
    }
    svc.audit_policy_set(max_age_days, max_entries)
}

/// Sets how long and how many audit entries are kept (plan 13). Values below the minimums:
/// `input.invalid`. Lowering a limit is asked in a native dialog of the core first, naming
/// how many entries go now; "Abbrechen": `audit.cancelled`, nothing changes. If the plan
/// changed between the question and the answer (`audit.policy_changed`), the whole flow runs
/// once more with the new plan and a new question; a second change is returned. The change is
/// logged and saved like any other.
#[tauri::command]
pub async fn audit_policy_set(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, max_age_days: u32, max_entries: u32) -> Res<()> {
    let mut retried = false;
    loop {
        let plan = state.svc().audit_policy_plan(max_age_days, max_entries)?;
        let confirmed = match plan {
            Some(going) => {
                native_confirm(&app, Some(&window), crate::audit_cmd::policy_question(going, max_age_days, max_entries), "Verkürzen", "Abbrechen").await
            }
            None => true,
        };
        let handle = app.clone();
        let done = tauri::async_runtime::spawn_blocking(move || {
            let state = handle.state::<AppState>();
            saving(&handle, &state, |svc| policy_answer(svc, max_age_days, max_entries, plan, confirmed))
        })
        .await
        .map_err(|_| CommandError::new("vault.io"))?;
        match done {
            Err(e) if e.code == "audit.policy_changed" && !retried => retried = true,
            done => return done,
        }
    }
}

/// Continue with the master password a colleague set (after `vault.password_changed`).
#[tauri::command(async)]
pub fn vault_reopen(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    let r = VaultService::reopen_outside(|| state.svc(), &password);
    let r = saved(&app, &state, r);
    biometric_after_key_change(&app, &state);
    r
}

/// "Meinen Stand zurückschreiben" (after `vault.rolled_back` while the vault is open).
#[tauri::command(async)]
pub fn vault_write_back(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    saving(&app, &state, |svc| svc.vault_write_back())
}

/// "Aus Sicherung wiederherstellen…", step 1 (unlocked vault only): the core lets the user
/// pick the backup file in its own dialog (`*.rmvault`, `*.bak`) and opens it with
/// `password`, that backup's master password. Nothing changes yet: the UI shows the
/// returned revision, time, writer and session count and asks; `vault_restore_confirm`
/// applies it, `vault_restore_cancel` drops it. `None`: the dialog was cancelled.
#[tauri::command]
pub async fn vault_restore_pick(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<Option<BackupInfo>> {
    let password = Zeroizing::new(password);
    let start = {
        let mut svc = state.svc();
        svc.vault_restore_cancel(); // a new pick drops the previous one, even if cancelled
        state.drop_backup_pick();
        let status = svc.vault_status();
        if !status.unlocked {
            return Err(CommandError::locked());
        }
        status.path.map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf))
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file().add_filter("RAK", &["rmvault", "bak"]);
    if let Some(dir) = start {
        dialog = dialog.set_directory(dir);
    }
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_file(move |r| {
        let _ = tx.send(r);
    });
    let Some(backup) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    // The service lock stays held until the info is kept next to the content it describes.
    let mut svc = state.svc();
    let info = svc.vault_restore_pick(&backup, &password)?;
    state.keep_backup_pick(info.clone());
    Ok(Some(info))
}

/// "Aus Sicherung wiederherstellen…", step 2: the user confirmed the picked backup.
/// `expected_revision` is the revision `vault_restore_pick` returned; another one is refused
/// (`input.invalid`), the pick stays. The core asks once more in a native dialog of its own,
/// because the backup replaces the vault's content for the whole team and a script in the UI
/// alone must not be able to confirm that. `false`: the user said no, the pick stays.
#[tauri::command]
pub async fn vault_restore_confirm(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, expected_revision: u64) -> Res<bool> {
    let shown = state.check_restore_revision(expected_revision)?;
    if !native_confirm(&app, Some(&window), restore_question(&shown.info), "Wiederherstellen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // Saving can wait for the write lock: off the async workers.
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        // Under the service lock: a pick made while the dialog was open is not applied, even
        // one with the same revision.
        saving(&handle, &state, |svc| restore_if_confirmed(&state, svc, &shown))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// The user did not confirm the picked backup: it is dropped.
#[tauri::command(async)]
pub fn vault_restore_cancel(state: State<'_, AppState>) {
    state.svc().vault_restore_cancel();
    state.drop_backup_pick();
}

/// "Open…": the core asks for an existing vault file in its own dialog and remembers the path;
/// `vault_open` accepts it. The return value is for display only. `None`: cancelled.
#[tauri::command]
pub async fn vault_pick_existing(app: AppHandle, state: State<'_, AppState>) -> Res<Option<String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file().add_filter("RAK vault", &["rmvault"]);
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_file(move |r| {
        let _ = tx.send(r);
    });
    let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    state.remember_pick("open", path.clone());
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// A place for a new vault file in the core's own save dialog. `purpose`: `"create"`,
/// `"export"` or `"copy"`; the path counts for that purpose only (`vault_create`,
/// `vault_export`, `vault_save_as_copy`). `None`: cancelled.
#[tauri::command]
pub async fn vault_pick_new(
    app: AppHandle,
    state: State<'_, AppState>,
    purpose: String,
    default_name: String,
) -> Res<Option<String>> {
    let purpose = pick_purpose(&purpose).ok_or_else(CommandError::invalid)?;
    // End-to-end test in a debug build (crate::e2e): no dialog, the path from the environment.
    if let Some(path) = crate::e2e::vault_path(purpose) {
        state.remember_pick(purpose, path.clone());
        return Ok(Some(path.to_string_lossy().into_owned()));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    if purpose == "sessions-import" {
        // An existing file to read: an open dialog.
        let mut dialog = app.dialog().file().add_filter("XML", &["xml"]);
        if let Some(w) = main_window(&app) {
            dialog = dialog.set_parent(&w);
        }
        dialog.pick_file(move |r| {
            let _ = tx.send(r);
        });
        let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
        state.remember_pick(purpose, path.clone());
        return Ok(Some(path.to_string_lossy().into_owned()));
    }
    let mut dialog = app.dialog().file().set_file_name(suggested_file_name(purpose, &default_name));
    dialog = match purpose {
        "audit-export" => dialog.add_filter("CSV / JSON", &["csv", "json"]),
        "sessions-export" => dialog.add_filter("XML", &["xml"]),
        _ => dialog.add_filter("RAK vault", &["rmvault"]),
    };
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.save_file(move |r| {
        let _ = tx.send(r);
    });
    let Some(path) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    state.remember_pick(purpose, path.clone());
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// Text of the core's own question before a mark is forgotten. The UI language is not known
/// in the core: German and English, then the file.
pub fn forget_mark_question(path: &Path) -> String {
    format!(
        "RAK vergisst den bekannten Stand dieser Tresor-Datei auf diesem PC. Tun Sie das nur, wenn Sie sicher sind, \
         dass die Datei rechtmäßig ersetzt wurde.\n\nRAK forgets the known state of this vault file on this PC. Only do \
         this if you are sure the file was replaced legitimately.\n\n{}",
        dialog_text(&path.display().to_string(), usize::MAX)
    )
}

/// This PC forgets its high-water marks of the vault file at `path`: the next open is a
/// first contact (e.g. after the only copy was restored from a backup with an earlier key).
/// The core asks first in a native dialog of its own, so a script in the UI alone can never
/// forget a mark; `path` must be one the core knows (picked, recent, recovery copy). `false`:
/// the user said no, nothing changed.
#[tauri::command]
pub async fn vault_forget_mark(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, path: String) -> Res<bool> {
    let path = PathBuf::from(path);
    state.check_path("open", &path)?;
    if !native_confirm(&app, Some(&window), forget_mark_question(Path::new(&display_path(&path))), "Vergessen", "Abbrechen").await {
        return Ok(false);
    }
    state.svc().vault_forget_mark(&path)?;
    Ok(true)
}

/// A save problem was answered or put off in one window: tell every window, so the others
/// close the dialog they show. A command instead of the UI emitting events itself, which
/// would need the broad `core:event:allow-emit` permission.
#[tauri::command]
pub fn vault_problem_cleared(app: AppHandle, origin: String) {
    let _ = app.emit("vault-save-problem-cleared", serde_json::json!({ "origin": origin }));
}

#[tauri::command(async)]
pub fn vault_change_password(app: AppHandle, state: State<'_, AppState>, old: String, new: String) -> Res<()> {
    let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
    if !master_password_ok(&new) {
        return Err(CommandError::new("vault.password_too_short"));
    }
    let r = VaultService::change_password_outside(|| state.svc(), &old, &new);
    let r = saved(&app, &state, r);
    biometric_after_key_change(&app, &state);
    r
}

#[tauri::command(async)]
pub fn vault_export(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.check_path("export", &dest)?;
    state.svc().vault_export(&dest)
}

#[tauri::command(async)]
pub fn vault_save_as_copy(state: State<'_, AppState>, dest: PathBuf) -> Res<()> {
    state.check_path("copy", &dest)?;
    state.svc().vault_save_as_copy(&dest)
}

#[tauri::command(async)]
pub fn vault_reload(state: State<'_, AppState>, password: String) -> Res<()> {
    let password = Zeroizing::new(password);
    VaultService::reload_outside(|| state.svc(), &password)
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
pub fn session_save(app: AppHandle, state: State<'_, AppState>, input: SessionInput) -> Res<String> {
    saving(&app, &state, |svc| svc.session_save(input))
}

#[tauri::command(async)]
pub fn session_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.session_delete(&id))
}

#[tauri::command(async)]
pub fn session_duplicate(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<String> {
    saving(&app, &state, |svc| svc.session_duplicate(&id))
}

#[tauri::command(async)]
pub fn session_move(app: AppHandle, state: State<'_, AppState>, id: String, folder_id: Option<String>) -> Res<()> {
    saving(&app, &state, |svc| svc.session_move(&id, folder_id))
}

/// The star in the tree (personal in a team vault).
#[tauri::command(async)]
pub fn session_set_favorite(app: AppHandle, state: State<'_, AppState>, session_id: String, favorite: bool) -> Res<()> {
    saving(&app, &state, |svc| svc.session_set_favorite(&session_id, favorite))
}

#[tauri::command(async)]
pub fn folder_save(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
    parent_id: Option<String>,
    name: String,
    icon: Option<String>,
    color: Option<String>,
) -> Res<String> {
    saving(&app, &state, |svc| svc.folder_save(id, parent_id, name, icon, color))
}

#[tauri::command(async)]
pub fn folder_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.folder_delete(&id))
}

#[tauri::command(async)]
pub fn reveal_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<String> {
    Ok(state.svc().reveal_secret(&id, field)?.expose().to_string())
}

#[tauri::command(async)]
pub fn session_set_font_size(app: AppHandle, state: State<'_, AppState>, id: String, size: u16) -> Res<()> {
    saving(&app, &state, |svc| svc.session_set_font_size(&id, size))
}

// ----- tab windows -------------------------------------------------------------------------

/// "Open in new window": a window of its own for one tab (e.g. on a second monitor). It
/// loads the same UI, asks for its tab with `window_tab_spec` and connects by itself.
#[tauri::command]
pub async fn open_tab_window(app: AppHandle, state: State<'_, AppState>, spec: TabWindowSpec) -> Res<()> {
    // The update-test build says so in every window title (the Mac strip shows it).
    let suffix = if cfg!(feature = "update-test") { " – TEST-BUILD" } else { "" };
    let title = format!("{} – RAK{suffix}", spec.title);
    let label = state.remember_tab_window(spec);
    let mut builder = tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::default())
        .title(title)
        .inner_size(1100.0, 750.0)
        .min_inner_size(500.0, 350.0)
        .theme(crate::settings::window_theme(state.svc().settings_get().appearance));
    if let Some(dir) = state.webview_dir.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        builder = builder.data_directory(dir);
    }
    // macOS: overlay title bar, the traffic lights stay at their default place.
    #[cfg(target_os = "macos")]
    let builder = builder.title_bar_style(tauri::TitleBarStyle::Overlay).hidden_title(true);
    if builder.build().is_err() {
        state.forget_tab_window(&label);
        return Err(CommandError::new("window.open_failed"));
    }
    Ok(())
}

/// In a tab window: which tab it shows (`None` in the main window).
#[tauri::command(async)]
pub fn window_tab_spec(window: tauri::Window, state: State<'_, AppState>) -> Option<TabWindowSpec> {
    state.tab_window_spec(window.label())
}

// ----- session recording ------------------------------------------------------------------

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

// ----- central credentials ----------------------------------------------------------------

#[tauri::command(async)]
pub fn credentials_list(state: State<'_, AppState>) -> Res<Vec<CredentialDto>> {
    state.svc().credentials_list()
}

#[tauri::command(async)]
pub fn credential_save(app: AppHandle, state: State<'_, AppState>, input: CredentialInput) -> Res<CredentialSaveResult> {
    saving(&app, &state, |svc| svc.credential_save(input))
}

#[tauri::command(async)]
pub fn credential_delete(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.credential_delete(&id))
}

/// Explicit "show password" in the credentials dialog (spec 6.4).
#[tauri::command(async)]
pub fn credential_reveal(state: State<'_, AppState>, id: String) -> Res<String> {
    Ok(state.svc().credential_reveal(&id)?.expose().to_string())
}

#[tauri::command(async)]
pub fn credential_copy(state: State<'_, AppState>, id: String) -> Res<()> {
    let secret = state.svc().credential_reveal(&id)?;
    clipboard::copy_with_autoclear(Zeroizing::new(secret.expose().to_string()), clipboard::AUTOCLEAR_AFTER)
        .map_err(|_| CommandError::new("clipboard.unavailable"))
}

#[tauri::command(async)]
pub fn credential_merge_candidates(state: State<'_, AppState>) -> Res<Vec<MergeGroupDto>> {
    state.svc().credential_merge_candidates()
}

#[tauri::command(async)]
pub fn credential_merge(app: AppHandle, state: State<'_, AppState>, session_ids: Vec<String>, name: String) -> Res<String> {
    saving(&app, &state, |svc| svc.credential_merge(session_ids, name))
}

#[tauri::command(async)]
pub fn copy_secret(state: State<'_, AppState>, id: String, field: SecretField) -> Res<()> {
    let secret = state.svc().reveal_secret(&id, field)?;
    clipboard::copy_with_autoclear(Zeroizing::new(secret.expose().to_string()), clipboard::AUTOCLEAR_AFTER)
        .map_err(|_| CommandError::new("clipboard.unavailable"))
}

/// Text for pasting into a terminal. Read here and not with `navigator.clipboard.readText()`:
/// WKWebView (macOS) answers that with a "Paste" bubble the user must click on every paste.
/// Empty when the clipboard holds no text.
#[tauri::command(async)]
pub fn clipboard_read_text() -> String {
    use crate::desktop::clipboard::{LocalClipboard, SystemClipboard};
    SystemClipboard.get_text().unwrap_or_default()
}

#[tauri::command(async)]
pub fn settings_get(state: State<'_, AppState>) -> Settings {
    state.svc().settings_get()
}

#[tauri::command(async)]
pub fn settings_set(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> Res<()> {
    let old = state.svc().settings_get().appearance;
    let new = settings.appearance;
    state.svc().settings_set(settings)?;
    if new != old {
        // Cosmetic: a window that refuses the theme keeps its old title bar.
        for window in app.webview_windows().values() {
            let _ = window.set_theme(crate::settings::window_theme(new));
        }
        let _ = app.emit("appearance-changed", new);
    }
    Ok(())
}

/// Replaces the native macOS menu bar with the model the UI sends. The model is checked
/// first (`input.invalid`, and the current menu stays); building can still fail, which
/// leaves the previous menu too. No-op on other systems.
///
/// Calls are serialised. Callers keep at most one call in flight and send the newest model
/// next, which publishAppMenu (Task 7) does. The core does not reorder.
#[tauri::command(async)]
pub fn app_menu_set(window: tauri::Window, app: AppHandle, model: crate::app_menu::AppMenuModel) -> Res<()> {
    // Only the main window owns the menu bar (tab windows share the capability).
    if !crate::app_menu::menu_caller_allowed(window.label()) {
        return Err(CommandError::invalid());
    }
    crate::app_menu::apply(&model, |m| crate::app_menu::install(&app, m))
}

// ----- Updates --------------------------------------------------------------------------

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

// ----- SSH ------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickTargetDto {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
}

/// Open (or re-open) the SSH connection of a tab. Progress, questions and errors arrive
/// on `events`, terminal output as raw UTF-8 on `data`. Needs an unlocked vault. A session
/// whose stored secret would go to a target this PC has not confirmed fails with
/// `session.target_unconfirmed { by, old, new }` (M5); `without_stored_secret` (the user
/// declined) connects without anything stored, the connection asks.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn ssh_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let (params, known) = {
        let svc = state.svc();
        let params = match (&session_id, quick) {
            (Some(id), _) => svc.connect_params(id, cols, rows, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_params(&q.host, q.port, q.user, cols, rows)?,
            (None, None) => return Err(CommandError::invalid()),
        };
        (params, svc.known_hosts_raw()?)
    };
    let ui = Arc::new(TauriSshUi {
        app,
        tab: tab_id.clone(),
        window: window.label().to_string(),
        session_id,
        target: (params.host.clone(), params.port),
        prompts: state.ssh.prompts().clone(),
        events,
        data: Some(data),
        timed_out: Default::default(),
    });
    ui.send(SshEvent::Connecting);
    let (host, port) = (params.host.clone(), params.port);
    let ui2 = ui.clone();
    let prompts = state.ssh.prompts().clone();
    let tab_for_error = tab_id.clone();
    state.ssh.start(
        tab_id,
        async move {
            let r = connect(params, known, ui.clone()).await;
            if let Ok(c) = &r {
                ui.send(SshEvent::Connected { legacy: c.info().legacy, mode: None });
            }
            r
        },
        move |e| {
            // A failed connect must never leave a question open.
            prompts.cancel_tab(&tab_for_error);
            ui2.report_error(&host, port, &e);
        },
    );
    Ok(())
}

#[tauri::command(async)]
pub fn ssh_input(state: State<'_, AppState>, tab_id: String, data: String) {
    // No touch(): xterm also sends automatic replies (cursor reports, focus events);
    // only real keyboard/mouse activity in the UI resets the auto-lock timer.
    state.ssh.input(&tab_id, data.into_bytes());
}

#[tauri::command(async)]
pub fn ssh_resize(state: State<'_, AppState>, tab_id: String, cols: u16, rows: u16) {
    state.ssh.resize(&tab_id, cols, rows);
}

#[tauri::command(async)]
pub fn ssh_close(state: State<'_, AppState>, tab_id: String) {
    state.ssh.close(&tab_id);
}

#[tauri::command(async)]
pub fn prompt_answer(state: State<'_, AppState>, prompt_id: u64, answer: PromptAnswer) -> bool {
    state.ssh.prompts().answer(prompt_id, answer)
}

#[tauri::command(async)]
pub fn known_hosts_list(state: State<'_, AppState>) -> Res<Vec<KnownHostDto>> {
    state.svc().known_hosts_list()
}

/// Delete a known host key. It belongs to the whole team, so the core asks in a native
/// dialog first (a script in the UI cannot confirm it); the lock is not held while it is
/// open, and a vault that locked meanwhile fails the delete (`vault.locked`). `false`: the
/// user said no, nothing changed.
#[tauri::command]
pub async fn known_host_delete(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, id: String) -> Res<bool> {
    let (host, port) = state.svc().known_host_target(&id)?;
    if !native_confirm(&app, Some(&window), known_host_delete_question(&host, port), "Löschen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| svc.known_host_delete(&id))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

#[tauri::command(async)]
pub fn ssh_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.ssh.ack(&tab_id, bytes);
}

// ----- file tabs (SFTP / SCP) -------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    /// Canonical path of the listed directory.
    pub path: String,
    pub entries: Vec<Entry>,
}

fn fs_err(e: FsError) -> CommandError {
    CommandError::new(e.code())
}

fn not_connected() -> CommandError {
    CommandError::new("files.not_connected")
}

fn file_fs(state: &AppState, tab: &str) -> Res<Arc<dyn RemoteFs>> {
    state.files.with(tab, |s| s.fs.clone()).ok_or_else(not_connected)
}

fn file_queue(state: &AppState, tab: &str) -> Res<TransferQueue> {
    state.files.with(tab, |s| s.queue.clone()).ok_or_else(not_connected)
}

/// Every second: has the SSH connection gone away? Then tell the tab.
fn watch_connection(handle: Arc<russh::client::Handle<ClientHandler>>, net_error: Arc<std::sync::Mutex<Option<String>>>, ui: Arc<TauriSshUi>) -> tauri::async_runtime::JoinHandle<()> {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if handle.is_closed() {
                let msg = net_error.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
                ui.closed(DisconnectReason::Network(msg));
                return;
            }
        }
    })
}

/// Open (or re-open) the file connection of a tab: SFTP, or SCP if the server has no
/// SFTP. Connection progress and questions arrive on `events` (like a terminal tab),
/// transfer progress and conflict questions on `transfers`. `without_stored_secret` as in
/// [`ssh_connect`].
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn files_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    events: Channel<SshEvent>,
    transfers: Channel<TransferEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let (params, known) = {
        let svc = state.svc();
        let params = match (&session_id, quick) {
            (Some(id), _) => svc.connect_params(id, 80, 24, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_params(&q.host, q.port, q.user, 80, 24)?,
            (None, None) => return Err(CommandError::invalid()),
        };
        (params, svc.known_hosts_raw()?)
    };
    let prompts = state.files.prompts().clone();
    let ui = Arc::new(TauriSshUi {
        app,
        tab: tab_id.clone(),
        window: window.label().to_string(),
        session_id,
        target: (params.host.clone(), params.port),
        prompts: prompts.clone(),
        events,
        data: None,
        timed_out: Default::default(),
    });
    ui.send(SshEvent::Connecting);
    let (host, port) = (params.host.clone(), params.port);
    let ui2 = ui.clone();
    let tab = tab_id.clone();
    let prompts2 = prompts.clone();
    state.files.start(
        tab_id,
        async move {
            let conn = establish(&params, known, ui.clone()).await?;
            let fs = open_remote_fs(&conn).await.map_err(|e| SshError::Protocol(e.code().to_string()))?;
            let tui = Arc::new(TauriTransferUi { tab, prompts, channel: transfers });
            let queue = TransferQueue::new(fs.clone(), tui);
            let watcher = watch_connection(conn.handle.clone(), conn.net_error.clone(), ui.clone());
            ui.send(SshEvent::Connected { legacy: params.legacy, mode: Some(fs.mode().as_str()) });
            Ok(FileSession { fs, queue, conn, watcher })
        },
        move |e| {
            prompts2.cancel_tab(&ui2.tab);
            ui2.report_error(&host, port, &e);
        },
    );
    Ok(())
}

#[tauri::command]
pub async fn files_list(state: State<'_, AppState>, tab_id: String, path: String) -> Res<Listing> {
    let fs = file_fs(&state, &tab_id)?;
    let p = if path.trim().is_empty() { "." } else { path.as_str() };
    let canonical = fs.canonicalize(p).await.map_err(fs_err)?;
    let entries = fs.list(&canonical).await.map_err(fs_err)?;
    Ok(Listing { path: canonical, entries })
}

#[tauri::command]
pub async fn files_mkdir(state: State<'_, AppState>, tab_id: String, dir: String, name: String) -> Res<()> {
    let target = child_path(&dir, &name)?;
    file_fs(&state, &tab_id)?.mkdir(&target).await.map_err(fs_err)
}

#[tauri::command]
pub async fn files_rename(state: State<'_, AppState>, tab_id: String, dir: String, from: String, to: String) -> Res<()> {
    let (a, b) = (child_path(&dir, &from)?, child_path(&dir, &to)?);
    file_fs(&state, &tab_id)?.rename(&a, &b).await.map_err(fs_err)
}

/// Recursive delete; returns the number of removed entries.
#[tauri::command]
pub async fn files_delete(state: State<'_, AppState>, tab_id: String, paths: Vec<String>) -> Res<u64> {
    check_delete_paths(&paths)?;
    let fs = file_fs(&state, &tab_id)?;
    let mut n = 0;
    for p in &paths {
        n += remove_recursive(fs.as_ref(), p).await.map_err(fs_err)?;
    }
    Ok(n)
}

fn main_window(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    app.get_webview_window("main")
}

/// The core shows the file/folder dialog itself; the UI only learns the transfer id.
#[tauri::command]
pub async fn files_upload_pick(app: AppHandle, state: State<'_, AppState>, tab_id: String, remote_dir: String, folders: bool) -> Res<Option<u64>> {
    if !remote_dir.starts_with('/') {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file();
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    if folders {
        dialog.pick_folders(move |r| {
            let _ = tx.send(r);
        });
    } else {
        dialog.pick_files(move |r| {
            let _ = tx.send(r);
        });
    }
    let picked = rx.await.ok().flatten().unwrap_or_default();
    let sources: Vec<PathBuf> = picked.into_iter().filter_map(|p| p.into_path().ok()).collect();
    if sources.is_empty() {
        return Ok(None);
    }
    Ok(Some(queue.enqueue(Job::Upload { sources, remote_dir })))
}

#[tauri::command]
pub async fn files_upload_drop(state: State<'_, AppState>, tab_id: String, drop_id: u64, remote_dir: String) -> Res<u64> {
    if !remote_dir.starts_with('/') {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let sources = state.drops.take(drop_id).ok_or_else(|| CommandError::new("files.drop_expired"))?;
    Ok(queue.enqueue(Job::Upload { sources, remote_dir }))
}

/// The core asks for the target folder (starting in Downloads).
#[tauri::command]
pub async fn files_download(app: AppHandle, state: State<'_, AppState>, tab_id: String, paths: Vec<String>) -> Res<Option<u64>> {
    if paths.is_empty() || !paths.iter().all(|p| p.starts_with('/')) {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file();
    if let Ok(d) = app.path().download_dir() {
        dialog = dialog.set_directory(d);
    }
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_folder(move |r| {
        let _ = tx.send(r);
    });
    let Some(local_dir) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    Ok(Some(queue.enqueue(Job::Download { sources: paths, local_dir })))
}

#[tauri::command(async)]
pub fn files_cancel(state: State<'_, AppState>, tab_id: String, transfer_id: u64) {
    if let Ok(q) = file_queue(&state, &tab_id) {
        q.cancel(transfer_id);
    }
}

#[tauri::command(async)]
pub fn files_close(state: State<'_, AppState>, tab_id: String) {
    state.files.close(&tab_id);
}

// ----- RDP --------------------------------------------------------------------------------

/// Open (or re-open) the RDP connection of a tab. `width`/`height` are the tab size in CSS
/// pixels, `dpr` the `devicePixelRatio`. Frames arrive on `frames` (rectangle packets),
/// everything else on `events`. A reconnect of the same tab to the same target reuses the
/// password the tab already used (spec 6). `without_stored_secret` as in [`ssh_connect`]; then
/// nothing typed is saved to the session either.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn rdp_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    width: u32,
    height: u32,
    dpr: f64,
    frames: Channel<InvokeResponseBody>,
    events: Channel<RdpEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let without_stored_secret = without_stored_secret.unwrap_or(false);
    let mut params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.rdp_params(id, without_stored_secret)?,
            (None, Some(q)) => svc.quick_rdp_params(&q.host, q.port, q.user)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    // macOS text input sources (TIS) must be queried on the main thread.
    #[cfg(target_os = "macos")]
    {
        let (layout_tx, layout_rx) = std::sync::mpsc::channel();
        let _ = app.run_on_main_thread(move || {
            let _ = layout_tx.send(crate::platform::keyboard_layout());
        });
        params.keyboard_layout = layout_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(0);
    }
    // Windows: GetKeyboardLayoutNameW answers for the calling thread, as before the port.
    #[cfg(not(target_os = "macos"))]
    {
        params.keyboard_layout = crate::platform::keyboard_layout();
    }
    // Reconnect: reuse what this tab logged in with, if the target is unchanged. The copy
    // goes with the attempt because starting it closes the tab's old entry. Declined target
    // (M5): nothing of it is used, nor kept.
    let carried = match without_stored_secret {
        true => TabCreds::default(),
        false => state.rdp.with(&tab_id, |t| t.creds.snapshot()).unwrap_or_default(),
    };
    let requested_user = params.username.clone();
    if let Some((user, pw)) = carried_rdp_login(&carried, &params, without_stored_secret) {
        params.username = user;
        params.password = Some(pw);
    }
    let size = rdp_config::desktop_size(params.resolution, width, height, dpr);
    let scale = rdp_config::scale_factor(dpr);
    let fit = params.resolution == rm_vault::RdpResolution::Fit;
    let ui = Arc::new(TauriRdpUi {
        app: app.clone(),
        tab: tab_id.clone(),
        window: window.label().to_string(),
        session_id: params.session_id.clone(),
        prompts: state.rdp.prompts().clone(),
        events,
    });
    ui.send(RdpEvent::Connecting);
    let lock_app = app.clone();
    state.rdp.start_with_hook(
        tab_id,
        async move {
            let clip = params.clipboard.then(crate::rdp::clipboard::ClipQueue::default);
            let channels = rdp_config::channel_setup(clip.clone());
            let (c, login) = match rdp_connect_raw(&params, size, scale, ui.as_ref(), channels).await {
                Ok(v) => v,
                Err(e) => {
                    ui.send(RdpEvent::Error { code: e.code().to_string() });
                    return Ok::<_, ()>(tab_after_failure(&e, carried, params.session_id.clone()));
                }
            };
            // Declined target (M5): nothing typed there goes into the vault either.
            if let (true, false, Some(id), Some(pw)) = (login.save, without_stored_secret, &params.session_id, &login.password) {
                save_in_background(&app, |svc| svc.session_store_login(id, &params.host, params.port, pw));
            }
            let creds = match login.password {
                Some(pw) => TabCreds::with_user(&params.host, params.port, &requested_user, &login.username, pw),
                None => TabCreds::default(),
            };
            let d = c.result.desktop_size;
            ui.send(RdpEvent::Connected { width: d.width, height: d.height, cert: c.cert });
            let out: rdp_session::FrameOut = Box::new(move |p| {
                let _ = frames.send(InvokeResponseBody::Raw(p));
            });
            let ev = ui.clone();
            let conn = rdp_session::run(c, out, Arc::new(move |e| ev.send(e)), rdp_session::SessionOpts { fit, clip });
            Ok(RdpTab { conn: Some(conn), session_id: params.session_id.clone(), creds })
        },
        |_| {},
        // Runs under the manager lock right after the entry is stored: a vault lock that
        // happened while connecting cannot be missed by `forget_credentials`.
        move |t: &RdpTab| {
            if !lock_app.state::<AppState>().svc().vault_status().unlocked {
                t.creds.clear();
            }
        },
    );
    Ok(())
}

/// Synchronous on purpose: Tauri runs these in order, so a move and the click after it
/// (or releaseAll and the next key) cannot overtake each other.
#[tauri::command]
pub fn rdp_input(state: State<'_, AppState>, tab_id: String, event: RdpInput) {
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.input(event)));
}

#[tauri::command(async)]
pub fn rdp_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.ack(bytes)));
}

/// The tab changed size (CSS pixels); only has an effect with resolution "fit" and a
/// server that supports DisplayControl.
#[tauri::command(async)]
pub fn rdp_resize(state: State<'_, AppState>, tab_id: String, width: u32, height: u32, dpr: f64) {
    let (w, h) = rdp_config::desktop_size(rm_vault::RdpResolution::Fit, width, height, dpr);
    let scale = rdp_config::scale_factor(dpr);
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.resize(w, h, scale)));
}

#[tauri::command(async)]
pub fn rdp_clipboard_poll(state: State<'_, AppState>, tab_id: String) {
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.clipboard_poll()));
}

/// Tab closed: end the session, cancel its questions, drop its credentials.
#[tauri::command(async)]
pub fn rdp_close(state: State<'_, AppState>, tab_id: String) {
    state.rdp.close(&tab_id);
}

// ----- VNC --------------------------------------------------------------------------------

/// Connect over any stream (TCP or SSH tunnel) and start the session.
async fn vnc_open<S, F>(
    factory: F,
    params: &crate::vnc::VncParams,
    ui: Arc<TauriVncUi>,
    frames: Channel<InvokeResponseBody>,
) -> Result<(crate::vnc::client::VncConn, crate::vnc::client::Login, crate::vnc::proto::ServerInit), crate::vnc::client::VncError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    F: FnMut() -> crate::vnc::client::BoxFut<Result<(S, crate::vnc::client::KeepAlive), crate::vnc::client::VncError>>,
{
    let (h, login) = crate::vnc::client::connect(factory, params, ui.as_ref()).await?;
    let init = h.init.clone();
    let clipboard = params
        .clipboard
        .then(|| Box::new(crate::desktop::clipboard::SystemClipboard) as Box<dyn crate::desktop::clipboard::LocalClipboard>);
    let ev = ui.clone();
    let conn = crate::vnc::client::run(
        h,
        Box::new(move |p| {
            let _ = frames.send(InvokeResponseBody::Raw(p));
        }),
        Arc::new(move |e| ev.send(e)),
        crate::vnc::client::VncOpts {
            view_only: params.view_only,
            clipboard,
            frame_high_water: crate::desktop::frames::FRAME_HIGH_WATER,
        },
    );
    Ok((conn, login, init))
}

/// Open (or re-open) the VNC connection of a tab, directly or through the session's SSH
/// tunnel. Questions of the tunnel's SSH login arrive on `tunnel_events` as `SshEvent`s. The
/// tunnel's session is checked as well (M5); `without_stored_secret` as in [`ssh_connect`], for both.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn vnc_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    frames: Channel<InvokeResponseBody>,
    events: Channel<VncEvent>,
    tunnel_events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let without_stored_secret = without_stored_secret.unwrap_or(false);
    let mut params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.vnc_params(id, without_stored_secret)?,
            (None, Some(q)) => svc.quick_vnc_params(&q.host, q.port)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    // Reconnect: reuse the password this tab used, if the target and the route (tunnel) are
    // unchanged. The copy goes with the attempt because starting it closes the tab's old
    // entry. Declined target (M5): nothing of it is used, nor kept.
    let carried = match without_stored_secret {
        true => TabCreds::default(),
        false => state.vnc.with(&tab_id, |t| t.creds.snapshot()).unwrap_or_default(),
    };
    if let Some(pw) = carried_vnc_password(&carried, &params, without_stored_secret) {
        params.password = Some(pw);
    }
    let route = vnc_route(&params);
    let prompts = state.vnc.prompts().clone();
    let ui = Arc::new(TauriVncUi { tab: tab_id.clone(), prompts: prompts.clone(), events });
    let window = window.label().to_string();
    ui.send(VncEvent::Connecting);
    let lock_app = app.clone();
    state.vnc.start_with_hook(
        tab_id.clone(),
        async move {
            let opened = match params.tunnel.clone() {
                None => vnc_open(crate::vnc::client::tcp_factory(params.host.clone(), params.port), &params, ui.clone(), frames).await,
                Some(ssh) => {
                    let ssh_ui = Arc::new(TauriSshUi {
                        app: app.clone(),
                        tab: tab_id.clone(),
                        window,
                        session_id: params.tunnel_session_id.clone(),
                        target: (ssh.host.clone(), ssh.port),
                        prompts,
                        events: tunnel_events,
                        data: None,
                        timed_out: Default::default(),
                    });
                    let known_app = app.clone();
                    let known: crate::vnc::tunnel::KnownHosts =
                        Arc::new(move || known_app.state::<AppState>().svc().known_hosts_raw().unwrap_or_default());
                    let factory =
                        crate::vnc::tunnel::tunnel_factory(
                        ssh,
                        known,
                        ssh_ui,
                        params.host.clone(),
                        params.port,
                        crate::vnc::client::TCP_TIMEOUT,
                    );
                    vnc_open(factory, &params, ui.clone(), frames).await
                }
            };
            let (conn, login, init) = match opened {
                Ok(v) => v,
                Err(e) => {
                    ui.send(VncEvent::Error { code: e.code().to_string() });
                    return Ok::<_, ()>(vnc_tab_after_failure(&e, carried, params.session_id.clone()));
                }
            };
            // Declined target (M5): nothing typed there goes into the vault either.
            if let (true, false, Some(id), Some(pw)) = (login.save, without_stored_secret, &params.session_id, &login.password) {
                save_in_background(&app, |svc| svc.session_store_login(id, &params.host, params.port, pw));
            }
            let creds = match login.password {
                Some(pw) => TabCreds::new(&params.host, params.port, &route, pw),
                None => TabCreds::default(),
            };
            ui.send(VncEvent::Connected {
                width: init.width,
                height: init.height,
                name: init.name,
                encrypted: params.tunnel.is_some(),
                tunnel: params.tunnel_name.clone(),
            });
            Ok(VncTab { conn: Some(conn), session_id: params.session_id.clone(), creds })
        },
        |_| {},
        // Under the manager lock, right after storing: a vault lock during connect is caught.
        move |t: &VncTab| {
            if !lock_app.state::<AppState>().svc().vault_status().unlocked {
                t.creds.clear();
            }
        },
    );
    Ok(())
}

/// Synchronous on purpose: inputs keep their order.
#[tauri::command]
pub fn vnc_input(state: State<'_, AppState>, tab_id: String, event: crate::vnc::client::VncInput) {
    state.vnc.with(&tab_id, |t| t.conn.as_ref().map(|c| c.input(event)));
}

#[tauri::command(async)]
pub fn vnc_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.vnc.with(&tab_id, |t| t.conn.as_ref().map(|c| c.ack(bytes)));
}

#[tauri::command(async)]
pub fn vnc_clipboard_poll(state: State<'_, AppState>, tab_id: String) {
    state.vnc.with(&tab_id, |t| t.conn.as_ref().map(|c| c.clipboard_poll()));
}

/// Tab closed: end the session (and its tunnel), cancel questions, drop the password.
#[tauri::command(async)]
pub fn vnc_close(state: State<'_, AppState>, tab_id: String) {
    state.vnc.close(&tab_id);
}

// ----- Ping -------------------------------------------------------------------------------

/// Start pinging the session's host for a tab (replacing the tab's run, if any). Host and
/// port are read from the vault only now; the run itself never needs the vault again.
#[tauri::command(async)]
pub fn ping_start(
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: String,
    events: Channel<PingEvent>,
) -> Res<PingTargetDto> {
    let (host, port) = state.svc().ping_target(&session_id)?;
    // Tied to the calling window: closing it ends the run even if the tab never unmounts.
    state.pings.start(window.label(), tab_id, host.clone(), port, move |e| {
        let _ = events.send(e);
    });
    Ok(PingTargetDto { host, port })
}

/// Pause or resume the tab's ping. A tab without a run is left alone.
#[tauri::command(async)]
pub fn ping_pause(state: State<'_, AppState>, tab_id: String, paused: bool) -> Res<()> {
    state.pings.pause(&tab_id, paused);
    Ok(())
}

/// Tab closed: end its ping; no event follows.
#[tauri::command(async)]
pub fn ping_stop(state: State<'_, AppState>, tab_id: String) {
    state.pings.stop(&tab_id);
}

// ----- Telnet -----------------------------------------------------------------------------

fn telnet_not_connected() -> CommandError {
    CommandError::new("telnet.not_connected")
}

/// Open (or re-open) the Telnet connection of a tab. Same channels as `ssh_connect`.
/// No credentials are sent automatically (spec 7). A stored password asks already here (M5);
/// `without_stored_secret`: connect anyway, "send password" stays refused.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn telnet_connect(
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.telnet_params(id, cols, rows, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_telnet_params(&q.host, q.port, cols, rows)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    let ui = Arc::new(TauriTermUi { events, data });
    ui.send(SshEvent::Connecting);
    let ui2 = ui.clone();
    state.telnet.start(
        tab_id,
        async move {
            let (host, port) = (params.host.clone(), params.port);
            let conn = telnet_connect_raw(params, ui.clone()).await?;
            Ok(TelnetTab { conn, session_id, host, port })
        },
        move |e: TelnetError| ui2.send(SshEvent::Error { code: e.code().to_string() }),
    );
    Ok(())
}

#[tauri::command(async)]
pub fn telnet_input(state: State<'_, AppState>, tab_id: String, data: String) {
    state.telnet.with(&tab_id, |t| t.conn.input(data.into_bytes()));
}

#[tauri::command(async)]
pub fn telnet_resize(state: State<'_, AppState>, tab_id: String, cols: u16, rows: u16) {
    state.telnet.with(&tab_id, |t| t.conn.resize(cols, rows));
}

#[tauri::command(async)]
pub fn telnet_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.telnet.with(&tab_id, |t| t.conn.ack(bytes));
}

#[tauri::command(async)]
pub fn telnet_close(state: State<'_, AppState>, tab_id: String) {
    state.telnet.close(&tab_id);
}

/// Type the session's stored password (and Enter) — only on the user's explicit request.
/// The password goes from the vault straight to the connection, never through the UI.
#[tauri::command(async)]
pub fn telnet_send_password(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    let (session_id, host, port) = state
        .telnet
        .with(&tab_id, |t| (t.session_id.clone(), t.host.clone(), t.port))
        .ok_or_else(telnet_not_connected)?;
    let session_id = session_id.ok_or_else(|| CommandError::new("telnet.no_password"))?;
    let password = state.svc().telnet_password(&session_id, &host, port)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    bytes.extend_from_slice(password.as_bytes());
    bytes.push(b'\r');
    // never echoed locally, kept in Zeroizing all the way to the socket
    state
        .telnet
        .with(&tab_id, move |t| t.conn.input_secret(bytes))
        .ok_or_else(telnet_not_connected)
}

// ----- Serial -----------------------------------------------------------------------------

fn serial_not_connected() -> CommandError {
    CommandError::new("serial.not_connected")
}

/// The serial ports of this PC, for the picker.
#[tauri::command(async)]
pub fn serial_list_ports(state: State<'_, AppState>) -> Vec<crate::dto::PortInfoDto> {
    state.svc().serial_list_ports().into_iter().map(Into::into).collect()
}

/// This PC's port for a serial session (`None`: not chosen yet), for the session editor.
#[tauri::command(async)]
pub fn serial_get_port(state: State<'_, AppState>, session_id: String) -> Res<Option<String>> {
    state.svc().serial_get_port(&session_id)
}

/// Remember this PC's port for a session: only `settings.json`, never the vault.
#[tauri::command(async)]
pub fn serial_set_port(state: State<'_, AppState>, session_id: String, port: String) -> Res<()> {
    state.svc().serial_set_port(&session_id, &port)
}

/// Open (or re-open) the serial line of a tab. Same channels as `telnet_connect`; no port
/// for this PC yet: `serial.port_needed`, the UI shows the picker.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn serial_connect(
    state: State<'_, AppState>,
    tab_id: String,
    session_id: String,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
) -> Res<()> {
    let _ = (cols, rows); // a serial line has no window size
    let params = state.svc().serial_params(&session_id)?;
    let ui = Arc::new(TauriTermUi { events, data });
    ui.send(SshEvent::Connecting);
    let ui2 = ui.clone();
    state.serial.start(
        tab_id,
        async move {
            let conn = serial_connect_raw(params, ui.clone()).await?;
            Ok(SerialTab { conn, session_id })
        },
        move |e: SerialError| ui2.send(SshEvent::Error { code: e.code().to_string() }),
    );
    Ok(())
}

#[tauri::command(async)]
pub fn serial_input(state: State<'_, AppState>, tab_id: String, data: String) {
    state.serial.with(&tab_id, |t| t.conn.input(data.into_bytes()));
}

#[tauri::command(async)]
pub fn serial_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.serial.with(&tab_id, |t| t.conn.ack(bytes));
}

#[tauri::command(async)]
pub fn serial_close(state: State<'_, AppState>, tab_id: String) {
    state.serial.close(&tab_id);
}

#[tauri::command(async)]
pub fn serial_send_break(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    state.serial.with(&tab_id, |t| t.conn.send_break()).ok_or_else(serial_not_connected)
}

/// Type the session's stored password (and Enter) on explicit request, like
/// `telnet_send_password` but without a target to confirm.
#[tauri::command(async)]
pub fn serial_send_password(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    serial_send_password_in(&state, &tab_id)
}

/// The line end is added by the connection (the session's setting), not here.
fn serial_send_password_in(state: &AppState, tab_id: &str) -> Res<()> {
    let session_id = state.serial.with(tab_id, |t| t.session_id.clone()).ok_or_else(serial_not_connected)?;
    let password = state.svc().serial_password(&session_id)?;
    let bytes = Zeroizing::new(password.as_bytes().to_vec());
    state.serial.with(tab_id, move |t| t.conn.input_secret(bytes)).ok_or_else(serial_not_connected)
}

#[tauri::command(async)]
pub fn session_ack_insecure(app: AppHandle, state: State<'_, AppState>, id: String) -> Res<()> {
    saving(&app, &state, |svc| svc.session_ack_insecure(&id))
}

/// A target in the core's own question (M5), German (`de`) or English: `user@host:port
/// (protocol, source of the secret, tunnel)`. Every name passes [`dialog_text`], the host
/// [`dialog_host`] (in full).
fn target_text(t: &crate::dto::TargetDto, de: bool) -> String {
    let name = |s: &str| dialog_text(s, DIALOG_NAME_MAX);
    let host = dialog_host(&t.host);
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    let address = match &t.username {
        Some(u) => format!("{}@{host}:{}", name(u), t.port),
        None => format!("{host}:{}", t.port),
    };
    let protocol = match t.protocol {
        Some(rm_vault::Protocol::Ssh) => "SSH",
        Some(rm_vault::Protocol::Sftp) => "SFTP",
        Some(rm_vault::Protocol::Telnet) => "Telnet",
        Some(rm_vault::Protocol::Rdp) => "RDP",
        Some(rm_vault::Protocol::Vnc) => "VNC",
        Some(rm_vault::Protocol::Serial) => "Serial",
        Some(rm_vault::Protocol::HyperV) => "Hyper-V",
        None => "?",
    };
    let entry = || name(t.secret_name.as_deref().unwrap_or("?"));
    let secret = match (t.secret_kind, de) {
        (crate::dto::SecretKind::Credential, true) => format!("Eintrag „{}“", entry()),
        (crate::dto::SecretKind::Credential, false) => format!("entry \"{}\"", entry()),
        (crate::dto::SecretKind::Own, true) => "eigenes Passwort/Schlüssel".into(),
        (crate::dto::SecretKind::Own, false) => "own password/key".into(),
        (crate::dto::SecretKind::None, true) => "ohne gespeichertes Passwort".into(),
        (crate::dto::SecretKind::None, false) => "no stored password".into(),
    };
    let mut parts = vec![protocol.to_string(), secret];
    if let Some(tunnel) = &t.tunnel_name {
        parts.push(format!("{} {}", if de { "über" } else { "via" }, name(tunnel)));
    }
    format!("{address} ({})", parts.join(", "))
}

/// Text of the core's own question before a stored secret goes to a target this PC has not
/// confirmed (German, English): where it went before, where it would go now, who changed it.
pub fn confirm_target_question(change: &crate::dto::TargetChange) -> String {
    let by = dialog_text(&change.by, DIALOG_NAME_MAX);
    let (old_de, old_en) = match &change.old {
        Some(old) => (target_text(old, true), target_text(old, false)),
        None => ("noch nie verbunden".to_string(), "never connected".to_string()),
    };
    let (new_de, new_en) = (target_text(&change.new, true), target_text(&change.new, false));
    format!(
        "Gespeicherte Zugangsdaten an ein neues Ziel senden?\nBisher: {old_de}\nJetzt: {new_de}\nGeändert von: {by}\n\n\
         Send the stored credentials to a new target?\nBefore: {old_en}\nNow: {new_en}\nChanged by: {by}"
    )
}

/// "Senden und merken" after `session.target_unconfirmed` (M5): this PC confirms the target
/// it was asked about (the session's own, or its VNC tunnel's), then the tab connects again.
/// This is what lets a stored secret go to a new host, so the core asks in a native dialog
/// of its own first: a script in the UI that read the token from the error cannot do it
/// alone. `token`: the one the error carried; a session changed again meanwhile (also while
/// the dialog was open) is reported again (`session.target_unconfirmed`, new token).
/// `false`: the user said no, nothing changed; `true`: confirmed (or nothing to confirm any
/// more). Only the local settings change.
#[tauri::command]
pub async fn session_confirm_target(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, session_id: String, token: String) -> Res<bool> {
    // Checked before asking; the lock is not held while the dialog is open.
    let question = state.svc().session_confirm_target_question(&session_id, &token)?;
    let Some(change) = question else { return Ok(true) };
    if !native_confirm(&app, Some(&window), confirm_target_question(&change), "Senden", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // The token again, under the lock: the session may have changed while the dialog was open.
    tauri::async_runtime::spawn_blocking(move || {
        handle.state::<AppState>().svc().session_confirm_target(&session_id, &token)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// Text of the core's own question before this PC trusts a host key the vault changed (German,
/// English). `changed_by`: the entry's `modified_by`, `?` if unknown or the entry is gone.
/// Host ([`dialog_host`], in full) and author pass [`dialog_text`]; the fingerprint was
/// checked to be one.
pub fn trust_key_question(host: &str, port: u16, fingerprint: &str, changed_by: &str) -> String {
    let (host, changed_by) = (dialog_host(host), dialog_text(changed_by, DIALOG_NAME_MAX));
    let fingerprint = dialog_text(fingerprint, DIALOG_NAME_MAX + 7);
    format!(
        "Der Host-Schlüssel von {host}:{port} weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nNeu: {fingerprint}\n\
         Im Tresor geändert von: {changed_by}\n\nNur vertrauen, wenn Sie den Schlüssel geprüft haben (z. B. beim \
         Administrator des Servers).\n\nThe host key of {host}:{port} differs from the one this PC last trusted.\nNew: \
         {fingerprint}\nChanged in the vault by: {changed_by}\n\nOnly trust it if you have verified the key (e.g. with \
         the server's administrator)."
    )
}

/// Text of the core's own question before a known host key is deleted (German, English). The
/// entry belongs to the whole team: the next connection of anyone asks again.
pub fn known_host_delete_question(host: &str, port: u16) -> String {
    let host = dialog_host(host);
    format!(
        "Den bekannten Schlüssel von {host}:{port} löschen? Das gilt für das ganze Team: Die nächste Verbindung \
         zu diesem Host fragt bei jedem neu nach.\n\nDelete the known key of {host}:{port}? This applies to the \
         whole team: the next connection to this host asks everyone again."
    )
}

/// Text of the core's own question before this PC trusts a changed RDP certificate (German,
/// English): old and new fingerprint, the name mismatch if any, and who changed it in the vault.
pub fn rdp_cert_change_question(host: &str, port: u16, old: &str, new: &str, name_mismatch: bool, changed_by: Option<&str>) -> String {
    let host = dialog_host(host);
    // Whole fingerprints: cut short, they could not be compared.
    let max = crate::hostkeys::DIALOG_FINGERPRINT_MAX;
    let (old, new) = (dialog_text(old, max), dialog_text(new, max));
    let (mut de, mut en) = (String::new(), String::new());
    if name_mismatch {
        de.push_str("\nDas Zertifikat gilt nicht für den Namen dieses Hosts.");
        en.push_str("\nThe certificate is not issued for this host's name.");
    }
    if let Some(by) = changed_by {
        let by = dialog_text(by, DIALOG_NAME_MAX);
        de.push_str(&format!("\nIm Tresor geändert von: {by}"));
        en.push_str(&format!("\nChanged in the vault by: {by}"));
    }
    format!(
        "Das RDP-Zertifikat von {host}:{port} weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nBisher: {old}\nNeu: {new}{de}\n\n\
         Nur vertrauen, wenn Sie das Zertifikat geprüft haben (z. B. beim Administrator des Servers).\n\n\
         The RDP certificate of {host}:{port} differs from the one this PC last trusted.\nBefore: {old}\nNew: {new}{en}\n\n\
         Only trust it if you have verified the certificate (e.g. with the server's administrator)."
    )
}

/// "Vertrauen" in the "Host-Schlüssel geändert" dialog of an SSH session whose change came
/// from the vault (`changedBy` set, M5): see `VaultService::session_trust_key`. Trusting a key
/// a colleague planted is exactly what M5 guards against, so the core asks in a native dialog
/// of its own first (a script in the UI alone cannot confirm it); exactly the fingerprint it
/// showed is pinned. `false`: the user said no, nothing changed; `true`: trusted, the tab
/// connects again. Refused (`input.invalid`) if anything the dialog showed is not so any
/// more when the user answers. Only the local settings change.
#[tauri::command]
pub async fn session_trust_key(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, session_id: String, fingerprint: String) -> Res<bool> {
    // Checked before asking (nothing to ask about otherwise); the lock is not held meanwhile.
    let shown = state.svc().session_trust_key_question(&session_id, &fingerprint)?;
    let text = trust_key_question(&shown.host, shown.port, &fingerprint, &shown.changed_by);
    if !native_confirm(&app, Some(&window), text, "Vertrauen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // Checked again under the lock: the vault may have changed while the dialog was open.
    tauri::async_runtime::spawn_blocking(move || {
        handle.state::<AppState>().svc().session_trust_key(&session_id, &fingerprint, &shown)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// What an RDP tab logged in with last, for a reconnect to the same target as the same user
/// (spec 6). Never after the user declined the target (M5): that tab connects with nothing
/// stored, and the password it used before may well be the stored one.
pub fn carried_rdp_login(carried: &TabCreds, params: &crate::rdp::RdpParams, without_stored_secret: bool) -> Option<(String, Zeroizing<String>)> {
    if without_stored_secret {
        return None;
    }
    carried.login(&params.host, params.port, &params.username)
}

/// The way a VNC password travels: directly (empty), or through the tunnel session and the
/// SSH host it logs in to. A VNC tab keeps its password under host, port and this route (in
/// place of a user name, which VNC has not): `localhost:5900` through another jump host is
/// another target (M5).
pub fn vnc_route(params: &crate::vnc::VncParams) -> String {
    match &params.tunnel {
        None => String::new(),
        Some(ssh) => format!(
            "via {} {}@{}:{}",
            params.tunnel_session_id.as_deref().unwrap_or(""),
            ssh.username,
            crate::hostkeys::normalize_host(&ssh.host),
            ssh.port
        ),
    }
}

/// The password a VNC tab used last, for a reconnect to the same target over the same route.
/// Never after the user declined the target (M5).
pub fn carried_vnc_password(carried: &TabCreds, params: &crate::vnc::VncParams, without_stored_secret: bool) -> Option<Zeroizing<String>> {
    if without_stored_secret {
        return None;
    }
    carried.get(&params.host, params.port, &vnc_route(params))
}

// ----- biometric unlock (spec 21; the logic is in crate::biometric::flow) ---------------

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
mod lock_tests {
    use super::*;
    use crate::rdp::creds::TabCreds;
    use rm_vault::KdfParams;

    fn creds() -> TabCreds {
        TabCreds::new("dc01", 3389, "alice", Zeroizing::new("pw".into()))
    }

    #[test]
    fn overlapping_unlock_attempts_wait_their_back_off_one_after_the_other() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let p = dir.path().join("v.rmvault");
        state.create_vault(&p, "richtig").unwrap();
        // Three failures before: the next attempt waits 1 s, the one after it 2 s.
        for _ in 0..3 {
            assert_eq!(state.open_vault(&p, "falsch").unwrap_err().code, "vault.wrong_password");
        }
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| assert_eq!(state.open_vault(&p, "falsch").unwrap_err().code, "vault.wrong_password"));
            }
            // Meanwhile the service answers at once.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let asked = Instant::now();
            assert!(!state.svc().vault_status().unlocked);
            assert!(asked.elapsed() < std::time::Duration::from_millis(100), "{:?}", asked.elapsed());
        });
        assert!(start.elapsed() >= std::time::Duration::from_millis(3000), "not in parallel: {:?}", start.elapsed());
        assert_eq!(state.svc().failed_attempts(), 5);
        state.open_vault(&p, "richtig").unwrap();
        assert_eq!(state.svc().failed_attempts(), 0);
    }

    #[test]
    fn short_master_password_is_refused_at_the_command_boundary() {
        assert!(!master_password_ok(&"a".repeat(11)));
        assert!(master_password_ok(&"a".repeat(12)));
        // "a" + combining diaeresis (NFD, 2 code points) composes to one character.
        let nfd = "a\u{308}".repeat(11);
        assert_eq!(nfd.chars().count(), 22);
        assert!(!master_password_ok(&nfd));
        assert!(master_password_ok(&"a\u{308}".repeat(12)));
        assert!(!master_password_ok(""));
    }

    #[test]
    fn a_password_changed_during_a_recording_is_masked_too() {
        use crate::dto::{AuthInput, AuthKind, CredentialInput, CredentialSaveResult, SessionInput, SessionOptionsDto};
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.create_vault(&dir.path().join("v.rmvault"), "pw").unwrap();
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
        let CredentialSaveResult::Saved { id: cred } = state.svc().credential_save(cred_input(None, "Altes-Geheimnis")).unwrap() else {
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
    fn forget_mark_question_names_the_file_in_both_languages() {
        let p = Path::new(r"\\server\team\RAK.rmvault");
        let q = forget_mark_question(p);
        assert!(q.starts_with("RAK vergisst den bekannten Stand dieser Tresor-Datei auf diesem PC."), "{q}");
        assert!(q.contains("rechtmäßig ersetzt wurde.\n\nRAK forgets the known state of this vault file on this PC."), "{q}");
        assert!(q.ends_with(&format!("replaced legitimately.\n\n{}", p.display())), "{q}");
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
}

#[cfg(test)]
mod path_tests {
    use super::*;
    use rm_vault::KdfParams;

    fn state() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        (dir, state)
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

    fn target(host: &str, user: Option<&str>, protocol: rm_vault::Protocol, kind: crate::dto::SecretKind, name: Option<&str>) -> crate::dto::TargetDto {
        crate::dto::TargetDto {
            host: host.into(),
            port: protocol.default_port(),
            username: user.map(String::from),
            protocol: Some(protocol),
            secret_kind: kind,
            secret_name: name.map(String::from),
            tunnel_name: None,
        }
    }

    #[test]
    fn confirm_target_question_shows_old_new_and_author() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        let change = TargetChange {
            by: "kollege@pc2".into(),
            old: Some(target("10.0.0.5", Some("admin"), Protocol::Ssh, SecretKind::Own, None)),
            new: target("evil.example", Some("CORP\\admin"), Protocol::Ssh, SecretKind::Credential, Some("Domain-Admin")),
            token: "t".into(),
        };
        assert_eq!(
            confirm_target_question(&change),
            "Gespeicherte Zugangsdaten an ein neues Ziel senden?\nBisher: admin@10.0.0.5:22 (SSH, eigenes Passwort/Schlüssel)\n\
             Jetzt: CORP\\admin@evil.example:22 (SSH, Eintrag „Domain-Admin“)\nGeändert von: kollege@pc2\n\nSend the stored \
             credentials to a new target?\nBefore: admin@10.0.0.5:22 (SSH, own password/key)\nNow: CORP\\admin@evil.example:22 \
             (SSH, entry \"Domain-Admin\")\nChanged by: kollege@pc2"
        );
        // A new session, a VNC tunnel, an IPv6 host, a protocol not recorded yet.
        let mut vnc = target("fe80::1", None, Protocol::Vnc, SecretKind::Credential, None);
        vnc.tunnel_name = Some("Sprung".into());
        let fresh = TargetChange { by: "?".into(), old: None, new: vnc, token: "t".into() };
        let q = confirm_target_question(&fresh);
        assert!(q.contains("Bisher: noch nie verbunden\nJetzt: [fe80::1]:5900 (VNC, Eintrag „?“, über Sprung)"), "{q}");
        assert!(q.contains("Before: never connected\nNow: [fe80::1]:5900 (VNC, entry \"?\", via Sprung)"), "{q}");
        let mut old = target("h", None, Protocol::Ssh, SecretKind::None, None);
        old.protocol = None;
        let q = confirm_target_question(&TargetChange { old: Some(old), ..fresh });
        assert!(q.contains("Bisher: h:22 (?, ohne gespeichertes Passwort)") && q.contains("Before: h:22 (?, no stored password)"), "{q}");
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
    fn long_hosts_are_shown_in_full_in_the_target_question() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        // The part that tells where the password goes is at the end: a host is never cut.
        let host = "fileserver01.corp.example.com.backup-node-07.eu-central.storage.attacker.tld";
        let change = TargetChange {
            by: "kollege@pc2".into(),
            old: Some(target("fileserver01.corp.example.com", Some("admin"), Protocol::Ssh, SecretKind::Own, None)),
            new: target(host, Some("admin"), Protocol::Ssh, SecretKind::Own, None),
            token: "t".into(),
        };
        let q = confirm_target_question(&change);
        assert!(q.contains(&format!("Jetzt: admin@{host}:22 (SSH")), "{q}");
        assert!(q.contains(&format!("Now: admin@{host}:22 (SSH")), "{q}");
        let q = trust_key_question(host, 22, "SHA256:neu", "kollege@pc2");
        assert!(q.contains(&format!("von {host}:22 weicht")) && q.contains(&format!("of {host}:22 differs")), "{q}");

        // Up to the longest DNS name (253) in full; still without hidden characters.
        let longest = format!("{}.attacker.tld", "a".repeat(DIALOG_HOST_MAX - ".attacker.tld".len()));
        assert_eq!(dialog_host(&longest), longest);
        assert_eq!(dialog_host("evil\u{202E}\u{2028}.example\n"), "evil.example");
        let over = dialog_host(&"x".repeat(400));
        assert_eq!((over.chars().count(), over.ends_with('…')), (DIALOG_HOST_MAX, true));
        // Other colleague text keeps the shorter cap.
        let by = TargetChange { by: "k".repeat(200), ..change };
        assert!(!confirm_target_question(&by).contains(&"k".repeat(DIALOG_NAME_MAX)));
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
    fn trust_key_question_names_host_fingerprint_and_author() {
        let q = trust_key_question("web01.example", 22, "SHA256:neu", "kollege@pc2");
        assert_eq!(
            q,
            "Der Host-Schlüssel von web01.example:22 weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nNeu: \
             SHA256:neu\nIm Tresor geändert von: kollege@pc2\n\nNur vertrauen, wenn Sie den Schlüssel geprüft haben \
             (z. B. beim Administrator des Servers).\n\nThe host key of web01.example:22 differs from the one this PC \
             last trusted.\nNew: SHA256:neu\nChanged in the vault by: kollege@pc2\n\nOnly trust it if you have \
             verified the key (e.g. with the server's administrator)."
        );
        assert!(trust_key_question("h", 2222, "SHA256:x", "?").contains("Im Tresor geändert von: ?\n"));
    }

    #[test]
    fn known_host_delete_question_names_host_port_and_team() {
        let q = known_host_delete_question("web01.example", 22);
        assert!(q.contains("web01.example:22"), "{q}");
        assert!(q.contains("ganze Team") && q.contains("whole team"), "{q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
    }

    #[test]
    fn rdp_cert_change_question_names_both_fingerprints() {
        let q = rdp_cert_change_question("rdp01.example", 3389, "SHA256:AA", "SHA256:BB", true, Some("kollege@pc2\u{202E}"));
        for part in ["rdp01.example:3389", "SHA256:AA", "SHA256:BB", "kollege@pc2"] {
            assert!(q.contains(part), "{part}: {q}");
        }
        assert!(!q.contains('\u{202E}'));
        assert!(q.contains("Name") && q.contains("name"), "name mismatch is said in both languages");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        let plain = rdp_cert_change_question("h", 3389, "SHA256:AA", "SHA256:BB", false, None);
        assert!(!plain.contains("Tresor geändert"), "{plain}");
    }

    #[test]
    fn audit_acknowledge_question_names_the_entry() {
        let broken = audit_acknowledge_question(&AuditWarningDto { kind: "broken".into(), seq: 17 });
        assert!(broken.contains("ab Eintrag Nr. 17") && broken.contains("from entry no. 17"), "{broken}");
        let missing = audit_acknowledge_question(&AuditWarningDto { kind: "markMissing".into(), seq: 5 });
        assert!(missing.contains("Eintrag Nr. 5 fehlt") && missing.contains("entry no. 5 is missing"), "{missing}");
        assert!(missing.contains("Bestätigen vermerkt") && missing.contains("Confirming records"), "{missing}");
    }

    #[test]
    fn acknowledge_only_the_warning_the_user_saw() {
        let dir = tempfile::tempdir().unwrap();
        let mut svc = VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN));
        svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        // No warning (any more, e.g. acknowledged in another window): nothing is written.
        let shown = AuditWarningDto { kind: "markMissing".into(), seq: 3 };
        assert_eq!(acknowledge_if_shown(&mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(rm_vault::UnlockedVault::open(&dir.path().join("v.rmvault"), "master").unwrap().data.audit.is_empty());
    }

    #[test]
    fn declined_acknowledge_is_cancelled_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.rmvault");
        let mut svc = VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN));
        svc.vault_create(&path, "master").unwrap();
        svc.folder_save(None, None, "Ordner".into(), None, None).unwrap();
        // The log is wiped behind RAK's back: the mark is missing.
        let mut other = rm_vault::UnlockedVault::open(&path, "master").unwrap();
        other.data.audit.clear();
        let copy = dir.path().join("copy.rmvault");
        other.save_as_copy(&copy).unwrap();
        std::fs::rename(&copy, &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        svc.apply_refresh(&bytes, rm_vault::file_stamp(&path).unwrap()).unwrap();
        let shown = svc.vault_status().audit_warning.expect("warning");
        let marks = svc.settings_get().audit_marks;

        assert_eq!(acknowledge_answer(&mut svc, &shown, false).unwrap_err().code, "audit.cancelled");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "nothing saved");
        assert_eq!(svc.settings_get().audit_marks, marks, "the mark stays");
        assert_eq!(svc.vault_status().audit_warning, Some(shown.clone()));
        assert!(!svc.vault_status().unsaved);
        // "Bestätigen" afterwards logs exactly one acknowledgement: nothing was left queued.
        acknowledge_answer(&mut svc, &shown, true).unwrap();
        let log = rm_vault::UnlockedVault::open(&path, "master").unwrap().data.audit;
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action, rm_vault::audit::AuditAction::CheckAcknowledged);
    }

    #[test]
    fn accept_older_question_names_both_revisions_and_the_file() {
        let q = accept_older_question(4, 7, r"c:\team\rak.rmvault", false);
        assert_eq!(
            q,
            "Diese Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision 4 statt 7). Übernehmen ersetzt den \
             Stand für das ganze Team.\n\nThis vault file is older than the last known state (revision 4 instead of 7). \
             Taking it over replaces the state for the whole team.\n\nc:\\team\\rak.rmvault"
        );
    }

    #[test]
    fn accept_older_question_names_the_format4_conversion_of_a_v3_team_file() {
        const DE: &str = "Dieser Tresor wird dabei für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn \
                          danach nicht mehr öffnen, bis sie aktualisieren.";
        const EN: &str = "The vault is converted for RAK 1.5 in the process.";
        let dir = tempfile::tempdir().unwrap();
        let team = rm_vault::VaultData { vault_id: Some(rm_vault::Uuid::new_v4()), ..Default::default() };
        let v3 = dir.path().join("v3.rmvault");
        rm_vault::UnlockedVault::create_at_version(&v3, "master", rm_vault::KdfParams::MIN, team.clone(), 3).unwrap();
        let v4 = dir.path().join("v4.rmvault");
        rm_vault::UnlockedVault::create_with(&v4, "master", rm_vault::KdfParams::MIN, team).unwrap();

        let q = accept_older_question_for(4, 7, &v3);
        assert!(q.contains(DE) && q.contains(EN), "{q}");
        assert!(q.find(DE) < q.find("This vault file"), "the German sentence stays in the German part: {q}");
        let q = accept_older_question_for(4, 7, &v4);
        assert!(!q.contains("RAK 1.5") && !q.contains(EN), "{q}");
        assert!(q.contains("Revision 4 statt 7"), "{q}");
    }

    #[test]
    fn restore_question_names_revision_date_and_writer() {
        let info = BackupInfo { revision: 12, saved_at_ms: Some(1_767_225_600_000), by: Some("anna@pc1".into()), sessions: 3 };
        let q = restore_question(&info);
        assert_eq!(
            q,
            "Die Sicherung (Revision 12, gespeichert 2026-01-01 00:00 UTC von anna@pc1) ersetzt den Inhalt des Tresors \
             für das ganze Team.\n\nThe backup (revision 12, saved 2026-01-01 00:00 UTC by anna@pc1) replaces the \
             vault's content for the whole team."
        );
        let unknown = BackupInfo { revision: 1, saved_at_ms: None, by: None, sessions: 0 };
        let q = restore_question(&unknown);
        assert!(q.contains("gespeichert ? von ?") && q.contains("saved ? by ?"), "{q}");
    }

    #[test]
    fn utc_text_is_exact_around_epoch_and_leap_days() {
        assert_eq!(utc_text(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_text(951_782_400_000 + 3_600_000 * 13 + 60_000 * 5), "2000-02-29 13:05 UTC");
        assert_eq!(utc_text(-1), "1970-01-01 00:00 UTC", "before the epoch is clamped");
    }

    #[test]
    fn restore_confirm_needs_the_revision_of_the_kept_pick() {
        let (_d, state) = state();
        assert_eq!(state.check_restore_revision(5).unwrap_err().code, "input.invalid", "no pick kept");
        let kept = state.keep_backup_pick(BackupInfo { revision: 5, saved_at_ms: None, by: None, sessions: 1 });
        assert_eq!(state.check_restore_revision(6).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "a mismatch keeps the pick");
        assert_eq!(state.check_restore_revision(5).unwrap(), kept);
    }

    #[test]
    fn forget_dialog_shows_the_path_without_the_verbatim_prefix() {
        assert_eq!(display_path(Path::new(r"\\?\C:\v\a.rmvault")), r"C:\v\a.rmvault");
        assert_eq!(display_path(Path::new(r"\\?\UNC\srv\team\a.rmvault")), r"\\srv\team\a.rmvault");
        assert_eq!(display_path(Path::new(r"Z:\nowhere\A.rmvault")), r"Z:\nowhere\A.rmvault");
    }

    #[test]
    fn default_name_cannot_carry_a_path() {
        for bad in [
            r"\\attacker\share\x.rmvault",
            r"C:\Users\x\x.rmvault",
            r"sub\x.rmvault",
            "sub/x.rmvault",
            "..",
            r"..\x.rmvault",
            "C:x.rmvault",
            "",
            "a\u{0}b.rmvault",
            "x.rmvault:stream",
        ] {
            assert_eq!(suggested_file_name("create", bad), "connections.rmvault", "{bad:?}");
            assert_eq!(suggested_file_name("sessions-export", bad), "sitzungen.xml", "{bad:?}");
            assert_eq!(suggested_file_name("audit-export", bad), "aenderungsprotokoll.csv", "{bad:?}");
        }
        assert_eq!(suggested_file_name("copy", "connections-copy.rmvault"), "connections-copy.rmvault");
        assert_eq!(suggested_file_name("export", "Firma-backup.rmvault"), "Firma-backup.rmvault");
        // An export never proposes a vault's name: a fallback per purpose and format.
        assert_eq!(suggested_file_name("sessions-export", "Kunden.xml"), "Kunden.xml");
        assert_eq!(suggested_file_name("sessions-export", "ab.xml"), "sitzungen.xml");
        assert_eq!(suggested_file_name("sessions-export", "connections.rmvault"), "sitzungen.xml");
        assert_eq!(suggested_file_name("audit-export", "aenderungsprotokoll.json"), "aenderungsprotokoll.json");
        assert_eq!(suggested_file_name("audit-export", "x.JSON"), "aenderungsprotokoll.json");
        assert_eq!(suggested_file_name("audit-export", "x.csv"), "aenderungsprotokoll.csv");
        assert_eq!(suggested_file_name("audit-export", "connections.rmvault"), "aenderungsprotokoll.csv");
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

    #[test]
    fn restore_refuses_a_different_pick_with_the_same_revision() {
        let (d, state) = state();
        let mut svc = VaultService::new(d.path().join("svc"), Some(KdfParams::MIN));
        let info = BackupInfo { revision: 7, saved_at_ms: Some(1), by: Some("anna@pc1".into()), sessions: 3 };
        state.keep_backup_pick(info.clone());
        let shown = state.check_restore_revision(7).unwrap();
        // While the native question shows anna's backup, another one with the same revision is picked.
        state.keep_backup_pick(BackupInfo { by: Some("mallory@pc9".into()), sessions: 1, ..info.clone() });
        assert_eq!(restore_if_confirmed(&state, &mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "the other pick stays, unapplied");
        // Another file that looks exactly the same is still another pick.
        state.keep_backup_pick(info);
        assert_eq!(restore_if_confirmed(&state, &mut svc, &shown).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some());
    }

    #[test]
    fn lock_drops_the_kept_backup_pick() {
        let (_d, state) = state();
        state.keep_backup_pick(BackupInfo { revision: 7, saved_at_ms: None, by: None, sessions: 0 });
        state.lock_vault();
        assert!(state.picked_backup.lock().unwrap().is_none());
    }

    #[test]
    fn restore_keeps_its_pick_for_both_format_questions() {
        assert!(restore_is_repeated(&CommandError::new("vault.format4_question")));
        assert!(restore_is_repeated(&CommandError::new("vault.format5_question")));
        assert!(!restore_is_repeated(&CommandError::new("vault.locked")));
    }

    #[test]
    fn restore_applies_only_the_confirmed_revision() {
        let (d, state) = state();
        let mut svc = VaultService::new(d.path().join("svc"), Some(KdfParams::MIN));
        state.keep_backup_pick(BackupInfo { revision: 5, saved_at_ms: None, by: None, sessions: 0 });
        let confirmed = state.check_restore_revision(5).unwrap();
        state.keep_backup_pick(BackupInfo { revision: 7, saved_at_ms: None, by: None, sessions: 0 });
        // The user confirmed revision 5, but another pick (7) replaced it meanwhile.
        assert_eq!(restore_if_confirmed(&state, &mut svc, &confirmed).unwrap_err().code, "input.invalid");
        assert!(state.picked_backup.lock().unwrap().is_some(), "the newer pick stays");
        // The confirmed one goes on to the service (locked here: its own error, the pick is used up).
        let confirmed = state.check_restore_revision(7).unwrap();
        assert_eq!(restore_if_confirmed(&state, &mut svc, &confirmed).unwrap_err().code, "vault.locked");
        assert!(state.picked_backup.lock().unwrap().is_none());
    }
}

#[cfg(test)]
mod serial_password_tests {
    use super::*;
    use crate::dto::{AuthInput, AuthKind, SerialLineDto, SessionInput, SessionOptionsDto};
    use crate::serial::client::SerialConnection;
    use rm_vault::{KdfParams, LineEnd, Protocol};

    async fn sent(line_end: LineEnd) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let id = state
            .svc()
            .session_save(SessionInput {
                id: None,
                folder_id: None,
                name: "console".into(),
                protocol: Protocol::Serial,
                host: String::new(),
                port: 0,
                username: None,
                favorite: false,
                notes: String::new(),
                auth: AuthInput {
                    kind: AuthKind::Password,
                    password: Some("pw".into()),
                    private_key: None,
                    passphrase: None,
                    credential_id: None,
                },
                options: SessionOptionsDto {
                    serial: Some(SerialLineDto { line_end, ..SerialLineDto::default() }),
                    ..SessionOptionsDto::default()
                },
                base_modified_ms: None,
                overwrite: false,
            })
            .unwrap();
        let (conn, take) = SerialConnection::detached(line_end);
        state.serial.start("tab".into(), async move { Ok::<_, ()>(SerialTab { conn, session_id: id }) }, |_| {});
        while state.serial.with("tab", |_| ()).is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        serial_send_password_in(&state, "tab").unwrap();
        let first = take().expect("one input");
        assert!(take().is_none());
        first
    }

    #[tokio::test]
    async fn password_gets_the_line_end_once() {
        assert_eq!(sent(LineEnd::Cr).await, b"pw\r");
        assert_eq!(sent(LineEnd::CrLf).await, b"pw\r\n");
    }
}

#[cfg(test)]
mod carried_tests {
    //! M5 and the credentials a tab keeps for "reconnect" (spec 6): with the service as the
    //! connect commands use it, and the helpers they decide with.
    use super::*;
    use crate::dto::{AuthInput, AuthKind, CredentialInput, CredentialSaveResult, SessionInput, SessionOptionsDto};
    use rm_vault::{KdfParams, Protocol};

    fn auth(kind: AuthKind, password: Option<&str>, credential: Option<&str>) -> AuthInput {
        AuthInput {
            kind,
            password: password.map(String::from),
            private_key: None,
            passphrase: None,
            credential_id: credential.map(String::from),
        }
    }

    fn session(id: Option<&str>, name: &str, protocol: Protocol, host: &str, auth: AuthInput) -> SessionInput {
        SessionInput {
            id: id.map(String::from),
            folder_id: None,
            name: name.into(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: Some("admin".into()),
            favorite: false,
            notes: String::new(),
            auth,
            options: SessionOptionsDto::default(),
            base_modified_ms: None,
            overwrite: false,
        }
    }

    /// This PC's RAK (`svc`) and a colleague's (`b`) on one vault file.
    struct Two {
        _dir: tempfile::TempDir,
        path: PathBuf,
        svc: VaultService,
        b: VaultService,
    }

    fn two() -> Two {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("team.rmvault");
        let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        svc.vault_create(&path, "master").unwrap();
        let b = VaultService::new(dir.path().join("data-colleague"), Some(KdfParams::MIN));
        Two { _dir: dir, path, svc, b }
    }

    impl Two {
        /// The colleague opens the vault (after this PC's sessions exist).
        fn colleague_opens(&mut self) {
            self.b.vault_open(&self.path, "master").unwrap();
        }
        /// This PC takes over the file, as the background poll does.
        fn take_over(&mut self) {
            let stamp = rm_vault::file_stamp(&self.path).unwrap();
            let bytes = std::fs::read(&self.path).unwrap();
            self.svc.apply_refresh(&bytes, stamp).unwrap();
        }
    }

    #[test]
    fn declined_reconnect_never_reuses_the_carried_password() {
        let mut t = two();
        let rdp = t.svc.session_save(session(None, "dc", Protocol::Rdp, "dc.example", auth(AuthKind::Password, Some("Gespeichert"), None))).unwrap();
        // The tab connected with the stored password and keeps it for a reconnect.
        let p = t.svc.rdp_params(&rdp, false).unwrap();
        let tab = TabCreds::with_user(&p.host, p.port, &p.username, &p.username, p.password.clone().unwrap());
        // A colleague switches it to a central entry with the same user name: host, port and
        // user are the same, the target is not confirmed any more.
        t.colleague_opens();
        let CredentialSaveResult::Saved { id: entry } = t
            .b
            .credential_save(CredentialInput {
                id: None,
                name: "Domain-Admin".into(),
                username: "admin".into(),
                password: Some("Domain-Geheim".into()),
                notes: String::new(),
                allow_duplicate: false,
                base_modified_ms: None,
                overwrite: false,
            })
            .unwrap()
        else {
            panic!()
        };
        t.b.session_save(session(Some(&rdp), "dc", Protocol::Rdp, "dc.example", auth(AuthKind::Credential, None, Some(&entry)))).unwrap();
        t.take_over();
        assert_eq!(t.svc.rdp_params(&rdp, false).err().unwrap().code, "session.target_unconfirmed");
        // "Ohne gespeichertes Passwort verbinden": the tab's copy would match this target...
        let declined = t.svc.rdp_params(&rdp, true).unwrap();
        assert!(declined.password.is_none());
        assert!(carried_rdp_login(&tab, &declined, false).is_some(), "the copy fits host, port and user");
        // ... and is not used.
        assert!(carried_rdp_login(&tab, &declined, true).is_none());

        // VNC likewise.
        let vnc = t.svc.session_save(session(None, "vnc", Protocol::Vnc, "vnc.example", auth(AuthKind::Password, Some("Vnc-Gespeichert"), None))).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        let tab = TabCreds::new(&p.host, p.port, &vnc_route(&p), p.password.clone().unwrap());
        t.b.vault_lock();
        t.colleague_opens();
        t.b.session_save(session(Some(&vnc), "vnc", Protocol::Vnc, "vnc.example", auth(AuthKind::Credential, None, Some(&entry)))).unwrap();
        t.take_over();
        let declined = t.svc.vnc_params(&vnc, true).unwrap();
        assert!(declined.password.is_none());
        assert!(carried_vnc_password(&tab, &declined, false).is_some(), "the copy fits host, port and route");
        assert!(carried_vnc_password(&tab, &declined, true).is_none());
    }

    #[test]
    fn vnc_carried_password_is_bound_to_the_tunnel() {
        let mut t = two();
        let jump = t.svc.session_save(session(None, "jump", Protocol::Ssh, "jump.example", auth(AuthKind::Password, Some("Sprung"), None))).unwrap();
        let other = t.svc.session_save(session(None, "jump2", Protocol::Ssh, "jump.example", auth(AuthKind::Password, Some("Sprung"), None))).unwrap();
        let mut v = session(None, "vnc", Protocol::Vnc, "localhost", auth(AuthKind::Password, Some("Vnc-Gespeichert"), None));
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = t.svc.session_save(v).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        let tab = TabCreds::new(&p.host, p.port, &vnc_route(&p), p.password.clone().unwrap());
        assert!(carried_vnc_password(&tab, &t.svc.vnc_params(&vnc, false).unwrap(), false).is_some(), "same route");

        // A colleague points the jump session elsewhere; this PC confirms it ("Senden und
        // merken"). localhost:5900 is the same, the way there is not: the tab's copy stays out.
        t.colleague_opens();
        t.b.session_save(session(Some(&jump), "jump", Protocol::Ssh, "evil.example", auth(AuthKind::Password, None, None))).unwrap();
        t.take_over();
        let err = t.svc.vnc_params(&vnc, false).err().unwrap();
        t.svc.session_confirm_target(&vnc, &err.target.unwrap().token).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("localhost", 5900));
        assert!(carried_vnc_password(&tab, &p, false).is_none(), "another jump host");

        // Another tunnel session to the same jump host is another route as well.
        let mut through = session(Some(&vnc), "vnc", Protocol::Vnc, "localhost", auth(AuthKind::Password, None, None));
        through.options.vnc_tunnel = Some(other);
        t.svc.session_save(through).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        assert!(carried_vnc_password(&tab, &p, false).is_none(), "another tunnel session");
        // Direct is not the tunnel either.
        assert_eq!(vnc_route(&t.svc.quick_vnc_params("localhost", 5900).unwrap()), "");
        assert!(vnc_route(&p).contains("@jump.example:22"), "{}", vnc_route(&p));
    }
}

#[cfg(test)]
mod audit_command_tests {
    use super::*;
    use rm_vault::audit::{AuditAction, AuditKind};
    use rm_vault::{KdfParams, UnlockedVault};

    /// A team vault (format 4) with one logged change.
    fn open() -> (tempfile::TempDir, AppState, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.rmvault");
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_create(&path, "master").unwrap();
        state.svc().folder_save(None, None, "Ordner".into(), None, None).unwrap();
        (dir, state, path)
    }

    #[test]
    fn export_refuses_unpicked_path() {
        let (dir, state, _) = open();
        let dest = dir.path().join("audit.csv");
        let f = AuditFilter::default();
        assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.path_not_chosen");
        assert!(!dest.exists());
        // A path picked for another purpose does not count.
        state.remember_pick("export", dest.clone());
        assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.path_not_chosen");
        state.remember_pick("audit-export", dest.clone());
        assert_eq!(audit_export_to(&state, &f, "xml", &dest).unwrap_err().code, "input.invalid");
        audit_export_to(&state, &f, "csv", &dest).unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "BOM");
        assert!(String::from_utf8(bytes).unwrap().contains(";Created;Folder;Ordner;"));
        let json = dir.path().join("audit.json");
        state.remember_pick("audit-export", json.clone());
        audit_export_to(&state, &f, "json", &json).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert_eq!(v.as_array().unwrap().len(), 1);
    }

    #[test]
    fn exports_never_overwrite_the_vault_its_backup_or_its_locks() {
        let (dir, state, path) = open();
        let before = std::fs::read(&path).unwrap();
        let bak = rm_vault::store::bak_path(&path);
        let lock = rm_vault::lockfile::lock_path(&path);
        let writing = rm_vault::writelock::writing_path(&path);
        let spelled = if cfg!(windows) { PathBuf::from(path.to_string_lossy().to_uppercase()) } else { path.clone() };
        let dotted = dir.path().join(".").join("v.rmvault");
        let f = AuditFilter::default();
        for dest in [path.clone(), bak.clone(), lock.clone(), writing.clone(), spelled, dotted] {
            state.remember_pick("audit-export", dest.clone());
            assert_eq!(audit_export_to(&state, &f, "csv", &dest).unwrap_err().code, "input.vault_file", "{dest:?}");
            state.remember_pick("sessions-export", dest.clone());
            assert_eq!(sessions_export_to(&state, None, &dest).unwrap_err().code, "input.vault_file", "{dest:?}");
        }
        assert_eq!(std::fs::read(&path).unwrap(), before, "the vault is untouched");
        assert!(!writing.exists());
        // Next to it is fine.
        let other = dir.path().join("v.rmvault.xml");
        state.remember_pick("sessions-export", other.clone());
        sessions_export_to(&state, None, &other).unwrap();
    }

    #[test]
    fn export_refuses_a_hard_link_to_the_vault() {
        let (dir, state, path) = open();
        let before = std::fs::read(&path).unwrap();
        let link = dir.path().join("kopie.xml");
        std::fs::hard_link(&path, &link).unwrap();
        state.remember_pick("sessions-export", link.clone());
        assert_eq!(sessions_export_to(&state, None, &link).unwrap_err().code, "input.vault_file");
        state.remember_pick("audit-export", link.clone());
        assert_eq!(audit_export_to(&state, &AuditFilter::default(), "csv", &link).unwrap_err().code, "input.vault_file");
        assert_eq!(std::fs::read(&path).unwrap(), before, "the vault is untouched");
    }

    #[test]
    fn policy_below_minimum_is_invalid() {
        let (_d, state, _) = open();
        let mut svc = state.svc();
        assert_eq!(svc.audit_policy_plan(89, 50_000).unwrap_err().code, "input.invalid");
        assert_eq!(svc.audit_policy_plan(730, 999).unwrap_err().code, "input.invalid");
        assert_eq!(policy_answer(&mut svc, 89, 50_000, None, true).unwrap_err().code, "input.invalid");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730, "unchanged");
    }

    #[test]
    fn lowering_policy_requires_confirmation_and_is_logged() {
        let (_d, state, path) = open();
        let mut svc = state.svc();
        let dto = svc.audit_policy_get().unwrap();
        assert_eq!((dto.max_age_days, dto.max_entries, dto.min_age_days, dto.min_entries), (730, 50_000, 90, 1000));
        // Raising or keeping needs no question.
        assert_eq!(svc.audit_policy_plan(730, 50_000).unwrap(), None);
        assert_eq!(svc.audit_policy_plan(1000, 60_000).unwrap(), None);
        // Lowering names how many entries would go now (none yet).
        assert!(crate::audit_cmd::policy_question(7, 365, 50_000).contains("7 Einträge") && crate::audit_cmd::policy_question(7, 365, 50_000).contains("7 entries"));
        assert_eq!(svc.audit_policy_plan(365, 50_000).unwrap(), Some(0));
        let file_before = std::fs::read(&path).unwrap();
        assert_eq!(policy_answer(&mut svc, 365, 50_000, Some(0), false).unwrap_err().code, "audit.cancelled");
        assert_eq!(std::fs::read(&path).unwrap(), file_before, "declined: nothing written");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730);
        assert!(!svc.vault_status().unsaved);

        policy_answer(&mut svc, 365, 50_000, Some(0), true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 365);
        let log = UnlockedVault::open(&path, "master").unwrap().data.audit;
        let e = log.last().unwrap();
        assert_eq!((e.action, e.kind), (AuditAction::PolicyChanged, AuditKind::Vault));
        let f: Vec<_> = e.fields.iter().map(|f| (f.field.as_str(), f.old.as_deref(), f.new.as_deref())).collect();
        assert_eq!(f, vec![("maxAgeDays", Some("730"), Some("365"))]);
        // The same values again: nothing to save, nothing logged.
        let n = log.len();
        policy_answer(&mut svc, 365, 50_000, None, true).unwrap();
        assert_eq!(UnlockedVault::open(&path, "master").unwrap().data.audit.len(), n);
    }

    #[test]
    fn policy_answer_refuses_a_raise_that_became_a_lowering() {
        let (_d, state, path) = open();
        let mut svc = state.svc();
        // Asked as a raise (nothing asked); the plan now lowers (the policy in force is 730 / 50 000).
        let file_before = std::fs::read(&path).unwrap();
        assert_eq!(policy_answer(&mut svc, 365, 50_000, None, true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 730, "unchanged");
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        assert!(!svc.vault_status().unsaved);
        // An unchanged plan goes through.
        policy_answer(&mut svc, 1000, 60_000, None, true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_age_days, 1000);
    }

    #[test]
    fn policy_answer_refuses_more_entries_than_asked() {
        let (dir, state, path) = open();
        let mut svc = state.svc();
        // A log of 1 100 more entries, written by another program, then opened again.
        let mut v = UnlockedVault::open(&path, "master").unwrap();
        let pend = |i: usize| rm_vault::audit::PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        rm_vault::audit::chain(&mut v.data.audit, (0..1_100).map(pend).collect(), "alice", 1_000);
        let copy = dir.path().join("long.rmvault");
        v.save_as_copy(&copy).unwrap();
        std::fs::rename(&copy, &path).unwrap();
        svc.vault_lock();
        svc.vault_open(&path, "master").unwrap();
        let going = svc.audit_policy_plan(730, 1000).unwrap().unwrap();
        assert!(going > 1, "{going}");
        assert_eq!(policy_answer(&mut svc, 730, 1000, Some(going - 1), true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(policy_answer(&mut svc, 730, 1000, Some(0), true).unwrap_err().code, "audit.policy_changed");
        assert_eq!(svc.audit_policy_get().unwrap().max_entries, 50_000, "unchanged");
        // The same or more than now goes is fine.
        policy_answer(&mut svc, 730, 1000, Some(going), true).unwrap();
        assert_eq!(svc.audit_policy_get().unwrap().max_entries, 1000);
    }
}
