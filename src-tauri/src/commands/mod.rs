//! Thin Tauri command wrappers around [`VaultService`]. All logic lives in the service.
//! Commands are `async` so Argon2 and the unlock back-off never block the UI thread.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tauri::State;
use zeroize::Zeroizing;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult};

use crate::clipboard;
use crate::dto::*;
use crate::files::drops::DropStore;
use crate::files::fs::{remove_recursive, Entry, FsError, RemoteFs};
use crate::files::manager::{check_delete_paths, child_path, FileManager, FileSession};
use crate::files::open_remote_fs;
use crate::files::tauri_ui::TauriTransferUi;
use crate::files::transfer::{Job, TransferEvent, TransferQueue};
use crate::prompts::{PromptAnswer, Prompts};
use crate::rdp::config as rdp_config;
use crate::rdp::connect::connect as rdp_connect_raw;
use crate::rdp::creds::TabCreds;
use crate::rdp::input::RdpInput;
use crate::rdp::session::{self as rdp_session, RdpEvent};
use crate::rdp::tauri_ui::{forget_credentials, tab_after_failure, RdpTab, TauriRdpUi};
use crate::serial::client::connect as serial_connect_raw;
use crate::serial::SerialTab;
use crate::service::{KnownHostQuestion, VaultService};
use crate::settings::Settings;
use crate::ssh::client::{connect, establish, ClientHandler, DisconnectReason, Ended, SshError, SshUi};
use crate::ssh::manager::{Closeable, ConnManager, Reservation, SshManager};
use crate::ssh::tauri_ui::{SshEvent, TauriSshUi};
use crate::telnet::client::{connect as telnet_connect_raw, TelnetError};
use crate::telnet::tauri_ui::{TauriTermUi, TelnetTab};
use crate::vnc::client::{VncError, VncEvent};
use crate::vnc::tauri_ui::{forget_vnc_credentials, vnc_tab_after_failure, TauriVncUi, VncTab};

mod audit;
mod biometric;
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
#[cfg(test)]
mod test_support;
mod update;
mod vault;
mod vnc;

pub use audit::*;
pub use biometric::*;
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
pub use update::*;
pub use vault::*;
pub use vnc::*;

pub struct AppState {
    pub svc: Mutex<VaultService>,
    /// [`VaultService::unlocked_flag`] of `svc`.
    pub unlocked: Arc<std::sync::atomic::AtomicBool>,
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
    /// The last known size of each window by label, see [`AppState::note_window_event`].
    pub window_sizes: Mutex<std::collections::HashMap<String, tauri::PhysicalSize<u32>>>,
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
    /// Counts [`AppState::lock_vault`], the locks from outside an unlock: OS session lock,
    /// suspend, the idle timer, the lock button, an update. See [`AppState::locks_so_far`].
    pub vault_locks: std::sync::atomic::AtomicU64,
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
/// chosen for exactly that purpose. Paths compare as text (case on Windows, `\\?\`); the UI sends
/// back the one it got from the core. `path` is never looked up: on Windows merely that logs in
/// to the host of `\\host\share` with the user's NTLM credentials.
pub fn path_allowed(state: &AppState, purpose: &str, path: &Path, settings: &Settings, recovery: Option<&Path>) -> bool {
    let picked = state.picked.lock().unwrap_or_else(|e| e.into_inner()).get(purpose).cloned();
    let mut candidates: Vec<&Path> = picked.as_deref().into_iter().collect();
    if purpose == "open" {
        candidates.extend(settings.recent_vaults.iter().map(PathBuf::as_path));
        candidates.extend(recovery);
    }
    let text = |p: &Path| crate::settings::canonical_text(&p.to_string_lossy(), cfg!(windows));
    let given = text(path);
    candidates.iter().any(|p| text(p) == given)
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

/// A host name for a native dialog: [`dialog_text`] up to [`DIALOG_HOST_MAX`], a gap in it as one
/// space. A name with non-ASCII characters is followed by its ASCII (`xn--`) form, so a look-alike
/// domain shows, also one that differs only by a blank which the text itself does not show.
pub fn dialog_host(s: &str) -> String {
    // As the core stores it and connects to it. This is converted, not the shown text, which has lost
    // what is blank.
    let given = crate::text::clean_name(s);
    let shown = crate::text::closed_off(dialog_text(&crate::text::single_spaced(&given), DIALOG_HOST_MAX));
    if given.is_ascii() {
        return shown;
    }
    // Not converted: a name longer than any DNS name.
    let convert = given.chars().count() <= DIALOG_HOST_MAX;
    // Only if it stands for this very name: the conversion leaves some characters out (Hangul fillers,
    // variation selectors) and makes plain letters of others (wide, bold or raised ones), so the result
    // can be the ASCII form of the host this one only reads like. A part typed as `xn--` is the same name.
    let unicode = |label: &str| if label.is_ascii() { idna::domain_to_unicode(label).0 } else { label.to_string() };
    let name = crate::hostkeys::normalize_host(&given).split('.').map(unicode).collect::<Vec<_>>().join(".");
    let same = |ascii: &str| idna::domain_to_unicode(ascii).0 == name;
    match convert.then(|| idna::domain_to_ascii(&given)) {
        Some(Ok(ascii)) if same(&ascii) => format!("{shown} ({})", crate::text::single_spaced(&ascii)),
        _ => format!("{shown} (ungültiger internationaler Name / invalid international name)"),
    }
}

/// [`dialog_host`] in front of a port: an IPv6 address in brackets.
pub fn dialog_url_host(s: &str) -> String {
    let host = dialog_host(s);
    match host.contains(':') {
        true => format!("[{host}]"),
        false => host,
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

/// The last button of [`question_buttons`].
const BUTTON_CLOSE: &str = "Schließen";

/// The buttons of [`native_confirm`], in an order where no single key means yes: a question can
/// open while the user types, and a server chooses when. Enter presses the first button, on
/// Windows and Linux Space as well; on macOS Space (with keyboard navigation on) presses the last
/// one. The plugin reports Escape and a closed window as the last button too, so two buttons are
/// not enough: `ok` stands between two that mean no.
fn question_buttons(ok: &str, cancel: &str) -> MessageDialogButtons {
    debug_assert!(ok != cancel && ok != BUTTON_CLOSE, "the answer is told apart by its label");
    MessageDialogButtons::YesNoCancelCustom(cancel.into(), ok.into(), BUTTON_CLOSE.into())
}

/// Whether `answer` is the button `ok` of [`question_buttons`]. Anything else is a no, also a
/// result the plugin does not give for these buttons.
fn answered_yes(answer: &MessageDialogResult, ok: &str) -> bool {
    matches!(answer, MessageDialogResult::Custom(label) if label == ok)
}

/// When the last native question or file dialog of RAK closed, whichever window it belonged to,
/// or another window uncovered what is under it ([`AppState::note_window_event`],
/// [`question_uncovered`]).
static DIALOG_CLOSED: Mutex<Option<Instant>> = Mutex::new(None);

/// A native question or file dialog has just closed: the first thing in the callback of each.
/// Returns when the one before it did.
fn native_dialog_closed() -> Option<Instant> {
    DIALOG_CLOSED.lock().unwrap_or_else(|e| e.into_inner()).replace(Instant::now())
}

/// A window that is not RAK's own covered a question and has gone, or the question went first
/// ([`crate::platform::uncover_questions`]).
fn question_uncovered() {
    native_dialog_closed();
}

/// How long a question that opened at `opened` and was answered at `answered` could be read.
/// `closed`: when another native dialog closed last. That one may have covered the question, or
/// come before it: macOS shows a second sheet of a window only once the first is gone.
fn readable_for(opened: Instant, closed: Option<Instant>, answered: Instant) -> Duration {
    answered.saturating_duration_since(closed.map_or(opened, |c| c.max(opened)))
}

/// How long a question can be read before a yes counts.
const YES_AFTER: Duration = Duration::from_millis(1500);

/// Whether the answer `yes`, given when the question had been readable for `open`
/// ([`readable_for`]), counts. A no always does. A yes right away was typed for something else:
/// Tab and Enter, as for a completion in a terminal, press the button `ok` too, and so does the
/// second click of a double click that answered the dialog on top.
fn answer_counts(yes: bool, open: Duration) -> bool {
    !yes || open >= YES_AFTER
}

/// How often the main thread is asked for a beat while a question is open.
const BEAT_EVERY: Duration = Duration::from_millis(100);

/// The longest time between two beats that is no stall.
const BEAT_GAP: Duration = Duration::from_millis(500);

/// How much of the time between two beats counts at most as time to read. A main thread that is not
/// busy beats more often than that; in the rest of a longer gap the question may not be on the screen
/// yet, or a click on it may be waiting.
const BEAT_COUNTS: Duration = Duration::from_millis(200);

/// The beats of the main thread since a question opened. It shows the question and hands over the
/// click on a button, and a script in the page can keep it busy for seconds: the question is not on
/// the screen yet then, or a click right after it came up is answered late.
#[derive(Debug, Default)]
struct Heartbeat {
    /// Whether the main thread runs anything RAK asks for while a question is open.
    runs: bool,
    /// The last beat.
    last: Option<Instant>,
    /// How long the main thread had kept up at the last beat.
    steady: Duration,
}

impl Heartbeat {
    /// How long the main thread had kept up at `now`: nothing after a gap longer than [`BEAT_GAP`],
    /// and at most [`BEAT_COUNTS`] of a shorter one.
    fn steady_at(&self, now: Instant) -> Duration {
        match self.last.map(|last| now.saturating_duration_since(last)) {
            Some(gap) if gap <= BEAT_GAP => self.steady + gap.min(BEAT_COUNTS),
            _ => Duration::ZERO,
        }
    }

    fn beat(&mut self, now: Instant) {
        (self.runs, self.last, self.steady) = (true, Some(now), self.steady_at(now));
    }

    /// How long the main thread had kept up when the question was answered at `answered`. `None`:
    /// not known, it ran nothing.
    fn steady_for(&self, answered: Instant) -> Option<Duration> {
        self.runs.then(|| self.steady_at(answered))
    }
}

/// What becomes of the answer to a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Counts,
    /// Too early ([`answer_counts`]): the question is shown again.
    TooEarly,
    /// Only the main thread speaks against it: the question is shown again.
    Stalled,
}

/// The verdict on the answer `yes` to a question that could be read for `open` ([`answer_counts`])
/// while the main thread had kept up for `steady` ([`Heartbeat::steady_for`]). The answer right
/// after one that was [`Verdict::Stalled`] (`before`) goes by `open` alone: on a system that keeps
/// the main thread waiting while a question is open, no yes would ever count otherwise.
fn verdict(yes: bool, open: Duration, steady: Option<Duration>, before: Option<Verdict>) -> Verdict {
    if !answer_counts(yes, open) {
        return Verdict::TooEarly;
    }
    match steady {
        Some(steady) if before != Some(Verdict::Stalled) && !answer_counts(yes, steady) => Verdict::Stalled,
        _ => Verdict::Counts,
    }
}

/// The question that opened at `opened` closes with `answer`: whether that is the button `ok`, how
/// long it could be read, and how long the main thread had kept up ([`Heartbeat::steady_for`]).
fn question_closed(
    answer: &MessageDialogResult,
    ok: &str,
    opened: Instant,
    heart: &Mutex<Heartbeat>,
) -> (bool, Duration, Option<Duration>) {
    let now = Instant::now();
    let steady = heart.lock().unwrap_or_else(|e| e.into_inner()).steady_for(now);
    (answered_yes(answer, ok), readable_for(opened, native_dialog_closed(), now), steady)
}

/// Ask the main thread for a beat, once it has shown what waits to be shown. Before that it hides what
/// covers a question, also when it is too busy for the beat.
fn ask_for_beat(app: &AppHandle, heart: &Arc<Mutex<Heartbeat>>) {
    let heart = heart.clone();
    let _ = app.run_on_main_thread(move || {
        heart.lock().unwrap_or_else(|e| e.into_inner()).runs = true;
        crate::platform::uncover_questions(question_uncovered);
        crate::platform::when_idle(move || heart.lock().unwrap_or_else(|e| e.into_inner()).beat(Instant::now()));
    });
}

/// The core's own warning; `true` only if the user pressed the button `ok` ([`question_buttons`]).
/// A yes that does not count ([`verdict`]) shows the same question again. A callback and a
/// oneshot, so no worker thread waits while the dialog is open.
pub(crate) async fn native_confirm(app: &AppHandle, parent: Option<&tauri::Window>, text: String, ok: &str, cancel: &str) -> bool {
    native_answer(app, parent, text, ok, cancel).await.0
}

/// [`native_confirm`], and how long the question could be read when it was answered.
async fn native_answer(app: &AppHandle, parent: Option<&tauri::Window>, text: String, ok: &str, cancel: &str) -> (bool, Duration) {
    let mut before = None;
    loop {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let mut dialog =
            app.dialog().message(text.as_str()).title("RAK").kind(MessageDialogKind::Warning).buttons(question_buttons(ok, cancel));
        if let Some(w) = parent {
            dialog = dialog.parent(w);
        } else if let Some(w) = main_window(app) {
            dialog = dialog.parent(&w);
        }
        let label = ok.to_string();
        let heart = Arc::new(Mutex::new(Heartbeat::default()));
        let beats = heart.clone();
        let opened = Instant::now();
        dialog.show_with_result(move |answer| {
            let _ = tx.send(question_closed(&answer, &label, opened, &beats));
        });
        let answer = loop {
            // The first one right behind the question itself, which waits for the main thread too.
            ask_for_beat(app, &heart);
            tokio::select! {
                answer = &mut rx => break answer,
                _ = tokio::time::sleep(BEAT_EVERY) => {}
            }
        };
        let Ok((yes, open, steady)) = answer else { return (false, Duration::ZERO) };
        let verdict = verdict(yes, open, steady, before);
        if verdict == Verdict::Counts {
            return (yes, open);
        }
        before = Some(verdict);
    }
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

    /// The revision the user confirms must be the one of the backup the core keeps: that pick. It is
    /// compared as the page has it, whose numbers are exact up to 2^53 only: a backup made while
    /// somebody had raised the revision can be above that. [`BackupPick::serial`] tells picks apart.
    pub fn check_restore_revision(&self, expected: f64) -> Res<BackupPick> {
        match &*self.picked_backup.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(pick) if pick.info.revision as f64 == expected => Ok(pick.clone()),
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
    pub fn log_write(&self, tab: &str, lines: &[crate::terminal_log::LogLine]) -> std::io::Result<()> {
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

    fn window_open(&self, label: &str) -> bool {
        label == "main" || self.tab_windows.lock().unwrap_or_else(|e| e.into_inner()).contains_key(label)
    }

    /// The tab window `label` was closed. That does not unmount its tabs, so what they run ends
    /// here: pings, connections (or what a failed one left, with its password) and recordings.
    pub fn close_window(&self, label: &str) {
        // First: what a command of this window still starts finds it closed, see `reserve`.
        self.forget_tab_window(label);
        self.pings.stop_window(label);
        self.ssh.close_window(label);
        self.files.close_window(label);
        self.telnet.close_window(label);
        self.serial.close_window(label);
        self.rdp.close_window(label);
        self.vnc.close_window(label);
        self.logs.stop_window(label, "tab closed", crate::platform::local_time());
    }

    /// [`ConnManager::reserve`] for a tab of the window `window`; a window that is closed gets a
    /// reservation that starts nothing.
    fn reserve<C: Closeable>(&self, conns: &ConnManager<C>, window: &str, tab: &str) -> Reservation<C> {
        let place = conns.reserve(window, tab);
        // Only now: a window that closes from here on finds the reservation.
        if !self.window_open(window) {
            conns.close_window(window);
        }
        place
    }

    /// A window of RAK can cover a native question of another window as well, and a script in the
    /// page can close it, or end its full screen, at the first click of a double click.
    pub fn note_window_event(&self, label: &str, event: &tauri::WindowEvent) {
        if self.window_uncovers(label, event) {
            native_dialog_closed();
        }
    }

    /// Whether `event` may have uncovered what is under the window. Linux reports the size with
    /// every move too: one that did not change is none.
    fn window_uncovers(&self, label: &str, event: &tauri::WindowEvent) -> bool {
        let mut sizes = self.window_sizes.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            tauri::WindowEvent::Resized(size) => sizes.insert(label.to_string(), *size) != Some(*size),
            tauri::WindowEvent::Destroyed => {
                sizes.remove(label);
                true
            }
            _ => false,
        }
    }

    /// Whether a clipboard poll of a remote desktop may read the local clipboard: only while the
    /// window that asks has the focus, else the server got what the user copies in other
    /// programs, and never behind the lock screen. The UI stops polling by itself, but which
    /// focus events it gets depends on the WebView. Never waits: while the service is busy (a save
    /// to a slow share) this poll is skipped, the next one comes a second later.
    pub fn may_share_clipboard(&self, window_focused: bool) -> bool {
        use std::sync::TryLockError;
        window_focused
            && match self.svc.try_lock() {
                Ok(svc) => svc.vault_status().unlocked,
                Err(TryLockError::Poisoned(e)) => e.into_inner().vault_status().unlocked,
                Err(TryLockError::WouldBlock) => false,
            }
    }

    /// Whether a paste may read the local clipboard now, on the same terms. The core cannot tell a
    /// paste from a script in the page that asks, but that gets nothing in the background and
    /// nothing behind the lock screen. Does not need the service, which a save to a slow share
    /// holds for seconds: a paste must not be skipped then, nor come after what is typed next.
    pub fn may_paste(&self, window_focused: impl FnOnce() -> bool) -> bool {
        self.unlocked.load(std::sync::atomic::Ordering::SeqCst) && window_focused()
    }

    pub fn lock_vault(&self) {
        // Counted before the service lock is taken: an unlock that holds it and still sees the
        // old count is locked by this call afterwards.
        self.vault_locks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.svc().vault_lock();
        self.forget_vault_secrets();
        // Recordings belong to the connection, which keeps running: just mark the moment.
        self.logs.note_all(&format!("[vault locked {}]", crate::platform::local_time().time()));
    }

    /// How many times [`Self::lock_vault`] ran so far. An unlock command reads it when it
    /// begins, before the path check, and hands it to [`Self::open_vault`] and the like: the
    /// service's epoch is read only once the open has the service lock, after the path check,
    /// the wait for the unlock gate, resolving the path (slow on a share) and, for biometric
    /// unlock, the whole system prompt. A lock in that time must keep the vault locked too.
    pub fn locks_so_far(&self) -> u64 {
        self.vault_locks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether [`Self::lock_vault`] ran since the unlock began at `since`
    /// ([`Self::locks_so_far`]); if so, the service is locked (again). Called with the
    /// service lock held, so a lock after this check comes after it and locks too.
    fn locked_since(&self, svc: &mut VaultService, since: u64) -> bool {
        let locked = self.locks_so_far() != since;
        if locked {
            svc.vault_lock();
        }
        locked
    }

    /// An open that ended with `r`: the vault it installed stays only if no lock came since
    /// `since` (one during the key derivation the service already tells by its epoch).
    fn opened_since<T>(&self, since: u64, r: Res<T>) -> Res<T> {
        let v = r?;
        if self.locked_since(&mut self.svc(), since) {
            self.forget_vault_secrets();
            return Err(CommandError::new("vault.changed_meanwhile"));
        }
        Ok(v)
    }

    /// Opening or creating a vault locks the current one first: same clean-up as a lock.
    /// The back-off and Argon2 run without the service lock, so the window and connections
    /// finishing meanwhile do not wait for them. `since`: [`Self::locks_so_far`] when the
    /// command began.
    pub fn open_vault(&self, path: &Path, password: &str, since: u64) -> Res<OpenResult> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        self.opened_since(since, VaultService::open_outside(|| self.svc(), path, password, None))
    }

    /// [`Self::open_vault`] for a file below the high-water mark the user chose to take over.
    pub fn open_vault_accept_older(&self, path: &Path, password: &str, expected_revision: u64, since: u64) -> Res<OpenResult> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        self.opened_since(since, VaultService::open_outside(|| self.svc(), path, password, Some(expected_revision)))
    }

    /// Runs under the service lock: a lock since `since` creates no file at all.
    pub fn create_vault(&self, path: &Path, password: &str, since: u64) -> Res<VaultStatus> {
        self.forget_vault_secrets();
        let _gate = self.gate();
        let mut svc = self.svc();
        if self.locked_since(&mut svc, since) {
            return Err(CommandError::new("vault.changed_meanwhile"));
        }
        svc.vault_create(path, password)
    }

    /// Unlock the vault file at `path` with Windows Hello or Touch ID, as [`Self::open_vault`]:
    /// the previous vault's secrets go, and the unlock gate is held for the open.
    pub fn biometric_unlock(
        &self,
        bio: &dyn crate::biometric::BiometricProvider,
        path: &Path,
        lang: &str,
        since: u64,
    ) -> Res<OpenResult> {
        let before_open = || {
            self.forget_vault_secrets();
            self.gate()
        };
        self.opened_since(since, crate::biometric::flow::unlock(&self.svc, bio, path, lang, before_open))
    }

    /// See [`AppState::unlock_gate`]. Always taken before the service lock, never while holding it.
    fn gate(&self) -> MutexGuard<'_, ()> {
        self.unlock_gate.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn new(svc: VaultService) -> Self {
        // One broker for terminal and file tabs: `prompt_answer` serves both.
        let prompts = Prompts::default();
        AppState {
            unlocked: svc.unlocked_flag(),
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
            window_sizes: Mutex::new(std::collections::HashMap::new()),
            webview_dir: Mutex::new(None),
            picked: Mutex::new(std::collections::HashMap::new()),
            picked_backup: Mutex::new(None),
            backup_picks: std::sync::atomic::AtomicU64::new(0),
            portable: std::sync::atomic::AtomicBool::new(false),
            instance_lock: Mutex::new(None),
            update: Mutex::new(Default::default()),
            vault_locks: std::sync::atomic::AtomicU64::new(0),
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

/// Write an export to `dest`, but never over one of `files` ([`VaultService::vault_files`]), and
/// over nothing but a plain file. Not while the service lock is held: the folders of both may be on a
/// slow share, and somebody else may have put anything there.
fn write_export(files: &[PathBuf], dest: &Path, bytes: &[u8]) -> Res<()> {
    refuse_vault_file(files, dest)?;
    rm_vault::plain_file::write(dest, bytes).map_err(|_| CommandError::new("vault.io"))
}

/// `input.vault_file` when `dest` is the open vault file, its `.bak` or one of its lock
/// files (`files`): the save dialog asked to overwrite, but an export must never replace the
/// team's vault.
fn refuse_vault_file(files: &[PathBuf], dest: &Path) -> Res<()> {
    let target = resolved(dest);
    // A hard link to the vault under another name has another path but is the same file. A
    // new file cannot be one; a file that cannot be compared (a vault file that is gone) is
    // not the same, the path has decided on it.
    if files.iter().any(|f| resolved(f) == target || is_same_file(dest, f)) {
        return Err(CommandError::new("input.vault_file"));
    }
    Ok(())
}

/// Whether both paths lead to the same file. Nothing is opened: a named pipe would wait for its
/// other end.
#[cfg(unix)]
fn is_same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    id(a).is_some_and(|a| id(b) == Some(a))
}
#[cfg(not(unix))]
fn is_same_file(a: &Path, b: &Path) -> bool {
    a.is_file() && b.is_file() && same_file::is_same_file(a, b).unwrap_or(false)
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
    fn clipboard_is_shared_only_from_a_focused_window_with_an_unlocked_vault() {
        let (dir, state) = state();
        assert!(!state.may_share_clipboard(true), "no vault open");
        state.create_vault(&dir.path().join("v.rmvault"), "master", state.locks_so_far()).unwrap();
        assert!(state.may_share_clipboard(true));
        assert!(!state.may_share_clipboard(false), "another program has the focus");
        let busy = state.svc();
        assert!(!state.may_share_clipboard(true), "a poll does not wait for a save");
        drop(busy);
        state.lock_vault();
        assert!(!state.may_share_clipboard(true), "behind the lock screen");
    }

    #[test]
    fn a_paste_needs_the_focus_and_an_unlocked_vault_but_not_the_service() {
        let (dir, state) = state();
        assert!(!state.may_paste(|| true), "no vault open");
        state.create_vault(&dir.path().join("v.rmvault"), "master", state.locks_so_far()).unwrap();
        assert!(state.may_paste(|| true));
        assert!(!state.may_paste(|| false), "another program has the focus");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let busy = state.svc();
            s.spawn(|| tx.send(state.may_paste(|| true)));
            let during_a_save = rx.recv_timeout(Duration::from_secs(5));
            drop(busy);
            assert_eq!(during_a_save, Ok(true), "neither lost nor late");
        });
        state.lock_vault();
        assert!(!state.may_paste(|| true), "behind the lock screen");
        state.open_vault(&dir.path().join("v.rmvault"), "master", state.locks_so_far()).unwrap();
        assert!(state.may_paste(|| true), "unlocked again");
    }

    /// The commands need a real window, so this only checks what they ask: the polls before and
    /// after they read (see the tests of the sessions), the paste right before.
    #[test]
    fn clipboard_polls_and_pastes_ask_before_they_read() {
        for (name, src) in [("rdp", include_str!("rdp.rs")), ("vnc", include_str!("vnc.rs"))] {
            let body = src.split(&format!("pub fn {name}_clipboard_poll(")).nth(1).unwrap().split("\n}\n").next().unwrap();
            let asks = ".clipboard_poll(|| state.may_share_clipboard(crate::platform::window_focused(&window)))";
            assert!(body.contains(asks), "{name}");
        }
        let body = include_str!("credentials.rs").split("fn clipboard_read_text(").nth(1).unwrap().split("\n}\n").next().unwrap();
        assert!(body.contains(".may_paste(|| crate::platform::window_focused(&window))"), "{body}");
        assert!(body.contains("read_text(may_read)"), "{body}");
    }

    /// The commands need a real window, so this only checks that none waits for the service lock
    /// before the manager knows the tab (what that is for, see the tests of the manager).
    #[test]
    fn connect_commands_reserve_the_tab_before_they_wait() {
        for (name, src) in [
            ("ssh", include_str!("ssh.rs")),
            ("files", include_str!("files.rs")),
            ("telnet", include_str!("telnet.rs")),
            ("serial", include_str!("serial.rs")),
            ("rdp", include_str!("rdp.rs")),
            ("vnc", include_str!("vnc.rs")),
        ] {
            let body = src.split(&format!("pub fn {name}_connect(")).nth(1).unwrap().split("\n}\n").next().unwrap();
            let before = body.split("state.svc()").next().unwrap();
            let reserves = format!("let place = state.reserve(&state.{name}, window.label(), &tab_id);");
            assert!(before.contains(&reserves), "{name}");
            assert!(body.contains("place.start"), "{name}");
        }
    }

    /// The labels of a question, in the order the dialog plugin gets them.
    fn labels(buttons: &MessageDialogButtons) -> Vec<String> {
        match buttons {
            MessageDialogButtons::OkCancelCustom(a, b) => vec![a.clone(), b.clone()],
            MessageDialogButtons::YesNoCancelCustom(a, b, c) => vec![a.clone(), b.clone(), c.clone()],
            other => panic!("{other:?}"),
        }
    }

    /// What tauri-plugin-dialog 2.9.0 (`show_message_dialog`) makes of the result `r` of rfd,
    /// which has the same values, on every platform.
    fn reported(buttons: &MessageDialogButtons, r: MessageDialogResult) -> MessageDialogResult {
        use MessageDialogResult::{Cancel, Custom, No, Ok, Yes};
        match (r, buttons) {
            (Ok, MessageDialogButtons::OkCancelCustom(ok, _)) => Custom(ok.clone()),
            (Cancel, MessageDialogButtons::OkCancelCustom(_, cancel)) => Custom(cancel.clone()),
            (Yes, MessageDialogButtons::YesNoCancelCustom(yes, _, _)) => Custom(yes.clone()),
            (No, MessageDialogButtons::YesNoCancelCustom(_, no, _)) => Custom(no.clone()),
            (Cancel, MessageDialogButtons::YesNoCancelCustom(_, _, cancel)) => Custom(cancel.clone()),
            (r, _) => r,
        }
    }

    /// Read from rfd 0.18.0: what each backend returns for the button `i` of `n`.
    fn pressed(platform: &str, labels: &[String], i: usize) -> MessageDialogResult {
        use MessageDialogResult::{Cancel, Custom, No, Ok, Yes};
        match (platform, labels.len(), i) {
            // GTK returns its response ids, the others the label.
            ("linux", 2, 0) => Ok,
            ("linux", 2, 1) | ("linux", 3, 2) => Cancel,
            ("linux", 3, 0) => Yes,
            ("linux", 3, 1) => No,
            _ => Custom(labels[i].clone()),
        }
    }

    #[test]
    fn no_key_answers_a_question_with_yes() {
        let buttons = question_buttons("Vertrauen", "Abbrechen");
        let labels = labels(&buttons);
        let yes = |r: MessageDialogResult| answered_yes(&reported(&buttons, r), "Vertrauen");
        let last = labels.len() - 1;
        for platform in ["windows", "macos", "linux"] {
            // Enter: the first button is the default.
            assert!(!yes(pressed(platform, &labels, 0)), "{platform}: Enter");
            // Space: the focused button. NSAlert focuses the last one added, the others the first.
            let focused = if platform == "macos" { last } else { 0 };
            assert!(!yes(pressed(platform, &labels, focused)), "{platform}: Space");
            // Escape, Alt+F4, the X, a dialog that could not be shown, a sheet ended from outside.
            assert!(!yes(MessageDialogResult::Cancel), "{platform}: Escape or closed");
            // The button itself still works, and only that one.
            let accepting: Vec<&str> =
                (0..=last).filter(|i| yes(pressed(platform, &labels, *i))).map(|i| labels[i].as_str()).collect();
            assert_eq!(accepting, ["Vertrauen"], "{platform}");
        }
    }

    #[test]
    fn only_the_accepting_label_is_a_yes() {
        use MessageDialogResult::{Cancel, Custom, No, Ok, Yes};
        for (ok, cancel) in [("Vertrauen", "Abbrechen"), ("Installieren / Install", "Abbrechen / Cancel")] {
            assert!(answered_yes(&Custom(ok.into()), ok));
            for no in [cancel, BUTTON_CLOSE, "", "Ok", "Yes"] {
                assert!(!answered_yes(&Custom(no.into()), ok), "{no:?}");
            }
            // Not given for custom buttons: a changed plugin must not turn one into a yes.
            for no in [Yes, No, Ok, Cancel] {
                assert!(!answered_yes(&no, ok), "{no:?}");
            }
        }
    }

    #[test]
    fn a_yes_right_after_the_question_opened_does_not_count() {
        let ms = Duration::from_millis;
        for (open, counts) in [(0, false), (300, false), (1499, false), (1500, true), (60_000, true)] {
            assert_eq!(answer_counts(true, ms(open)), counts, "yes after {open} ms");
            assert!(answer_counts(false, ms(open)), "no after {open} ms");
        }
    }

    #[test]
    fn a_yes_right_after_another_dialog_closed_does_not_count() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        // Opened first, then for four seconds under (or, on macOS, behind) another one.
        for (closed, answered, counts) in
            [(None, 1499, false), (None, 1500, true), (Some(4000), 4200, false), (Some(4000), 5499, false), (Some(4000), 5500, true)]
        {
            let open = readable_for(start, closed.map(|c| start + ms(c)), start + ms(answered));
            assert_eq!(answer_counts(true, open), counts, "closed {closed:?}, answered {answered}");
        }
        // One that closed before the question opened changes nothing.
        assert_eq!(readable_for(start + ms(100), Some(start), start + ms(1600)), ms(1500));
        assert_eq!(readable_for(start, Some(start + ms(9)), start + ms(5)), ms(0), "answered while the other one closes");
    }

    /// The verdict on a yes `answered` ms after the question opened, with the main thread's beats at
    /// `beats` ms; `before`: the verdict on the answer before it.
    fn yes_with_beats(beats: impl IntoIterator<Item = u64>, answered: u64, before: Option<Verdict>) -> Verdict {
        let (start, ms) = (Instant::now(), Duration::from_millis);
        let mut heart = Heartbeat::default();
        beats.into_iter().for_each(|b| heart.beat(start + ms(b)));
        let answered = start + ms(answered);
        verdict(true, readable_for(start, None, answered), heart.steady_for(answered), before)
    }

    #[test]
    fn a_yes_counts_while_the_main_thread_keeps_up() {
        use Verdict::{Counts, TooEarly};
        assert_eq!(yes_with_beats((0..1500).step_by(100), 1500, None), Counts);
        assert_eq!(yes_with_beats((0..60_000).step_by(100), 60_000, None), Counts);
        assert_eq!(yes_with_beats((0..3000).step_by(200), 3000, None), Counts, "a slow PC");
        assert_eq!(yes_with_beats((0..4000).step_by(500), 4000, None), Counts, "a very slow one takes longer");
        assert_eq!(yes_with_beats((0..1400).step_by(100), 1400, None), TooEarly);
    }

    #[test]
    fn a_yes_after_the_main_thread_stalled_does_not_count() {
        use Verdict::{Counts, Stalled};
        // Before the question was on the screen: what piled up runs at once, and then the click.
        assert_eq!(yes_with_beats([8000, 8001, 8002, 8100, 8200], 8300, None), Stalled);
        assert_eq!(yes_with_beats([0, 8000, 8001, 8100, 8200], 8300, None), Stalled);
        // Between that and the answer: the click waited, and is handled before or after the next beat.
        assert_eq!(yes_with_beats([0, 100, 200], 1900, None), Stalled);
        assert_eq!(yes_with_beats([0, 100, 200, 1899], 1900, None), Stalled);
        // Long read, but the last click waited all the same.
        assert_eq!(yes_with_beats((0..10_000).step_by(100), 10_500, None), Stalled);
        // It can be read again for one and a half seconds.
        assert_eq!(yes_with_beats((8000..9500).step_by(100), 9500, None), Counts);
    }

    #[test]
    fn a_hang_too_short_for_a_stall_is_hardly_time_to_read() {
        use Verdict::{Counts, Stalled};
        // The question comes up at 490 ms, and a click at 1050 ms waits until 1520 ms.
        assert_eq!(yes_with_beats([0, 490, 590, 690, 790, 890, 990, 1040], 1520, None), Stalled);
        // One such hang after the other.
        assert_eq!(yes_with_beats([0, 436, 854, 1314, 1805], 1820, None), Stalled);
        assert_eq!(yes_with_beats((0..3000).step_by(500), 3000, None), Stalled);
        // After one such hang, a little more time is enough.
        assert_eq!(yes_with_beats([0, 490, 590, 690, 790, 890, 990, 1090, 1190, 1290, 1390, 1490, 1590, 1690], 1800, None), Counts);
    }

    #[test]
    fn without_a_beat_the_time_alone_decides() {
        // The main thread of Windows or macOS might run nothing for RAK while a question is open.
        assert_eq!(yes_with_beats([], 1500, None), Verdict::Counts);
        assert_eq!(yes_with_beats([], 1499, None), Verdict::TooEarly);
        // It runs what RAK asks for, but never got to a beat: that is a stall.
        let waits = Heartbeat { runs: true, ..Heartbeat::default() };
        assert_eq!(waits.steady_for(Instant::now()), Some(Duration::ZERO));
    }

    #[test]
    fn a_stall_never_keeps_a_question_from_being_answered() {
        use Verdict::{Counts, Stalled, TooEarly};
        // The main thread stops with the first beat, each time.
        assert_eq!(yes_with_beats([0], 5000, None), Stalled);
        assert_eq!(yes_with_beats([0], 5000, Some(Stalled)), Counts, "the next answer: the time alone");
        assert_eq!(yes_with_beats([0], 1499, Some(Stalled)), TooEarly);
        assert_eq!(yes_with_beats([0], 5000, Some(TooEarly)), Stalled, "only the one right after a stall");
        // A no always counts.
        for steady in [None, Some(Duration::ZERO)] {
            assert_eq!(verdict(false, Duration::ZERO, steady, None), Counts);
        }
    }

    #[test]
    fn a_yes_right_after_something_covered_the_question_does_not_count() {
        let start = Instant::now();
        question_uncovered();
        let closed = native_dialog_closed();
        assert!(closed.is_some_and(|t| t >= start), "the time starts anew");
        // Open for four seconds, and the main thread kept up.
        let read = Duration::from_secs(4);
        let open = readable_for(start.checked_sub(read).unwrap(), closed, Instant::now());
        assert_eq!(verdict(true, open, Some(read), None), Verdict::TooEarly);
        assert_eq!(verdict(false, open, Some(read), None), Verdict::Counts, "a no always does");
    }

    /// Without a beat the time alone decides, so no other test would notice that nobody asks for one.
    #[test]
    fn an_open_question_asks_the_main_thread_for_beats() {
        let src = include_str!("mod.rs");
        let body = |name: &str| src.split(&format!("fn {name}(")).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
        let wait = body("native_answer").split("let answer = loop {").nth(1).unwrap();
        assert!(wait.split("tokio::select!").next().unwrap().contains("\n            ask_for_beat(app, &heart);\n"));
        assert!(wait.contains("\n                _ = tokio::time::sleep(BEAT_EVERY) => {}\n"));
        let on_main_thread = body("ask_for_beat").split("\n    let _ = app.run_on_main_thread(move || {\n").nth(1).unwrap();
        let (first, beat) = on_main_thread.split_once("\n        crate::platform::when_idle(move || heart.lock()").unwrap();
        assert!(beat.contains("beat(Instant::now())"));
        assert!(first.contains("\n        crate::platform::uncover_questions(question_uncovered);"), "not only when it is idle");
    }

    #[test]
    fn a_dialog_that_closed_is_known_to_the_next_answer() {
        let start = Instant::now();
        native_dialog_closed();
        let before = native_dialog_closed();
        assert!(before.is_some_and(|t| t >= start), "whichever dialog closed since");
    }

    #[test]
    fn the_second_click_of_a_double_click_does_not_answer_the_question_below() {
        let yes = MessageDialogResult::Custom("Vertrauen".into());
        let long_ago = Instant::now().checked_sub(Duration::from_secs(4)).unwrap();
        // The question on top, then the one it covered.
        let heart = Mutex::default();
        question_closed(&MessageDialogResult::Custom("Hier aufzeichnen".into()), "Hier aufzeichnen", long_ago, &heart);
        let (yes, open, _) = question_closed(&yes, "Vertrauen", long_ago, &heart);
        assert!(yes && !answer_counts(yes, open), "{open:?}");
    }

    #[test]
    fn a_window_that_closes_or_changes_its_size_may_uncover_a_question() {
        use tauri::{PhysicalPosition, PhysicalSize, WindowEvent};
        let (_d, state) = state();
        let size = |w, h| WindowEvent::Resized(PhysicalSize::new(w, h));
        state.window_uncovers("tab-1", &size(800, 600));
        assert!(!state.window_uncovers("tab-1", &size(800, 600)), "only moved, on Linux");
        state.window_uncovers("main", &size(1280, 800));
        assert!(!state.window_uncovers("tab-1", &size(800, 600)), "another window has its own size");
        assert!(state.window_uncovers("tab-1", &size(400, 600)), "for example the end of full screen");
        assert!(!state.window_uncovers("tab-1", &WindowEvent::Focused(false)));
        assert!(!state.window_uncovers("tab-1", &WindowEvent::Moved(PhysicalPosition::new(1, 1))));
        assert!(state.window_uncovers("tab-1", &WindowEvent::Destroyed));
        let start = Instant::now();
        state.note_window_event("tab-1", &WindowEvent::Destroyed);
        assert!(native_dialog_closed().is_some_and(|t| t >= start));
        let asked = "|window, event| window.state::<AppState>().note_window_event(window.label(), event))";
        assert!(include_str!("../lib.rs").contains(&format!(".on_window_event({asked}")));
    }

    /// The files under `dir`, in the root folder of the project, whose names end with `ending`.
    fn sources(dir: &str, ending: &str) -> Vec<(PathBuf, String)> {
        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join(dir)];
        let mut found = Vec::new();
        while let Some(d) = dirs.pop() {
            for p in std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().path()) {
                if p.is_dir() {
                    dirs.push(p);
                } else if p.to_string_lossy().ends_with(ending) {
                    let text = std::fs::read_to_string(&p).unwrap();
                    found.push((p, text));
                }
            }
        }
        found
    }

    /// A file dialog can cover a question or hold it up as well.
    #[test]
    fn every_native_question_and_file_dialog_tells_that_it_closed() {
        let calls = ["pick_file", "pick_files", "pick_folder", "pick_folders", "save_file", "show_with_result"];
        let mut found = 0;
        for (p, text) in sources("src-tauri/src", ".rs") {
            for call in calls {
                for after in text.split(&format!(".{call}(")).skip(1) {
                    let body = after.strip_prefix("move |r| {").or_else(|| after.strip_prefix("move |answer| {"));
                    let first = body.unwrap_or_default().trim_start();
                    let told = match call {
                        "show_with_result" => first.starts_with("let _ = tx.send(question_closed(&answer, &label, opened, &beats));"),
                        _ => first.starts_with("native_dialog_closed();"),
                    };
                    assert!(told, "{call} in {}", p.display());
                    found += 1;
                }
            }
        }
        assert!(found >= 10, "{found}");
    }

    /// The file dialog and the print dialog of the web engine are refused on Linux, because nothing
    /// else keeps them off a question (`platform::refuse_web_dialogs`). The UI does without them.
    /// Nor may a page have the web engine download a file, or leave RAK's own page.
    #[test]
    fn no_window_opens_the_dialogs_of_the_web_engine() {
        for (p, text) in sources("src", ".tsx") {
            for opens in ["type=\"file\"", ".print(", "download=", "createObjectURL"] {
                assert!(!text.contains(opens), "{opens} in {}", p.display());
            }
        }
        let mut found = 0;
        for (p, text) in sources("src-tauri/src", ".rs") {
            for after in text.split(&format!("{}::new(", "WebviewWindowBuilder")).skip(1) {
                let (chain, built) = after.split_once("builder.build()").unwrap_or_default();
                for refuses in [".on_download(|_, _| false)", ".on_navigation(platform::own_page)"] {
                    assert!(chain.replace("crate::", "").contains(refuses), "{refuses} in {}", p.display());
                }
                let call = built.strip_prefix(".and_then(|w| ").map(|b| b.trim_start_matches("crate::"));
                assert!(call.is_some_and(|c| c.starts_with("platform::refuse_web_dialogs(&w))")), "{}", p.display());
                found += 1;
            }
        }
        assert_eq!(found, 2, "the main window and the tab windows");
        // The handlers need a real web view.
        let src = include_str!("../platform/linux.rs").split("pub fn refuse_web_dialogs(").nth(1).unwrap();
        let src: String = src.split("\n}\n").next().unwrap().split_whitespace().collect();
        for handler in ["webview.connect_run_file_chooser(|_,request|{request.cancel();true});", "webview.connect_print(|_,_|true);"]
        {
            assert!(src.contains(handler), "{handler}");
        }
    }

    #[test]
    fn key_changes_drop_an_old_biometric_enrolment() {
        // Each command that can leave the open vault with another key, and its call that does.
        let src = include_str!("vault.rs");
        let missing: Vec<&str> = [
            ("vault_create", ".create_vault("),
            ("vault_open", ".open_vault("),
            ("vault_open_accept_older", ".open_vault_accept_older("),
            ("vault_reload", "::reload_outside("),
            ("vault_reopen", "::reopen_outside("),
            ("vault_change_password", "::change_password_outside("),
        ]
        .into_iter()
        .filter(|(name, call)| {
            let body = src.split(&format!("fn {name}(")).nth(1).and_then(|b| b.split("#[tauri::command").next()).unwrap();
            let after = body.split(call).nth(1).unwrap();
            !after.contains("biometric_after_key_change(&")
        })
        .map(|(name, _)| name)
        .collect();
        assert!(missing.is_empty(), "{missing:?}");
        // Forgetting the mark goes through the function that drops the enrolment too.
        assert!(!src.contains(".vault_forget_mark(") && src.contains("biometric::flow::forget_mark("));
    }

    #[test]
    fn vault_questions_reach_for_the_file_off_the_async_workers() {
        // On a share that hangs, each of these calls blocks its thread until the timeout.
        let src = include_str!("vault.rs");
        for (name, call) in [
            ("vault_open_accept_older", "accept_older_question_now("),
            ("vault_open_accept_older", ".open_vault_accept_older("),
            ("vault_forget_mark", "display_path("),
            ("vault_forget_mark", "::forget_mark("),
        ] {
            let body = src.split(&format!("fn {name}(")).nth(1).and_then(|b| b.split("#[tauri::command").next()).unwrap();
            let (before, _) = body.split_once(call).unwrap();
            let job = before.rsplit_once("spawn_blocking(").map(|(_, job)| job);
            assert!(job.is_some_and(|j| !j.contains(".await")), "{name}: {call}");
        }
    }

    #[test]
    fn saves_while_connecting_report_the_problems_the_user_must_decide() {
        for code in [
            "vault.upgrade_question",
            "vault.format4_question",
            "vault.format5_question",
            "vault.merge_conflict",
            "vault.password_changed",
            "vault.rolled_back",
        ] {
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

    fn tab_window() -> TabWindowSpec {
        TabWindowSpec {
            protocol: rm_vault::Protocol::Rdp,
            title: "dc01".into(),
            session_id: None,
            target: Some(crate::dto::TabTarget { host: "dc01".into(), port: 3389, user: None }),
            kind: None,
        }
    }

    #[test]
    fn tab_windows_remember_their_tab_until_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let spec = tab_window();
        let label = state.remember_tab_window(spec.clone());
        assert!(label.starts_with("tab-"));
        assert_eq!(state.tab_window_spec(&label), Some(spec.clone()), "reload of the window gets it again");
        assert_eq!(state.tab_window_spec(&label), Some(spec));
        state.forget_tab_window(&label);
        assert_eq!(state.tab_window_spec(&label), None);
        assert_eq!(state.tab_window_spec("main"), None);
    }

    #[tokio::test]
    async fn a_closed_tab_window_ends_every_kind_of_connection() {
        use std::future::pending;
        let (_dir, state) = state();
        macro_rules! left_open {
            ($($conns:ident),*) => {
                [$({
                    let label = state.remember_tab_window(tab_window());
                    let place = |window: &str, tab: &str| state.reserve(&state.$conns, window, tab);
                    place("main", "other").start(pending::<Result<_, ()>>(), |_| {});
                    place(&label, "tab").start(pending::<Result<_, ()>>(), |_| {});
                    assert_eq!(state.$conns.active(), 2);
                    // Its connect command still waits for the service lock.
                    let waiting = place(&label, "waiting");
                    state.close_window(&label);
                    waiting.start(pending::<Result<_, ()>>(), |_| {});
                    let closed = state.$conns.active();
                    // This one had not even begun when the window closed.
                    place(&label, "late").start(pending::<Result<_, ()>>(), |_| {});
                    (stringify!($conns), closed, state.$conns.active())
                }),*]
            };
        }
        let left = left_open!(ssh, files, telnet, serial, rdp, vnc);
        assert!(left.iter().all(|(_, closed, late)| (*closed, *late) == (1, 1)), "only the one of the main window: {left:?}");
    }

    #[tokio::test]
    async fn a_closed_tab_window_leaves_no_password_of_a_failed_connection() {
        let (_dir, state) = state();
        let label = state.remember_tab_window(tab_window());
        let failed = || async { Ok::<_, ()>(RdpTab { conn: None, session_id: None, creds: creds() }) };
        state.reserve(&state.rdp, &label, "r").start(failed(), |_| {});
        state.reserve(&state.rdp, "main", "m").start(failed(), |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        state.close_window(&label);
        assert!(state.rdp.with("r", |_| ()).is_none());
        assert_eq!(state.rdp.with("m", |t| t.creds.is_empty()), Some(false));
    }

    /// The event needs a real window, so this only checks that it is handled.
    #[test]
    fn a_window_that_is_gone_is_closed_in_the_core() {
        let src = include_str!("../lib.rs");
        let handler = src.split("WindowEvent::Destroyed =>").nth(1).unwrap().split("_ => {}").next().unwrap();
        assert!(handler.contains(".close_window(&label)"), "{handler}");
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
            window: "main".into(),
        };
        let at = crate::platform::local_time();
        let path = state.logs.start("t1", &target, dir.path(), Vec::new(), at, "1.1.0").unwrap();
        state.lock_vault();
        assert!(state.logs.is_recording("t1"));
        state.logs.stop("t1", "disconnected", at);
        assert!(std::fs::read_to_string(path).unwrap().contains("[vault locked "));
    }

    #[test]
    fn a_lock_before_the_unlock_reads_the_epoch_keeps_the_vault_locked() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let path = dir.path().join("team.rmvault");
        state.create_vault(&path, "master", state.locks_so_far()).unwrap();
        let fake = crate::biometric::fake::Fake::default();
        crate::biometric::flow::enroll(&state.svc, &fake, "master", "en").unwrap();
        state.lock_vault();
        let unlocked = || state.svc().vault_status().unlocked;
        let changed = |r: Res<OpenResult>| r.unwrap_err().code;

        // The OS session is locked (or the PC suspends) while the path is checked, the unlock
        // waits for the gate, the path is resolved on a share or the biometric prompt shows:
        // before the open has read the service's epoch.
        let since = state.locks_so_far();
        state.lock_vault();
        assert_eq!(changed(state.open_vault(&path, "master", since)), "vault.changed_meanwhile");
        assert!(!unlocked());
        assert_eq!(state.svc().failed_attempts(), 0);
        let since = state.locks_so_far();
        state.lock_vault();
        assert_eq!(changed(state.biometric_unlock(&fake, &path, "en", since)), "vault.changed_meanwhile");
        assert!(!unlocked());
        assert!(crate::biometric::flow::status(&state.svc, &fake, Some(&path)).enrolled, "the enrolment stays");
        let new = dir.path().join("new.rmvault");
        let since = state.locks_so_far();
        state.lock_vault();
        assert_eq!(state.create_vault(&new, "master", since).unwrap_err().code, "vault.changed_meanwhile");
        assert!(!unlocked());
        assert!(!new.exists(), "no file is created");

        // Without a lock since the command began, each one unlocks.
        assert!(state.open_vault(&path, "master", state.locks_so_far()).unwrap().status.unlocked);
        state.lock_vault();
        assert!(state.biometric_unlock(&fake, &path, "en", state.locks_so_far()).unwrap().status.unlocked);
        assert!(state.create_vault(&new, "master", state.locks_so_far()).unwrap().unlocked);
    }

    #[tokio::test]
    async fn opening_another_vault_forgets_tab_passwords_of_the_previous_one() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let (a, b) = (dir.path().join("a.rmvault"), dir.path().join("b.rmvault"));
        state.create_vault(&b, "zwei", state.locks_so_far()).unwrap();
        state.create_vault(&a, "eins", state.locks_so_far()).unwrap();
        state.rdp.start("r".into(), async { Ok::<_, ()>(RdpTab { conn: None, session_id: None, creds: creds() }) }, |_| {});
        state.vnc.start("v".into(), async { Ok::<_, ()>(VncTab { conn: None, session_id: None, creds: creds() }) }, |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        state.open_vault(&b, "zwei", state.locks_so_far()).unwrap();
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
    fn dialog_host_tells_a_host_with_a_blank_from_the_one_it_reads_like() {
        assert_eq!(dialog_host("\u{2800}web01.corp.example"), "web01.corp.example (xn--web01-rs3c.corp.example)");
        // Characters that are blank or have no width: the conversion refuses some and just leaves out others.
        let blanks = "\u{115F}\u{1160}\u{2800}\u{3164}\u{FFA0}\u{FFFC}\u{13441}\u{13442}\u{1D159}\u{34F}\u{FE0F}\u{E0100}\u{FFF0}";
        for c in blanks.chars() {
            for real in ["web01.corp", "WEB01.corp", "b\u{FC}cher.example"] {
                for host in [format!("{c}{real}"), format!("{real}{c}"), format!("{real} {c}")] {
                    let shown = dialog_host(&host);
                    assert_ne!(shown, dialog_host(real), "{host:?}");
                    assert!(shown.contains("xn--") || shown.ends_with("invalid international name)"), "{host:?}: {shown:?}");
                }
            }
        }
        let long = dialog_host(&format!("{}web01.corp", "\u{2800}".repeat(DIALOG_HOST_MAX)));
        assert_eq!(long, "web01.corp (ungültiger internationaler Name / invalid international name)");
        // White space around a name is no part of the host (`clean_name`).
        assert_eq!(dialog_host("\u{3000}web01.corp\u{A0}"), "web01.corp");
    }

    #[test]
    fn dialog_host_does_not_name_the_host_a_look_alike_is_converted_to() {
        // Wide, bold and raised letters, the Kelvin sign, a wide full stop, and `u` with its dots apart:
        // the conversion makes the plain name of each, but RAK connects to the name as it is.
        for host in [
            "\u{FF57}eb01.corp",
            "\u{1D430}eb01.corp",
            "contºso.com",
            "ban\u{212A}.example",
            "web01\u{3002}corp",
            "bu\u{308}cher.example",
        ] {
            let shown = dialog_host(host);
            assert_eq!(shown, format!("{host} (ungültiger internationaler Name / invalid international name)"));
        }
        // The same name in capitals keeps its form.
        assert_eq!(dialog_host("BÜCHER.example"), "BÜCHER.example (xn--bcher-kva.example)");
        assert_eq!(dialog_host("straße.example"), "straße.example (xn--strae-oqa.example)");
        // So does one with a part typed in that form.
        assert_eq!(dialog_host("bücher.XN--bcher-kva.example"), "bücher.XN--bcher-kva.example (xn--bcher-kva.xn--bcher-kva.example)");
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

    /// Whoever finds out that another name means the picked file has looked it up on disk.
    #[test]
    fn a_path_from_the_page_is_never_looked_up() {
        let (d, state) = state();
        let picked = d.path().join("v.rmvault");
        std::fs::write(&picked, b"x").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        let other = d.path().join("sub").join("..").join("v.rmvault");
        assert!(other.exists());
        for purpose in ["open", "create", "export", "copy", "audit-export", "sessions-export", "sessions-import"] {
            state.remember_pick(purpose, picked.clone());
            assert!(state.check_path(purpose, &picked).is_ok(), "{purpose}");
            assert_eq!(state.check_path(purpose, &other).unwrap_err().code, "input.path_not_chosen", "{purpose}");
        }
        #[cfg(unix)]
        {
            let link = d.path().join("link.rmvault");
            std::os::unix::fs::symlink(&picked, &link).unwrap();
            assert_eq!(state.check_path("open", &link).unwrap_err().code, "input.path_not_chosen");
        }
    }
}
