//! All vault logic behind the Tauri commands, testable without a window.

use std::cell::{RefCell, RefMut};
use std::collections::{HashMap, HashSet};
use std::ops::DerefMut;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rm_vault::audit::{self, AuditAction, AuditEntry, AuditKind, AuditPolicy, ChainMark, ChainStatus, PendingEntry};
use rm_vault::lockfile;
use rm_vault::plain_file::Link;
use rm_vault::{
    now_ms, Auth, Credential, FileStamp, Floor, Folder, KdfParams, MergeConflict, NewKey, Picks, Protocol, RecordKind, Refreshed,
    SaveOutcome, Secret, Session, UnlockedVault, Uuid, VaultData, VaultError,
};

use crate::audit_cmd;
use crate::dto::*;
use crate::hostkeys::{self, CertStatus, HostKeyStatus};
use crate::rdp::RdpParams;
use crate::settings::{
    binding_scope, AckedTarget, AuditAckDto, Binding, FileMarks, Jump, KeptKey, LogFolder, PersonalSession, SecretSource, Settings,
    VaultNames,
};
use crate::ssh::client::ConnectParams;
use crate::telnet::client::TelnetParams;
use crate::text::clean_name;
use crate::vnc::VncParams;
use rm_vault::SessionOptions;
use rm_vault::{KnownHost, TrustKind};
use zeroize::Zeroizing;

mod audit_log;
mod biometric;
mod connect;
mod credentials;
mod import;
mod known_hosts;
mod open;
mod reload;
mod save;
mod sessions;
mod settings;
mod targets;
#[cfg(test)]
pub(crate) mod test_support;

pub use biometric::BiometricTarget;

type Res<T> = Result<T, CommandError>;

/// The vault format of RAK 1.5 (audit log, folder icons): RAK 1.4 and older refuse it.
const FORMAT4: u16 = 4;

/// The error code of the question before a team vault below format 4 is written: the one
/// for RAK 1.5, or, when this very save also needs format 5 (a serial or Hyper-V session),
/// the one that names RAK 1.6.
fn format_question(next_version: u16) -> &'static str {
    if next_version > FORMAT4 {
        "vault.format5_question"
    } else {
        "vault.format4_question"
    }
}

/// A save made older RAK versions unable to open the vault: the file went from below 4 to 4
/// (1.5), or from 4 to 5 (first serial or Hyper-V session, 1.6).
fn format_was_raised(before: u16, after: u16) -> bool {
    after > before && after >= FORMAT4
}

/// Delay before an unlock attempt after `failures` wrong passwords in a row:
/// 0, 250 ms, 500 ms, 1 s, … capped at 8 s.
pub fn backoff(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    let ms = 250u64.saturating_mul(1u64 << (failures - 1).min(20));
    Duration::from_millis(ms.min(8_000))
}

/// How often the poll reads a file it cannot take over before it waits for a change. Three
/// polls last longer than a tick of a share's clock (2 s at most), so a file finished or
/// repaired within the same tick is not missed.
const REFUSED_READS: u32 = 3;

/// How often a step whose state changed while its key was derived is tried again before
/// `vault.changed_meanwhile` is reported.
const UNLOCK_TRIES: u32 = 3;

/// The second phase of a step with a key derivation (see [`unlock_outside`]): done, or the
/// state it depends on changed while the key was derived, so it is derived again.
enum Unlocked<T> {
    Done(Res<T>),
    Again,
}

/// Run a step with Argon2 (open, reload, reopen, password change) without holding the service
/// lock while the key is derived: `begin` reads what the derivation needs under the lock
/// (`svc()`), `derive` runs without it, and `finish` takes the lock again, checks that nothing
/// it depends on changed meanwhile and applies the result, or answers [`Unlocked::Again`].
/// Meanwhile other commands are served: a connection that just finished, the poll, auto-lock.
fn unlock_outside<G, P, D, T>(
    svc: impl Fn() -> G,
    begin: impl Fn(&mut VaultService) -> Res<P>,
    derive: impl Fn(&P) -> D,
    finish: impl Fn(&mut VaultService, P, D) -> Unlocked<T>,
) -> Res<T>
where
    G: DerefMut<Target = VaultService>,
{
    for _ in 0..UNLOCK_TRIES {
        let plan = begin(&mut svc())?;
        let derived = derive(&plan);
        while_deriving();
        if let Unlocked::Done(r) = finish(&mut svc(), plan, derived) {
            return r;
        }
    }
    Err(CommandError::new("vault.changed_meanwhile"))
}

#[cfg(test)]
thread_local! {
    /// Tests: run, one per derivation on this thread, right after it (the service lock is
    /// still free then): what happens there happens while the key is derived.
    static WHILE_DERIVING: RefCell<Vec<Box<dyn FnOnce()>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn while_deriving() {
    let next = WHILE_DERIVING.with(|w| {
        let mut w = w.borrow_mut();
        (!w.is_empty()).then(|| w.remove(0))
    });
    if let Some(f) = next {
        f();
    }
}

#[cfg(not(test))]
fn while_deriving() {}

/// What an open needs from the service: the names of the file and its marks under them, the
/// back-off before this attempt, and which vault (none) the service held when the attempt began.
struct OpenPlan {
    names: VaultNames,
    marks: FileMarks,
    delay: Duration,
    epoch: u64,
}

/// What a reload, reopen or password change needs: the open vault's file, its floor and key
/// fingerprint, and which vault the service held when it began.
struct KeyPlan {
    path: PathBuf,
    floor: Floor,
    key: [u8; 32],
    epoch: u64,
}

/// What a password change still does after the vault file uses the new key, without the
/// service lock: see to the recovery copies ([`VaultService::vault_lock`]) that use the old one.
struct Rekey {
    /// The vault's key before the change, and the one it has now.
    old_key: [u8; 32],
    new_key: [u8; 32],
    kdf: KdfParams,
    /// This PC's own folder for the copies.
    own: PathBuf,
    /// Folders where others may write too: a copy lies there if the own folder could not be written.
    beside: HashSet<PathBuf>,
    /// How the names of the vault's own copies begin.
    names: Vec<String>,
    /// The change itself: done, or [`VaultError::BackupNotRotated`].
    changed: Result<(), VaultError>,
}

/// So many files named like a recovery copy are looked at in a folder beside a vault. More are not
/// RAK's own.
const MAX_COPIES_BESIDE: usize = 50;

impl Rekey {
    /// Re-encrypt every copy in the own folder that uses the old key. `false`: a copy may still open
    /// with the old password.
    ///
    /// One beside the vault stays as it is, and the user is told. Anybody may have put it there, with
    /// content of their own if they know the old password: given the new one, it could take the vault's
    /// place.
    fn copies(&self, old: &str, new: &str) -> bool {
        // What cannot be read may have the old key.
        let key = |c: &Path, link| rm_vault::peek_file(c, link).map(|f| f.map(|f| f.key));
        let has_old_key = |c: &Path, link| key(c, link).map(|k| k == Some(self.old_key));
        let mut all = true;
        for c in files_in(&self.own, &mut all) {
            all &= match has_old_key(&c, Link::Follow) {
                // Better lose the copy than keep the old password working.
                Ok(true) => UnlockedVault::rekey_file(&c, old, new, self.kdf).is_ok() || std::fs::remove_file(&c).is_ok(),
                other => other.is_ok(),
            };
        }
        for dir in &self.beside {
            let files = files_in(dir, &mut all);
            let mut copies = files.iter().filter(|c| is_recovery_copy(c)).enumerate();
            // One of this vault may have an even older key: an earlier change left it there, or RAK made it
            // when it did not know yet that somebody else had changed the password.
            let fine = |c: &Path| match key(c, Link::Refuse) {
                Ok(Some(k)) => k != self.old_key && (k == self.new_key || !self.is_named(c)),
                other => other.is_ok(),
            };
            all = all && copies.all(|(n, c)| n < MAX_COPIES_BESIDE && fine(c));
        }
        all
    }

    fn is_named(&self, copy: &Path) -> bool {
        let name = copy.file_name().unwrap_or_default().to_string_lossy();
        self.names.iter().any(|n| name.starts_with(n.as_str()))
    }
}

/// How the name of a recovery copy of the vault at `path` begins.
fn copy_name(path: &Path) -> String {
    format!("{}-recovery", path.file_stem().unwrap_or_default().to_string_lossy())
}

/// What lies in the folder `dir`. `all` becomes `false` if there may be more.
fn files_in(dir: &Path, all: &mut bool) -> Vec<PathBuf> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let mut files = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else {
                    *all = false;
                    break;
                };
                files.push(entry.path());
            }
        }
        Err(e) => *all &= matches!(e.kind(), NotFound | NotADirectory),
    }
    files
}

/// Whether the file at `path` is named like a recovery copy of a vault
/// (`team-recovery-1766700000.rmvault`, with `-1` and so on if there are several), or like the `.bak`
/// of one that was opened and saved.
fn is_recovery_copy(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let copy = name.strip_suffix(".bak").unwrap_or(&name).strip_suffix(".rmvault");
    let time = copy.and_then(|c| c.rsplit_once("-recovery-")).map_or("", |(_, time)| time);
    time.starts_with(|c: char| c.is_ascii_digit()) && time.chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// [`UnlockedVault::open_above`] for a reopen: a file that is gone is `vault.missing`.
fn open_for_reopen(path: &Path, password: &str, floor: Floor) -> Result<UnlockedVault, VaultError> {
    match UnlockedVault::open_above(path, password, Some(floor), None) {
        Err(VaultError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::Missing),
        other => other,
    }
}

/// "Vertrauen" in the changed-key dialog, checked: the binding this PC would keep for the
/// session (`None`: it has none for this target), and what the core's own question shows.
struct KeyTrust {
    scope: String,
    session: Uuid,
    binding: Option<Binding>,
    question: TrustKeyQuestion,
}

/// What the core's own question before trusting a changed host key names
/// ([`VaultService::session_trust_key_question`]). Trusting afterwards needs all of it still
/// to be so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustKeyQuestion {
    pub host: String,
    pub port: u16,
    /// The vault entry's `modified_by`, [`hostkeys::UNKNOWN_CHANGER`] if none or the entry is gone.
    pub changed_by: String,
    /// The vault trusts the key (else it has none for this target).
    pub in_vault: bool,
}

/// What the core's own question before a known host is deleted names
/// ([`VaultService::known_host_question`]). Only an entry that is exactly this is deleted, while this
/// PC trusts what the question says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostQuestion {
    /// The entry (not shown): another vault may hold the same key.
    pub id: Uuid,
    pub kind: TrustKind,
    /// [`hostkeys::normalize_host`], whatever the entry says.
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// [`hostkeys::fingerprint_of`] the entry; it may be none.
    pub fingerprint: String,
    /// Another key that this PC trusts there: deleting this one does not take that back.
    pub stays: Option<String>,
}

/// What the core's own question about a session's recording folder names
/// ([`VaultService::session_log_dir_question`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogDirQuestion {
    pub session: Uuid,
    pub name: String,
    /// The folder as the vault names it.
    pub dir: String,
    /// The session's `modified_by`, `?` if unknown.
    pub changed_by: String,
}

/// What [`VaultService::apply_refresh`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    Unchanged,
    /// A colleague's save was taken over; `by` is the last writer, if known.
    Updated {
        by: Option<String>,
    },
    /// The file uses another master password: the user has to enter the new one.
    PasswordChanged,
    /// The file was put back below this PC's high-water mark (`file` < `mark`, or the same
    /// revision with another key). Nothing taken over; the newer state in memory counts as
    /// unsaved until it is written back or the file is back at or above the mark.
    RolledBack {
        file: u64,
        mark: u64,
    },
    /// The file came back above the mark after a rollback, but the own change made in the
    /// meantime could not be written onto it (`code`, e.g. `vault.merge_conflict`): the
    /// user decides, as after a failed save.
    SaveProblem {
        code: String,
    },
}

pub struct VaultService {
    data_dir: PathBuf,
    settings: Settings,
    vault: Option<UnlockedVault>,
    /// Whether `vault` is there, for those who cannot wait for the service lock.
    unlocked: Arc<AtomicBool>,
    /// Counts every vault put in or taken out: a step that derived a key without the service
    /// lock tells by it whether the vault it began with is still the one held.
    epoch: u64,
    failed_attempts: u32,
    /// Fixed KDF parameters (tests); `None` = calibrate on this machine.
    kdf_override: Option<KdfParams>,
    /// The vault in memory holds changes the file does not (see [`Self::commit`]).
    unsaved: bool,
    /// The poll or a save found the file below the mark (`vault.rolled_back`). The state in
    /// memory waits as unsaved, and the poll keeps looking at the file: once a colleague
    /// wrote back or restored it (at or above the mark), it is taken over, or the own change
    /// made meanwhile is written onto it ([`Self::apply_refresh`]).
    rolled_back: bool,
    /// The state of the file the poll read last, if it could not be taken over (damaged, half
    /// written, another master password, put back) nor take this PC's own change after a
    /// rollback, and how often it was read. Kept apart from the vault's own stamp, which stays
    /// that of the state in memory.
    refused: Option<(FileStamp, u32)>,
    /// The user said no to the team upgrade: saved like 1.1 until the vault is opened again.
    upgrade_declined: bool,
    /// The team-upgrade question is open (the last save returned `vault.upgrade_question`).
    /// Only then does `vault_team_upgrade` act: an answer from a dialog another window
    /// still shows must not convert the vault after the user said no.
    upgrade_pending: bool,
    /// The format-4 question is open (the last save returned `vault.format4_question`): like
    /// `upgrade_pending`, only then does `vault_format4_upgrade` act.
    format4_pending: bool,
    /// The user agreed to the format-4 conversion of the open vault: saves no longer ask, also
    /// while the first one is retried (busy, conflict). Until locked or reloaded.
    format4_accepted: bool,
    /// The last audit check of the open vault failed (plan 13); see [`Self::check_audit`].
    audit_warning: Option<AuditWarningDto>,
    /// A save converted the vault file from below format 4 to 4 (older RAK versions can no
    /// longer open it), until [`Self::take_format_raised`].
    format_raised: bool,
    /// Records the last save could not merge (`vault.merge_conflict`), until saved.
    conflicts: Vec<MergeConflict>,
    /// Known hosts deleted here while a colleague changed them (or the master password): this PC
    /// forgets their keys once the delete is saved ([`Self::known_host_delete`]).
    deletes_in_conflict: Vec<known_hosts::DeleteInConflict>,
    /// Deleted records that saves brought back because something still uses them (names),
    /// until [`Self::take_restored`].
    restored: Vec<String>,
    /// The open vault file's names, the path parts of its high-water marks.
    mark_names: Option<VaultNames>,
    /// The content of the backup picked for "Aus Sicherung wiederherstellen" (opened and
    /// checked), until the user confirms or cancels, picks again, or the vault is locked.
    /// Dropping it wipes its secrets. With its revision, for the audit log.
    picked_backup: Option<(VaultData, u64)>,
    /// Where the confirmed targets (M5) of the open vault are kept in the settings
    /// ([`binding_scope`]). Set when it is opened; follows the vault only when a change of
    /// its `vault_id` was saved or taken over, never an unsaved one.
    bound_scope: Option<String>,
    /// The last import preview without errors (plan 13), until applied, previewed again or
    /// the vault is locked or another opened. Holds the state the preview saw.
    import_pending: Option<Box<ImportPending>>,
    /// The serial ports of this PC; replaced in tests so they do not depend on hardware.
    port_lister: fn() -> Vec<crate::serial::ports::PortInfo>,
    /// A terminal the user approved as serial port, for the next connect only
    /// ([`VaultService::serial_approve_port`]).
    terminal_once: Option<String>,
}

/// Key of the virtual Favorites folder in the tree (never a vault id); see `SessionTree.tsx`.
const FAVORITES_GROUP: &str = "__favorites";

/// What `sessions_import_apply` checks a token against: the file (its SHA-256), the mode
/// and scope, the vault state and the preview the user saw.
struct ImportPending {
    token: String,
    path: PathBuf,
    file_hash: [u8; 32],
    mode: ImportMode,
    scope: Option<Uuid>,
    seen: VaultData,
    preview: ImportPreviewDto,
}

/// User name of the logged-in OS user (like OpenSSH when no user is given).
fn os_user() -> String {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "root".into())
}

/// `Benutzer@Rechner` for `modified_by`, `last_writer` and the write lock; `"?"` if the
/// logon or computer name is unknown.
fn writer_name() -> String {
    match (crate::platform::user_name(), crate::platform::computer_name()) {
        (Some(user), Some(pc)) => format!("{user}@{pc}"),
        _ => "?".into(),
    }
}

/// Computer named in the advisory `.lock` file: as in [`writer_name`], else `HOSTNAME`,
/// else `unknown`. Looked up once, so removing the lock checks the name it was written with.
pub(crate) fn lock_host() -> &'static str {
    static HOST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HOST.get_or_init(|| lock_host_from(crate::platform::computer_name(), std::env::var("HOSTNAME").ok()))
}

fn lock_host_from(computer: Option<String>, hostname: Option<String>) -> String {
    computer.or_else(|| crate::platform::non_empty(hostname)).unwrap_or_else(|| "unknown".into())
}

/// What unlocking `path` says about its lock file at `now_ms`. Nothing for no lock, for our
/// own process, or for a process of this PC that no longer runs (`alive`): a crash's leftover.
fn lock_notice(path: &Path, now_ms: i64, alive: impl Fn(u32) -> bool) -> Option<LockHolderDto> {
    let h = lockfile::read(path)?;
    if h.host == lock_host() && (h.pid == std::process::id() || !alive(h.pid)) {
        return None;
    }
    let state = LockState::from(lockfile::freshness(&h, now_ms));
    let at = if state == LockState::Legacy { lockfile::modified_ms(path) } else { h.at };
    // Anybody who can write to the shared folder writes this name: shown like any other
    // colleague-writable name, without hidden characters and cut to a name's length.
    let host = crate::commands::dialog_text(&h.host, crate::commands::DIALOG_NAME_MAX);
    let host = if host.trim().is_empty() { "unknown".into() } else { host };
    Some(LockHolderDto { host, pid: h.pid, state, at })
}

/// Errors after which a change stays in memory: it is saved by a retry, resolved, or kept
/// in a recovery copy when the vault is locked. Anything else is undone.
fn keeps_change(e: &VaultError) -> bool {
    matches!(
        e,
        VaultError::Conflict
            | VaultError::Missing
            | VaultError::MergeConflict(_)
            | VaultError::Busy { .. }
            | VaultError::PasswordChanged
            | VaultError::RolledBack { .. }
    )
}

/// The team upgrade moves the user's own values out of the vault `v`; returns them per
/// session. A favorite, Telnet confirmation or zoom changed since the file was read (the
/// change that asked the question) becomes the user's own value, and the record in memory
/// gets the file's value back, so it is not written for everyone; the rest of that change
/// stays shared. The user's own confirmation is not returned: this PC keeps it already
/// ([`VaultService::session_ack_insecure`]). Favorites already in the file stay everyone's
/// default and become the user's own values as well; confirmations there stay the default of a
/// PC that opens the vault for the first time. The editor's font size of a session new in
/// this change is shared, like any editor save in a team vault.
fn take_personal_out(v: &mut UnlockedVault) -> Vec<(Uuid, PersonalSession)> {
    let in_file: HashMap<Uuid, (bool, bool, u16)> =
        v.base().sessions.iter().map(|s| (s.id, (s.favorite, s.options.insecure_ack, s.options.font_size))).collect();
    let mut out = Vec::new();
    for s in &mut v.data.sessions {
        // A new session is nobody's favorite and confirmed by nobody else.
        let (favorite, ack, font_size) = in_file.get(&s.id).copied().unwrap_or((false, false, s.options.font_size));
        let mut p = PersonalSession::default();
        if s.favorite != favorite {
            p.favorite = Some(s.favorite);
            s.favorite = favorite;
        } else if s.favorite {
            p.favorite = Some(true);
        }
        s.options.insecure_ack &= ack;
        if s.options.font_size != font_size {
            p.font_size = Some(s.options.font_size);
            s.options.font_size = font_size;
        }
        if p != PersonalSession::default() {
            out.push((s.id, p));
        }
    }
    out
}

/// Names of the records a merge restored (folders and credentials).
fn restored_names(data: &VaultData, restored: &[(RecordKind, String)]) -> Vec<String> {
    restored
        .iter()
        .map(|(kind, key)| {
            let name = match kind {
                RecordKind::Folder => data.folders.iter().find(|f| f.id.to_string() == *key).map(|f| f.name.clone()),
                RecordKind::Credential => data.credentials.iter().find(|c| c.id.to_string() == *key).map(|c| c.name.clone()),
                RecordKind::Session | RecordKind::KnownHost | RecordKind::AuditPolicy => None,
            };
            name.unwrap_or_else(|| key.clone())
        })
        .collect()
}

/// An edit form showed the record at `base` (`modified_ms`); saving over a newer state, or
/// over a deletion (`current` = `None`), needs `overwrite`. `current`: `modified_ms` and
/// `modified_by` now.
fn form_up_to_date(base: Option<i64>, overwrite: bool, current: Option<(i64, Option<String>)>, code: &str) -> Res<()> {
    match (base, current) {
        (None, _) => Ok(()),
        _ if overwrite => Ok(()),
        (Some(b), Some((now, _))) if b == now => Ok(()),
        (Some(_), current) => Err(CommandError::with_who(code, current.and_then(|(_, by)| by))),
    }
}

fn parse_id(s: &str) -> Res<Uuid> {
    Uuid::parse_str(s).map_err(|_| CommandError::invalid())
}

/// A session's own recording folder, if it is a folder on a local drive of this PC: trimmed,
/// not empty, absolute and, on Windows, on a drive letter (`C:\Logs`). A network path
/// (`\\host\share`, `//host/share`, `\\?\UNC\..`, on macOS and Linux also the automounter's
/// `/net/<host>/..`, see `on_automount`) or a device path (`\\.\..`, `\\?\..`) is
/// refused: on Windows merely asking whether it exists connects to that host and logs in with
/// the user's NTLM credentials, and the transcript would then be written there. In a shared
/// vault a colleague (or whoever can write the file) sets this value, also past
/// `session_save`, so it is checked before any file system call.
fn local_log_dir(d: &str) -> Option<PathBuf> {
    let d = d.trim();
    if d.is_empty() {
        return None;
    }
    let p = Path::new(d);
    if !p.is_absolute() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(p.components().next(), Some(Component::Prefix(pre)) if matches!(pre.kind(), Prefix::Disk(_))) {
            return None;
        }
    }
    #[cfg(not(windows))]
    {
        // `//host/share` is a network path to Windows and to some Unix mounts.
        if d.starts_with("//") {
            return None;
        }
        // `..` may lead anywhere, also into the automounter's folders below.
        if p.components().any(|c| c == std::path::Component::ParentDir) || on_automount(p) {
            return None;
        }
    }
    Some(p.to_path_buf())
}

/// Whether `p` lies below a folder where the automounter connects to the host the path
/// names: `/net/<host>/..` (macOS by default, Linux with autofs) and `/Network/..` (macOS),
/// also through macOS's data volume (`/System/Volumes/Data/net/..`). Case is ignored, as
/// macOS ignores it by default. A volume the user mounted (`/Volumes/..`, `/mnt/..`) is
/// not refused: they chose to connect it. `p` has no `..` (refused before).
pub(crate) fn on_automount(p: &Path) -> bool {
    automounted(p).is_some()
}

/// The folder of the automounter and the host that such a path names, in lower case: `net/<host>` or
/// `network/servers/<host>`.
pub(crate) fn automounted(p: &Path) -> Option<String> {
    let names: Vec<String> = p
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    let rest = match names.as_slice() {
        [a, b, c, rest @ ..] if (a.as_str(), b.as_str(), c.as_str()) == ("system", "volumes", "data") => rest,
        all => all,
    };
    let len = match rest.first()?.as_str() {
        "net" => 2,
        "network" => 3,
        _ => return None,
    };
    Some(rest[..rest.len().min(len)].join("/"))
}

/// The recording folder the vault names for `s`, if one could go there ([`local_log_dir`]).
fn own_log_dir(s: &Session) -> Option<&str> {
    s.options.log_dir.as_deref().map(str::trim).filter(|d| local_log_dir(d).is_some())
}

/// The id of a Hyper-V VM: a GUID in its usual 36-character form (`Get-VM | Select-Object Name, Id`).
fn valid_vm_id(v: &str) -> bool {
    let v = v.trim();
    v.len() == 36 && Uuid::parse_str(v).is_ok()
}

/// The longest VM name, in UTF-16 units.
pub(crate) const VM_NAME_MAX: usize = 100;

/// The VM of a Hyper-V session as RAK names it to the host: its id, or its name (an import may bring
/// one), without white space around it. `None`: RAK does not connect to it. What stands behind a
/// semicolon is an option for the host: with `;EnhancedMode=1` the desktop would come from within the
/// VM, which could then get the login for the host. With a hidden character in it, the VM would read
/// like another one.
pub(crate) fn connect_vm(v: &str) -> Option<&str> {
    let name = v.trim();
    let refused =
        name.is_empty() || v.contains(|c| c == ';' || crate::text::hidden_char(c)) || name.encode_utf16().count() > VM_NAME_MAX;
    (!refused).then_some(name)
}

/// The VM as RAK compares it: [`clean_name`], in lower case (only A to Z: other letters that are
/// the same in lower case can be another name to the host).
pub(crate) fn normalize_vm(v: &str) -> String {
    clean_name(v).to_ascii_lowercase()
}

/// Colour depth 16/24/32; a fixed size within the DisplayControl limits with an even width.
fn valid_rdp_options(o: &SessionOptionsDto) -> bool {
    let size_ok = match o.rdp_resolution {
        rm_vault::RdpResolution::Fit => true,
        rm_vault::RdpResolution::Fixed { width, height } => {
            width % 2 == 0 && (200..=8192).contains(&width) && (200..=8192).contains(&height)
        }
    };
    size_ok && matches!(o.rdp_color_depth, 16 | 24 | 32)
}

fn opt_id(s: &Option<String>) -> Res<Option<Uuid>> {
    s.as_deref().map(parse_id).transpose()
}

fn auth_kind(a: &Auth) -> AuthKind {
    match a {
        Auth::None => AuthKind::None,
        Auth::Password { .. } => AuthKind::Password,
        Auth::Key { .. } => AuthKind::Key,
        Auth::Agent => AuthKind::Agent,
        Auth::Credential { .. } => AuthKind::Credential,
    }
}

/// The user's own star of `s`: `p` (team vault, local settings) if set, else the vault's.
fn favorite_of(s: &Session, p: Option<&PersonalSession>) -> bool {
    p.and_then(|p| p.favorite).unwrap_or(s.favorite)
}

fn summary(s: &Session, p: Option<&PersonalSession>) -> SessionSummary {
    SessionSummary {
        id: s.id.to_string(),
        folder_id: s.folder.map(|f| f.to_string()),
        name: s.name.clone(),
        protocol: s.protocol,
        host: s.host.clone(),
        port: s.port,
        username: s.username.clone(),
        favorite: favorite_of(s, p),
        auth_kind: auth_kind(&s.auth),
        credential_id: match s.auth {
            Auth::Credential { id } => Some(id.to_string()),
            _ => None,
        },
        open_in_window: s.options.open_in_window,
        serial: s.options.serial.clone().filter(|_| s.protocol == Protocol::Serial).map(Into::into),
        vnc_tunnel: s.protocol == Protocol::Vnc && s.options.vnc_tunnel.is_some(),
    }
}

fn non_empty(s: &Option<Secret>) -> bool {
    s.as_ref().is_some_and(|x| !x.is_empty())
}

/// `b` spelled the one way the core compares an editor save with what the vault held (M5):
/// host and user name through [`clean_name`] (no hidden characters, no white space around;
/// the editor trims by JavaScript's rules, a colleague may have written anything), the host
/// also through [`hostkeys::normalize_host`] (case, IPv6 brackets). The other fields cannot
/// differ by spelling alone: port and protocol are a number and an enum the editor sends back
/// as `session_get` gave them; the source of the secret follows the stored auth, which
/// `build_auth` keeps for an untouched form (and an entry id that does not exist is refused);
/// the tunnel is a session id, sent back as given (one that is not an SSH session is refused),
/// and its jump is read from the same vault on both sides; the VM has passed [`normalize_vm`];
/// the fingerprint is not part of [`Binding::same_target`].
fn comparable(b: &Binding) -> Binding {
    Binding {
        host: hostkeys::normalize_host(&clean_name(&b.host)),
        username: b.username.as_deref().map(clean_name).filter(|u| !u.is_empty()),
        ..b.clone()
    }
}

/// What a session's form showed when it opened, as a record to compare with `saved`, the one the
/// form makes. Of a stored secret the page knows only that there was one: a stand-in.
fn shown_session(shown: &ShownSession, saved: &Session) -> Session {
    let secret = |stored: bool| Secret::new(if stored { "x".into() } else { String::new() });
    let auth = match shown.auth_kind {
        AuthKind::None => Auth::None,
        AuthKind::Agent => Auth::Agent,
        AuthKind::Password => Auth::Password { password: secret(shown.has_password) },
        AuthKind::Key => Auth::Key { private_key: secret(shown.has_private_key), passphrase: None },
        AuthKind::Credential => {
            Auth::Credential { id: shown.credential_id.as_deref().and_then(|c| Uuid::parse_str(c).ok()).unwrap_or_default() }
        }
    };
    Session {
        protocol: shown.protocol,
        host: shown.host.clone(),
        port: shown.port,
        username: shown.username.clone(),
        auth,
        options: shown.options.clone().into(),
        ..saved.clone()
    }
}

/// Merge what the user entered with what is stored. See [`AuthInput`] for the rules.
fn build_auth(input: &AuthInput, prev: Option<&Auth>) -> Auth {
    let secret = |new: &Option<String>, old: Option<&Secret>| match new {
        Some(v) => Secret::new(v.clone()),
        None => old.cloned().unwrap_or_else(|| Secret::new(String::new())),
    };
    match input.kind {
        AuthKind::None => Auth::None,
        AuthKind::Agent => Auth::Agent,
        // session_save checked that the id names an existing entry
        AuthKind::Credential => {
            Auth::Credential { id: input.credential_id.as_deref().and_then(|c| Uuid::parse_str(c).ok()).unwrap_or_default() }
        }
        AuthKind::Password => {
            let old = match prev {
                Some(Auth::Password { password }) => Some(password),
                _ => None,
            };
            Auth::Password { password: secret(&input.password, old) }
        }
        AuthKind::Key => {
            let (old_key, old_pass) = match prev {
                Some(Auth::Key { private_key, passphrase }) => (Some(private_key), passphrase.as_ref()),
                _ => (None, None),
            };
            let passphrase = match &input.passphrase {
                Some(v) if v.is_empty() => None,
                Some(v) => Some(Secret::new(v.clone())),
                None => old_pass.cloned(),
            };
            Auth::Key { private_key: secret(&input.private_key, old_key), passphrase }
        }
    }
}

impl VaultService {
    pub fn new(data_dir: PathBuf, kdf_override: Option<KdfParams>) -> Self {
        let settings = Settings::load(&data_dir);
        VaultService {
            data_dir,
            settings,
            vault: None,
            unlocked: Arc::default(),
            epoch: 0,
            failed_attempts: 0,
            kdf_override,
            unsaved: false,
            rolled_back: false,
            refused: None,
            upgrade_declined: false,
            upgrade_pending: false,
            format4_pending: false,
            format4_accepted: false,
            audit_warning: None,
            conflicts: Vec::new(),
            deletes_in_conflict: Vec::new(),
            restored: Vec::new(),
            mark_names: None,
            format_raised: false,
            picked_backup: None,
            bound_scope: None,
            import_pending: None,
            port_lister: crate::serial::ports::list_ports,
            terminal_once: None,
        }
    }

    fn kdf(&self) -> KdfParams {
        self.kdf_override.unwrap_or_else(|| KdfParams::calibrate(Duration::from_millis(1000)))
    }

    fn vault(&self) -> Res<&UnlockedVault> {
        self.vault.as_ref().ok_or_else(CommandError::locked)
    }

    fn vault_mut(&mut self) -> Res<&mut UnlockedVault> {
        self.vault.as_mut().ok_or_else(CommandError::locked)
    }

    /// The vault's `vault_id` if it is a team vault.
    fn team_id(&self) -> Res<Option<Uuid>> {
        Ok(self.vault()?.data.vault_id)
    }

    /// This user's own values for `s`, if it belongs to a team vault and any are set.
    fn personal_of(&self, s: &Session) -> Option<&PersonalSession> {
        self.settings.personal_session(self.vault.as_ref()?.data.vault_id?, s.id)
    }

    /// Change this user's own values for a session of the team vault `vault_id`: only the
    /// local settings are written, never the shared file.
    fn set_personal(&mut self, vault_id: Uuid, session: Uuid, change: impl FnOnce(&mut PersonalSession)) -> Res<()> {
        change(self.settings.personal_session_mut(vault_id, session));
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
    }

    /// Use `v`: it writes as this PC's `Benutzer@Rechner`.
    fn install(&mut self, mut v: UnlockedVault) {
        v.set_writer(writer_name());
        self.import_pending = None;
        self.refused = None;
        self.vault = Some(v);
        self.unlocked.store(true, Ordering::SeqCst);
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn remember(&mut self, path: &Path) {
        self.settings.push_recent(path.to_path_buf());
        let _ = self.settings.save(&self.data_dir);
    }

    /// Whether a vault is unlocked, kept up to date and readable without the service lock.
    pub fn unlocked_flag(&self) -> Arc<AtomicBool> {
        self.unlocked.clone()
    }

    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    /// Tests elsewhere in the crate: pretend a change could not be saved (kept in memory).
    #[cfg(test)]
    pub(crate) fn mark_unsaved_for_test(&mut self) {
        self.unsaved = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    /// A colleague sees who wrote (`Benutzer@Rechner`) and who has the vault open, on
    /// Windows and macOS alike, never `?` / `unknown`.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn writer_and_lock_holder_name_this_user_and_computer() {
        let w = writer_name();
        let (user, pc) = w.split_once('@').unwrap_or_else(|| panic!("no user@computer: {w:?}"));
        assert!(!user.is_empty() && !pc.is_empty() && !w.contains('\n'), "{w:?}");
        let f = unlocked();
        let h = lockfile::read(&f.vault_dir.join("main.rmvault")).unwrap();
        assert_eq!(h.host, pc, "the lock file names the same computer");
    }

    #[test]
    fn lock_host_falls_back_to_a_non_empty_hostname() {
        assert_eq!(lock_host_from(Some("MAC01".into()), Some("other".into())), "MAC01");
        assert_eq!(lock_host_from(None, Some(" mac02 \n".into())), "mac02");
        assert_eq!(lock_host_from(None, Some("  ".into())), "unknown");
        assert_eq!(lock_host_from(None, None), "unknown");
    }

    #[test]
    fn lock_host_is_the_same_for_write_and_remove() {
        // remove() only deletes a lock naming this host: both must see the same name.
        assert!(std::ptr::eq(lock_host(), lock_host()));
        let f = unlocked();
        let vault = f.vault_dir.join("main.rmvault");
        assert_eq!(lockfile::read(&vault).unwrap().host, lock_host());
        lockfile::remove(&vault, lock_host());
        assert!(lockfile::read(&vault).is_none());
    }

    #[test]
    fn lock_notice_skips_a_crashed_process_of_this_pc() {
        let f = fixture();
        let p = f.path();
        fs::write(lockfile::lock_path(&p), format!("{}\n4242\n{}\n", lock_host(), rm_vault::now_ms())).unwrap();
        assert_eq!(lock_notice(&p, rm_vault::now_ms(), |_| false), None);
        assert_eq!(lock_notice(&p, rm_vault::now_ms(), |_| true).unwrap().state, LockState::Open);
    }

    #[test]
    fn lock_notice_skips_this_process() {
        let f = fixture();
        let p = f.path();
        lockfile::write(&p, lock_host()).unwrap();
        assert_eq!(lock_notice(&p, rm_vault::now_ms(), |_| true), None);
    }

    #[test]
    fn lock_notice_shows_the_host_without_hidden_characters_and_at_most_64_long() {
        // The host comes from a file anybody can write to the shared folder: no text of theirs
        // may read differently than it is or run on as long as they like.
        let f = fixture();
        let p = f.path();
        let host = format!("EVIL\u{202E}PC\u{200B}{}", "x".repeat(200));
        fs::write(lockfile::lock_path(&p), format!("{host}\n4242\n{}\n", rm_vault::now_ms())).unwrap();
        let n = lock_notice(&p, rm_vault::now_ms(), |_| true).unwrap();
        assert!(n.host.starts_with("EVILPCxxx"), "{}", n.host);
        assert_eq!(n.host.chars().count(), 64);
        assert!(n.host.ends_with('…'));
    }

    #[test]
    fn lock_notice_names_a_host_of_hidden_characters_only_unknown() {
        let f = fixture();
        let p = f.path();
        fs::write(lockfile::lock_path(&p), format!("\u{202E}\u{200B}\n4242\n{}\n", rm_vault::now_ms())).unwrap();
        assert_eq!(lock_notice(&p, rm_vault::now_ms(), |_| true).unwrap().host, "unknown");
    }

    #[test]
    fn lock_notice_is_none_without_a_lock() {
        let f = fixture();
        assert_eq!(lock_notice(&f.path(), rm_vault::now_ms(), |_| true), None);
    }

    #[test]
    fn backoff_delays() {
        let ms = Duration::from_millis;
        assert_eq!(backoff(0), Duration::ZERO);
        assert_eq!(backoff(1), ms(250));
        assert_eq!(backoff(2), ms(500));
        assert_eq!(backoff(3), ms(1000));
        assert_eq!(backoff(10), Duration::from_secs(8));
        assert_eq!(backoff(u32::MAX), Duration::from_secs(8));
    }
}
