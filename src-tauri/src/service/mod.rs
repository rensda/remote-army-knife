//! All vault logic behind the Tauri commands, testable without a window.

use std::cell::{RefCell, RefMut};
use std::collections::HashMap;
use std::ops::DerefMut;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rm_vault::audit::{self, AuditAction, AuditEntry, AuditKind, AuditPolicy, ChainMark, ChainStatus, PendingEntry};
use rm_vault::lockfile;
use rm_vault::{
    now_ms, Auth, Credential, Folder, KdfParams, MergeConflict, Picks, Protocol, RecordKind, Secret, Session,
    FileStamp, Floor, NewKey, Refreshed, SaveOutcome, UnlockedVault, Uuid, VaultData, VaultError,
};

use crate::audit_cmd;
use crate::dto::*;
use crate::hostkeys::{self, CertStatus, HostKeyStatus};
use crate::rdp::RdpParams;
use crate::vnc::VncParams;
use crate::ssh::client::ConnectParams;
use crate::telnet::client::TelnetParams;
use crate::settings::{binding_scope, canonical_path, mark_key, Binding, PersonalSession, SecretSource, Settings};
use crate::text::clean_name;
use rm_vault::SessionOptions;
use zeroize::Zeroizing;
use rm_vault::{KnownHost, TrustKind};

mod audit_log;
mod biometric;
mod connect;
mod credentials;
mod import;
mod known_hosts;
mod open;
mod reload;
mod sessions;
mod settings;
mod targets;
#[cfg(test)]
mod test_support;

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

/// What an open needs from the service: the mark of the file, the back-off before this
/// attempt, and which vault (none) the service held when the attempt began.
struct OpenPlan {
    mark: Option<Floor>,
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
/// service lock: re-encrypt the recovery copies that used the old one.
struct Rekey {
    copies: Vec<PathBuf>,
    kdf: KdfParams,
}

/// [`UnlockedVault::open_above`] for a reopen: a file that is gone is `vault.missing`.
fn open_for_reopen(path: &Path, password: &str, floor: Floor) -> Result<UnlockedVault, VaultError> {
    match UnlockedVault::open_above(path, password, Some(floor), None) {
        Err(VaultError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Err(VaultError::Missing),
        other => other,
    }
}

/// "Vertrauen" in the changed-key dialog, checked: the binding this PC would keep for the
/// session, and what the core's own question shows.
struct KeyTrust {
    scope: String,
    session: Uuid,
    binding: Binding,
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

/// What [`VaultService::apply_refresh`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    Unchanged,
    /// A colleague's save was taken over; `by` is the last writer, if known.
    Updated { by: Option<String> },
    /// The file uses another master password: the user has to enter the new one.
    PasswordChanged,
    /// The file was put back below this PC's high-water mark (`file` < `mark`, or the same
    /// revision with another key). Nothing taken over; the newer state in memory counts as
    /// unsaved until it is written back or the file is back at or above the mark.
    RolledBack { file: u64, mark: u64 },
    /// The file came back above the mark after a rollback, but the own change made in the
    /// meantime could not be written onto it (`code`, e.g. `vault.merge_conflict`): the
    /// user decides, as after a failed save.
    SaveProblem { code: String },
}

pub struct VaultService {
    data_dir: PathBuf,
    settings: Settings,
    vault: Option<UnlockedVault>,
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
    /// Deleted records that saves brought back because something still uses them (names),
    /// until [`Self::take_restored`].
    restored: Vec<String>,
    /// The open vault file's [`canonical_path`], the path part of its high-water mark.
    mark_path: Option<String>,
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
    computer
        .or_else(|| crate::platform::non_empty(hostname))
        .unwrap_or_else(|| "unknown".into())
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
/// stays shared. Favorites and confirmations already in the file stay everyone's default
/// and become the user's own values as well. The editor's font size of a session new in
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
        if s.options.insecure_ack {
            p.insecure_ack = Some(true);
            s.options.insecure_ack = ack;
        }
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
                RecordKind::Credential => {
                    data.credentials.iter().find(|c| c.id.to_string() == *key).map(|c| c.name.clone())
                }
                RecordKind::Session | RecordKind::KnownHost | RecordKind::AuditPolicy => None,
            };
            name.unwrap_or_else(|| key.clone())
        })
        .collect()
}

/// An edit form showed the record at `base` (`modified_ms`); saving over a newer state, or
/// over a deletion (`current` = `None`), needs `overwrite`. `current`: `modified_ms` and
/// `modified_by` now.
fn form_up_to_date(
    base: Option<i64>,
    overwrite: bool,
    current: Option<(i64, Option<String>)>,
    code: &str,
) -> Res<()> {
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

/// The id of a Hyper-V VM: a GUID in its usual 36-character form (`Get-VM | Select-Object Name, Id`).
fn valid_vm_id(v: &str) -> bool {
    let v = v.trim();
    v.len() == 36 && Uuid::parse_str(v).is_ok()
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

/// The user's own values of `s`: `p` (team vault, local settings) where set, else the vault's.
fn personal_view(s: &Session, p: Option<&PersonalSession>) -> PersonalSessionDto {
    PersonalSessionDto {
        favorite: p.and_then(|p| p.favorite).unwrap_or(s.favorite),
        font_size: p.and_then(|p| p.font_size),
        insecure_ack: p.and_then(|p| p.insecure_ack).unwrap_or(s.options.insecure_ack),
    }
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
        favorite: personal_view(s, p).favorite,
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
/// the tunnel is a session id, sent back as given (one that is not an SSH session is refused);
/// the fingerprint is not part of [`Binding::same_target`].
fn comparable(b: &Binding) -> Binding {
    Binding {
        host: hostkeys::normalize_host(&clean_name(&b.host)),
        username: b.username.as_deref().map(clean_name).filter(|u| !u.is_empty()),
        ..b.clone()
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
        AuthKind::Credential => Auth::Credential {
            id: input.credential_id.as_deref().and_then(|c| Uuid::parse_str(c).ok()).unwrap_or_default(),
        },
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
            epoch: 0,
            failed_attempts: 0,
            kdf_override,
            unsaved: false,
            rolled_back: false,
            upgrade_declined: false,
            upgrade_pending: false,
            format4_pending: false,
            format4_accepted: false,
            audit_warning: None,
            conflicts: Vec::new(),
            restored: Vec::new(),
            mark_path: None,
            format_raised: false,
            picked_backup: None,
            bound_scope: None,
            import_pending: None,
            port_lister: crate::serial::ports::list_ports,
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

    /// State before a change, to undo it if saving fails.
    fn snapshot(&self) -> Res<VaultData> {
        Ok(self.vault()?.data.clone())
    }

    /// Write the in-memory state, with `picks` for records both sides changed. A vault
    /// without `vault_id` is not written before the user answered the team upgrade
    /// (`vault.upgrade_question`); a team vault whose file is still below format 4 (RAK 1.4)
    /// not before the user agreed to the conversion (`vault.format4_question`). Did a
    /// colleague convert the file meanwhile, the save merges onto theirs without asking.
    /// `Err((error, kept))`: `kept` = the change stays in memory and `unsaved` is set (see
    /// [`keeps_change`]).
    fn persist(&mut self, picks: &Picks) -> Result<(), (CommandError, bool)> {
        let Some(v) = self.vault.as_mut() else { return Err((CommandError::locked(), false)) };
        if v.data.vault_id.is_none() && !self.upgrade_declined {
            self.unsaved = true;
            self.upgrade_pending = true;
            return Err((CommandError::new("vault.upgrade_question"), true));
        }
        self.upgrade_pending = false;
        if Self::asks_format4(v) && !self.format4_accepted && !Self::converted_on_disk(v) {
            self.unsaved = true;
            self.format4_pending = true;
            return Err((CommandError::new(format_question(v.next_file_version())), true));
        }
        self.format4_pending = false;
        self.write_with(|v| v.save_with(picks))
    }

    /// Whether writing `v` needs the format-4 question first: the file is a team vault (its
    /// own `vault_id`, as last read or written) below version 4, which RAK 1.4 and older still
    /// open. Personal vaults convert silently, and so does a file the user just agreed to make
    /// a team vault (the 1.2 upgrade question was the one question).
    fn asks_format4(v: &UnlockedVault) -> bool {
        v.base().vault_id.is_some() && v.file_version() < FORMAT4
    }

    /// Whether the file on disk is no longer a team vault below format 4, though `v` still
    /// knows it as one: a colleague agreed to the conversion and saved while the own change
    /// waited (the poll takes nothing over then). Told from the header alone. A file that
    /// cannot be read, or whose header cannot, says no: the question is asked as before.
    fn converted_on_disk(v: &UnlockedVault) -> bool {
        std::fs::read(v.path()).is_ok_and(|b| rm_vault::peek(&b).is_ok() && !rm_vault::is_old_team_file(&b))
    }

    /// Before a write that is no save (write-back, restore, password change): a team vault
    /// file below format 4 asks `vault.format4_question` first. Nothing is written and nothing
    /// is kept as unsaved; once the user agreed (which saves), they repeat the action.
    fn format4_first(&mut self) -> Res<()> {
        let v = self.vault()?;
        if Self::asks_format4(v) && !self.format4_accepted {
            let code = format_question(v.next_file_version());
            self.format4_pending = true;
            return Err(CommandError::new(code));
        }
        Ok(())
    }

    /// Run a write of the vault file (`write`: a save, a write-back) and keep the service in
    /// step: saved (restored records, no conflicts, the mark raised), or the error with
    /// `kept` as in [`Self::persist`].
    fn write_with(
        &mut self,
        write: impl FnOnce(&mut UnlockedVault) -> Result<SaveOutcome, VaultError>,
    ) -> Result<(), (CommandError, bool)> {
        let Some(v) = self.vault.as_mut() else { return Err((CommandError::locked(), false)) };
        let id_before = v.data.vault_id;
        let version_before = v.file_version();
        let result = write(v);
        match result {
            Ok(outcome) => {
                self.format_raised |= format_was_raised(version_before, v.file_version());
                self.restored.extend(restored_names(&v.data, &outcome.restored));
                self.unsaved = false;
                self.rolled_back = false;
                self.conflicts.clear();
                self.follow_vault_id(id_before);
                self.follow_binding_scope();
                self.raise_mark();
                self.check_audit();
                Ok(())
            }
            Err(e) => {
                let kept = keeps_change(&e);
                self.unsaved |= kept;
                self.rolled_back |= matches!(e, VaultError::RolledBack { .. });
                let error = CommandError::from(&e);
                if let VaultError::MergeConflict(c) = e {
                    self.conflicts = c;
                }
                Err((error, kept))
            }
        }
    }

    /// Raise this PC's high-water mark of the open vault file to the state the vault last
    /// read or wrote ([`UnlockedVault::floor`]: checked against the mark, or written by us).
    /// It only rises; the settings are written when it does.
    fn raise_mark(&mut self) {
        let (Some(v), Some(path)) = (self.vault.as_ref(), self.mark_path.as_deref()) else { return };
        if self.settings.raise_mark(mark_key(v.data.vault_id, path), v.floor()) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// `e` for the UI. A file below the mark leaves the newer state in memory: like an
    /// unsaved change, it is kept (and in a recovery copy on lock) until written back.
    fn vault_error(&mut self, e: VaultError) -> CommandError {
        if matches!(e, VaultError::RolledBack { .. }) && self.vault.is_some() {
            self.unsaved = true;
            self.rolled_back = true;
        }
        CommandError::from(e)
    }

    /// A merge took over a colleague's `vault_id` (they converted the vault first, rollout
    /// day): the own values kept under the one the vault had `before` move along.
    fn follow_vault_id(&mut self, before: Option<Uuid>) {
        let now = self.vault.as_ref().and_then(|v| v.data.vault_id);
        let (Some(from), Some(to)) = (before, now) else { return };
        if self.settings.move_personal(from, to) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// The open vault's `vault_id` changed in a save or a state taken over (team upgrade, a
    /// colleague's conversion, or anybody writing another one): the targets this PC confirmed
    /// move to its new [`binding_scope`], which counts as taken over (M5). Its other sessions
    /// ask; nothing new is confirmed.
    fn follow_binding_scope(&mut self) {
        let (Some(v), Some(path), Some(before)) = (self.vault.as_ref(), self.mark_path.as_deref(), self.bound_scope.as_deref())
        else {
            return;
        };
        let now = binding_scope(v.data.vault_id, path);
        if now == before {
            return;
        }
        self.settings.carry_bindings(before, &now, true);
        self.settings.binding_baseline.insert(mark_key(v.data.vault_id, path));
        self.bound_scope = Some(now);
        let _ = self.settings.save(&self.data_dir);
    }

    /// M5, when a vault file is opened: which targets count as confirmed. A vault this PC took
    /// over before (by its `vault_id`, or without one by its path) keeps what it confirmed.
    /// Another vault at a path this PC knows (a colleague converted the file meanwhile, or
    /// somebody wrote another `vault_id` or none into it) gets what was confirmed there: its
    /// other sessions ask. Only a first contact takes every session over as it is now, once
    /// (the baseline): asking for all of them would teach nothing. A vault this PC holds any
    /// confirmed target of is no first contact, even if the record of having taken it over is
    /// lost (an older settings file, a hand edit): sessions without a confirmed target ask.
    fn adopt_bindings(&mut self) {
        let (Some(v), Some(path)) = (self.vault.as_ref(), self.mark_path.clone()) else { return };
        let id = v.data.vault_id;
        let scope = binding_scope(id, &path);
        if !self.settings.has_binding_baseline(id, &path) {
            let earlier = self.settings.baseline_scopes_at(&path);
            if earlier.is_empty() {
                if !self.settings.has_bindings(&scope) {
                    let now: Vec<(Uuid, Binding)> = v.data.sessions.iter().map(|s| (s.id, self.binding_now(s))).collect();
                    for (session, b) in now {
                        self.settings.set_binding(&scope, session, b);
                    }
                }
            } else {
                for e in earlier {
                    self.settings.carry_bindings(&e, &scope, false);
                }
            }
        }
        self.bound_scope = Some(scope);
        if self.settings.binding_baseline.insert(mark_key(id, &path)) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// Persist the in-memory change. If it cannot be written for now (team upgrade not
    /// answered, file changed elsewhere or gone, merge conflict, write lock busy, master
    /// password changed elsewhere), the change stays in memory: it is saved by a retry or
    /// resolve, or kept in a recovery copy on lock. Any other failure (read-only, disk
    /// full) undoes it, so a retry never applies it twice.
    fn commit(&mut self, before: VaultData) -> Res<()> {
        self.persist(&Picks::new()).map_err(|(e, kept)| {
            if let (false, Some(v)) = (kept, self.vault.as_mut()) {
                v.data = before;
            }
            e
        })
    }

    /// Save the current in-memory state again (retry after `vault.missing` or `vault.busy`).
    pub fn vault_save(&mut self) -> Res<()> {
        self.persist(&Picks::new()).map_err(|(e, _)| e)
    }

    /// The records the last save could not merge.
    pub fn vault_conflicts(&self) -> Vec<MergeConflictDto> {
        self.conflicts.iter().map(MergeConflictDto::from).collect()
    }

    /// Save again with the user's choice per conflicting record. Records that are in
    /// conflict anew (a colleague saved again meanwhile) are listed again.
    pub fn vault_resolve(&mut self, picks: Vec<PickDto>) -> Res<()> {
        let picks: Picks = picks.into_iter().map(|p| ((p.kind, p.key), p.side)).collect();
        self.persist(&picks).map_err(|(e, _)| e)
    }

    /// The answer to `vault.upgrade_question`. Yes: the vault gets a `vault_id` (format
    /// version 3, merging saves, personal values in the local settings) and is saved. No:
    /// saved like 1.1; asked again the next time it is opened. Without an open question
    /// (answered already, e.g. in another window) nothing happens.
    pub fn vault_team_upgrade(&mut self, accept: bool) -> Res<()> {
        self.vault()?;
        if !std::mem::take(&mut self.upgrade_pending) {
            return Ok(());
        }
        if !accept {
            self.upgrade_declined = true;
            return self.vault_save();
        }
        if self.team_id()?.is_some() {
            return self.vault_save(); // a colleague upgraded it meanwhile
        }
        let before = self.snapshot()?;
        let vault_id = Uuid::new_v4();
        let v = self.vault_mut()?;
        let personal = take_personal_out(v);
        v.data.vault_id = Some(vault_id);
        let result = self.commit(before);
        // Kept under the `vault_id` the vault ends up with: a colleague's, should they have
        // converted it first and the save merged with that (rollout day). None: the save
        // failed and undid the upgrade (then it is asked again).
        if let Some(id) = self.vault()?.data.vault_id {
            for (session, p) in personal {
                // The confirmed target (M5) moved there with the save; it stays.
                let slot = self.settings.personal_session_mut(id, session);
                *slot = PersonalSession { binding: slot.binding.take(), ..p };
            }
            let _ = self.settings.save(&self.data_dir);
        }
        result
    }

    /// The answer to `vault.format4_question`. Yes: a `FormatUpgraded` entry is queued (none if
    /// a colleague converted the file meanwhile) and the waiting change saved (as format 4);
    /// later saves of this vault do not ask again. No:
    /// nothing is written, the change waits (`unsaved`) and the next save asks again; RAK
    /// never writes a version 3 file. Without an open question (answered already, e.g. in
    /// another window) nothing happens.
    pub fn vault_format4_upgrade(&mut self, accept: bool) -> Res<()> {
        self.vault()?;
        if !std::mem::take(&mut self.format4_pending) || !accept {
            return Ok(());
        }
        let v = self.vault_mut()?;
        // The version this save writes: 5 when it also adds a serial or Hyper-V session.
        let (from, to) = (v.file_version(), v.next_file_version());
        // A colleague converted the file while the question was open: their entry stands.
        if !Self::converted_on_disk(v) {
            v.push_event(PendingEntry {
                action: AuditAction::FormatUpgraded,
                kind: AuditKind::Vault,
                record: None,
                name: String::new(),
                fields: vec![audit::plain("version", Some(from.to_string()), Some(to.to_string()))],
                note: None,
            });
        }
        self.format4_accepted = true;
        self.vault_save()
    }

    /// Names of deleted records that saves brought back since the last call, because a
    /// session or folder still uses them.
    pub fn take_restored(&mut self) -> Vec<String> {
        std::mem::take(&mut self.restored)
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
        self.vault = Some(v);
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn remember(&mut self, path: &Path) {
        self.settings.push_recent(path.to_path_buf());
        let _ = self.settings.save(&self.data_dir);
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
    use rm_vault::{ChangeKind, Side};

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

    #[cfg(windows)]
    fn set_readonly(p: &Path, ro: bool) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(ro);
        fs::set_permissions(p, perm).unwrap();
    }

    // Windows-Semantik: Read-only-Attribut blockiert dort das Ersetzen per Rename; unter Unix nicht.
    #[cfg(windows)]
    #[test]
    fn failed_save_rolls_back_so_retry_does_not_duplicate() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        set_readonly(&p, true);
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.io");
        assert!(f.svc.tree().unwrap().sessions.is_empty(), "failed change must not linger in memory");
        let folder_err = f.svc.folder_save(None, None, "F".into(), None, None).unwrap_err();
        assert_eq!(folder_err.code, "vault.io");
        set_readonly(&p, false);
        f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        let t = f.svc.tree().unwrap();
        assert_eq!(t.sessions.len(), 1);
        assert!(t.folders.is_empty());
    }

    #[cfg(unix)]
    struct DirPerm(PathBuf);

    #[cfg(unix)]
    impl Drop for DirPerm {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    // Unix-Gegenstueck: Speichern scheitert, weil das Vault-Verzeichnis nicht beschreibbar ist (0o555).
    #[cfg(unix)]
    #[test]
    fn failed_save_rolls_back_so_retry_does_not_duplicate_unix() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = unlocked();
        let _guard = DirPerm(f.vault_dir.clone());
        fs::set_permissions(&f.vault_dir, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(f.vault_dir.join("probe"), b"x").is_ok() {
            eprintln!("skipping: directory permissions are not enforced (running as root?)");
            return;
        }
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.io");
        assert!(f.svc.tree().unwrap().sessions.is_empty(), "failed change must not linger in memory");
        let folder_err = f.svc.folder_save(None, None, "F".into(), None, None).unwrap_err();
        assert_eq!(folder_err.code, "vault.io");
        fs::set_permissions(&f.vault_dir, fs::Permissions::from_mode(0o755)).unwrap();
        f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        let t = f.svc.tree().unwrap();
        assert_eq!(t.sessions.len(), 1);
        assert!(t.folders.is_empty());
    }

    #[test]
    fn missing_file_is_reported_and_retry_saves_once_it_is_back() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        let parked = f.vault_dir.join("parked");
        fs::rename(&p, &parked).unwrap(); // USB stick pulled
        let err = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.missing");
        // kept in memory (like a conflict) so it can be saved as a copy or retried
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
        fs::rename(&parked, &p).unwrap(); // stick is back
        f.svc.vault_save().unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn first_save_of_an_old_vault_asks_for_the_team_upgrade() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap(); // as RAK 1.1 left it
        f.svc.vault_open(&p, "master").unwrap();
        let id = Uuid::new_v4().to_string();
        assert_eq!(f.svc.session_save(edited(ssh("web"), &id)).unwrap_err().code, "vault.upgrade_question");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "the change stays in memory");
        assert!(UnlockedVault::open(&p, "master").unwrap().data.sessions.is_empty(), "nothing written yet");
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_none(), "not converted yet");

        f.svc.vault_team_upgrade(true).unwrap();
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_some());
        assert_eq!(v.data.sessions[0].id.to_string(), id);
        assert_eq!(v.data.sessions[0].modified_by, Some(writer_name()));
        assert_eq!(v.data.last_writer.map(|w| w.who), Some(writer_name()));
        // a team vault saves without asking
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
    }

    #[test]
    fn declined_upgrade_saves_like_1_1_until_reopened() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(false).unwrap();
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert_eq!(v.data.sessions.len(), 1);
        // no question while it stays open, and no merging: a change elsewhere is the 1.1 conflict
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
        let mut other = UnlockedVault::open(&p, "master").unwrap();
        other.data.folders.push(Folder { id: Uuid::new_v4(), parent: None, name: "x".into(), modified_ms: 0, modified_by: None, icon: None, color: None });
        other.save().unwrap();
        assert_eq!(f.svc.session_save(ssh("mail")).unwrap_err().code, "vault.conflict");
        f.svc.vault_reload("master").unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        // opened again: asked again
        f.svc.vault_lock();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("dns")).unwrap_err().code, "vault.upgrade_question");
    }

    #[test]
    fn stale_upgrade_answer_after_no_does_not_convert() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create(&p, "master", KdfParams::MIN).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        assert!(f.svc.vault_status().unsaved);
        f.svc.vault_team_upgrade(false).unwrap(); // "Nein" in one window
        assert!(!f.svc.vault_status().unsaved);
        f.svc.vault_team_upgrade(true).unwrap(); // the other window's dialog still said "Ja"
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert_eq!(v.data.sessions.len(), 1);
        // opened again, nothing asked yet: an answer does nothing either
        f.svc.vault_lock();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_none(), "an answer without a question does nothing");
        // asked, then answered: converted
        assert_eq!(f.svc.session_save(ssh("db")).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_some(), "converted");
    }

    #[test]
    fn merge_conflict_is_listed_and_resolved() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        let c = f.svc.vault_conflicts();
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!((c[0].kind, c[0].key.as_str(), c[0].name.as_str()), (RecordKind::Session, id.as_str(), "von a"));
        assert_eq!((c[0].mine, c[0].theirs), (ChangeKind::Modified, ChangeKind::Modified));
        assert_eq!(c[0].theirs_by, Some(writer_name()));
        let json = serde_json::to_value(&c[0]).unwrap();
        assert_eq!(json["theirsBy"], serde_json::json!(writer_name()));

        f.svc.vault_resolve(vec![pick(&id, Side::Mine)]).unwrap();
        assert!(f.svc.vault_conflicts().is_empty());
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].name, "von a");
        // the colleague's other change is not lost
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
    }

    #[test]
    fn busy_lock_reports_vault_busy() {
        let mut f = team();
        let lock = rm_vault::writelock::writing_path(&f.path());
        fs::write(&lock, "kollege@pc2\n4242\n0\n").unwrap();
        let err = f.svc.session_save(ssh("web")).unwrap_err(); // waits for the lock first
        assert_eq!(err.code, "vault.busy");
        assert_eq!(err.who.as_deref(), Some("kollege@pc2"));
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "kept in memory");
        fs::remove_file(&lock).unwrap();
        f.svc.vault_save().unwrap(); // "Erneut versuchen"
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn a_conflict_found_when_reopening_is_listed() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        b.vault_change_password("master", "neu").unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.password_changed");
        assert_eq!(f.svc.vault_reopen("neu").unwrap_err().code, "vault.merge_conflict");
        assert_eq!(f.svc.vault_conflicts().len(), 1);
        f.svc.vault_resolve(vec![pick(&id, Side::Theirs)]).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions[0].name, "von b");
        assert_eq!(f.svc.tree().unwrap().sessions[0].name, "von b");
    }

    #[test]
    fn favorite_on_an_old_vault_asks_and_no_saves_it_in_the_vault() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_set_favorite(&id, true).unwrap_err().code, "vault.upgrade_question");
        assert!(f.svc.tree().unwrap().sessions[0].favorite, "kept in memory");
        f.svc.vault_team_upgrade(false).unwrap();
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].favorite, "as in 1.1");
        // Nothing personal kept on this PC (only the confirmed targets of M5, by the vault's path).
        let personal = f.svc.settings_get().personal;
        assert!(personal.values().flat_map(|m| m.values()).all(|p| p.favorite.is_none() && p.font_size.is_none()));
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_favorite_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        // the editor: renamed (shared) and ticked as favorite (personal)
        let mut e = edited(ssh("web-neu"), &id);
        e.favorite = true;
        assert_eq!(f.svc.session_save(e).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let s = UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.remove(0);
        assert_eq!((s.name.as_str(), s.favorite), ("web-neu", false), "the rename is shared, the star is not");
        assert!(f.svc.tree().unwrap().sessions[0].favorite);
        assert!(!colleague(&f).tree().unwrap().sessions[0].favorite);
        // and a star taken away before the question stays the user's own as well
        let mut g = unlocked();
        let mut starred = ssh("db");
        starred.favorite = true;
        let id = g.svc.session_save(starred).unwrap();
        reopened(&mut g);
        assert_eq!(g.svc.session_set_favorite(&id, false).unwrap_err().code, "vault.upgrade_question");
        g.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&g.path(), "master").unwrap().data.sessions[0].favorite, "everyone's default");
        assert!(!g.svc.tree().unwrap().sessions[0].favorite);
        assert!(colleague(&g).tree().unwrap().sessions[0].favorite);
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_zoom_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(ssh("web")).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_set_font_size(&id, 18).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let default = SessionOptionsDto::default().font_size;
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].options.font_size, default);
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.personal.font_size, d.options.font_size), (Some(18), default));
        assert_eq!(colleague(&f).session_get(&id).unwrap().personal.font_size, None);
    }

    #[test]
    fn upgrade_yes_keeps_the_triggering_ack_personal() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.session_ack_insecure(&id).unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(!UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].options.insecure_ack);
        assert!(f.svc.session_get(&id).unwrap().personal.insecure_ack);
        assert!(!colleague(&f).session_get(&id).unwrap().personal.insecure_ack, "colleagues are still warned");
    }

    #[test]
    fn second_yes_after_a_colleague_converted_keeps_the_personal_value() {
        for busy_first in [false, true] {
            let mut f = unlocked();
            let id = f.svc.session_save(ssh("web")).unwrap();
            reopened(&mut f);
            // Rollout day: colleague A answers "Ja" first ...
            let mut a = colleague(&f);
            assert_eq!(a.vault_save().unwrap_err().code, "vault.upgrade_question");
            a.vault_team_upgrade(true).unwrap();
            let team_id = UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id.unwrap();
            // ... then this user stars the session and answers "Ja" as well.
            assert_eq!(f.svc.session_set_favorite(&id, true).unwrap_err().code, "vault.upgrade_question");
            let lock = rm_vault::writelock::writing_path(&f.path());
            if busy_first {
                fs::write(&lock, "kollege@pc2\n4242\n0\n").unwrap();
                assert_eq!(f.svc.vault_team_upgrade(true).unwrap_err().code, "vault.busy");
                fs::remove_file(&lock).unwrap();
                f.svc.vault_save().unwrap(); // "Erneut versuchen"
            } else {
                f.svc.vault_team_upgrade(true).unwrap();
            }

            let v = UnlockedVault::open(&f.path(), "master").unwrap();
            assert_eq!(v.data.vault_id, Some(team_id), "A's team vault stays");
            assert!(!v.data.sessions[0].favorite, "the star is not written for everyone");
            assert!(f.svc.tree().unwrap().sessions[0].favorite, "busy first: {busy_first}");
            let settings = Settings::load(&f.data_dir);
            let sid = parse_id(&id).unwrap();
            assert_eq!(settings.personal_session(team_id, sid).and_then(|p| p.favorite), Some(true));
            assert_eq!(settings.personal.len(), 1, "nothing left under an abandoned id");
            assert!(!colleague(&f).tree().unwrap().sessions[0].favorite);
        }
    }

    #[test]
    fn restored_records_are_reported() {
        let mut f = team();
        let folder = f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        colleague(&f).folder_delete(&folder).unwrap();
        let mut s = ssh("web");
        s.folder_id = Some(folder.clone()); // made before the deletion arrived here
        f.svc.session_save(s).unwrap();
        assert_eq!(f.svc.take_restored(), ["Server"]);
        assert!(f.svc.take_restored().is_empty(), "reported once");
        let v = UnlockedVault::open(&f.path(), "master").unwrap();
        assert_eq!(v.data.folders.iter().map(|x| x.id.to_string()).collect::<Vec<_>>(), [folder]);
    }

    /// A team vault as RAK 1.4 left it (format version 3), opened by the service.
    fn team_v3() -> Fixture {
        let mut f = fixture();
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_at_version(&f.path(), "master", KdfParams::MIN, data, 3).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        f
    }

    /// How many `FormatUpgraded` entries the log of `f`'s vault file holds.
    fn upgraded(f: &Fixture) -> usize {
        file_log(f).iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).count()
    }

    #[test]
    fn team_vault_v3_asks_before_format4() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        assert!(f.svc.vault_status().unsaved);
        // Every saving entry point asks, as long as the question is not answered.
        assert_eq!(f.svc.folder_save(None, None, "Ordner".into(), None, None).unwrap_err().code, "vault.format4_question");
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written before the answer");
        assert_eq!(format_version(&p), 3);

        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        assert!(!f.svc.vault_status().unsaved);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert_eq!((v.data.sessions.len(), v.data.folders.len()), (1, 1), "the waiting changes are written");
        let upgraded: Vec<_> =
            v.data.audit.iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).collect();
        assert_eq!(upgraded.len(), 1);
        assert_eq!(upgraded[0].who, writer_name());
        // Asked once: the vault is at version 4 now.
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 2);
    }

    #[test]
    fn team_vault_v3_whose_save_needs_format5_names_rak_1_6() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap_err().code, "vault.format5_question");
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format5_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written before the answer");
        // a plain save of the same vault still asks the 1.5 question
        let mut g = team_v3();
        assert_eq!(g.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");

        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 5);
        let v = UnlockedVault::open(&p, "master").unwrap();
        let upgraded: Vec<_> =
            v.data.audit.iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).collect();
        assert_eq!(upgraded.len(), 1);
        let version = upgraded[0].fields.iter().find(|x| x.field == "version").unwrap();
        assert_eq!((version.old.as_deref(), version.new.as_deref()), (Some("3"), Some("5")));
        assert!(f.svc.take_format_raised());
    }

    #[test]
    fn declined_format4_writes_nothing_and_keeps_change() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        f.svc.vault_format4_upgrade(false).unwrap();
        assert_eq!(fs::read(&p).unwrap(), before, "a declined question writes nothing");
        assert!(f.svc.vault_status().unsaved, "the change waits");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
        // A stale "Ja" from another window after the "Nein" does nothing.
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), before);
        // Saving again (status bar) asks again; never a version 3 file.
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.format4_question");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn personal_vault_converts_without_question() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 2).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.upgrade_declined = true; // "Nein" to the 1.2 team upgrade: it stays personal
        f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(format_version(&p), 4);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_none());
        assert!(!v.data.audit.iter().any(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded));
    }

    #[test]
    fn accepted_team_upgrade_on_v1_file_asks_only_once() {
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 1).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.upgrade_question");
        // The 1.2 question was the one question: the file was no team vault yet.
        f.svc.vault_team_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert!(v.data.vault_id.is_some());
        assert_eq!(v.data.sessions.len(), 1);
        assert!(!f.svc.vault_status().unsaved);
    }

    #[test]
    fn format_raised_reported_once() {
        // a file already at 4 is never reported
        let mut f = team();
        assert_eq!(format_version(&f.path()), 4);
        f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        assert!(!f.svc.take_format_raised());
        // a team file at 3: asked first, reported once after the conversion
        let mut f = team_v3();
        assert!(!f.svc.take_format_raised());
        assert_eq!(f.svc.folder_save(None, None, "Server".into(), None, None).unwrap_err().code, "vault.format4_question");
        assert!(!f.svc.take_format_raised(), "nothing written yet");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
        f.svc.folder_save(None, None, "Clients".into(), None, None).unwrap();
        assert!(!f.svc.take_format_raised(), "already version 4");
        // a report not yet taken does not survive locking
        let mut f = team_v3();
        let _ = f.svc.folder_save(None, None, "A".into(), None, None);
        f.svc.vault_format4_upgrade(true).unwrap();
        f.svc.vault_lock();
        assert!(!f.svc.take_format_raised(), "reset on lock");
    }

    #[test]
    fn switch_to_format_5_raises_notice_once() {
        let mut f = team();
        f.svc.folder_save(None, None, "Server".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(!f.svc.take_format_raised(), "a file at 4 stays at 4");
        // the first serial session in the vault: 4 -> 5, reported once
        let s = rm_vault::Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "console".into(),
            protocol: Protocol::Serial,
            host: String::new(),
            port: 0,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        };
        f.svc.vault_mut().unwrap().data.sessions.push(s);
        f.svc.folder_save(None, None, "Clients".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 5);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
        f.svc.folder_save(None, None, "More".into(), None, None).unwrap();
        assert_eq!(format_version(&f.path()), 5);
        assert!(!f.svc.take_format_raised(), "already version 5");
        // a Hyper-V session needs its VM
        assert_eq!(f.svc.session_save(input("x", Protocol::HyperV, keep(AuthKind::None))).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn write_back_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_write_back().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        assert!(!f.svc.vault_status().unsaved, "no change of its own waits");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        f.svc.vault_write_back().unwrap(); // repeated: no question any more
    }

    #[test]
    fn no_second_format4_question_when_a_colleague_converted_meanwhile() {
        // PC A's change waits for the format-4 question (the poll takes nothing over then);
        // PC B agrees and saves, the file is format 4 now. A's save merges onto it without
        // asking again, and the log keeps B's one FormatUpgraded entry.
        let mut f = team_v3();
        let p = f.path();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        let mut b = colleague(&f);
        assert_eq!(b.session_save(ssh("db")).unwrap_err().code, "vault.format4_question");
        b.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);

        assert_eq!(f.svc.vault_save().map_err(|e| e.code), Ok(()));
        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(format_version(&p), 4);
        assert_eq!(names_on_disk(&p), ["db", "web"]);
        assert_eq!(upgraded(&f), 1);
        // The question A still shows is answered by that save: a late "Ja" adds nothing.
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(upgraded(&f), 1);
    }

    #[test]
    fn a_yes_after_a_colleague_converted_adds_no_second_format_upgraded_entry() {
        // PC A shows the format-4 question while PC B agrees and saves; then A answers "Ja".
        // The file is format 4 already: A saves its change, and the log keeps B's one entry.
        let mut f = team_v3();
        let p = f.path();
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.format4_question");
        let mut b = colleague(&f);
        assert_eq!(b.session_save(ssh("db")).unwrap_err().code, "vault.format4_question");
        b.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);

        f.svc.vault_format4_upgrade(true).unwrap();
        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(names_on_disk(&p), ["db", "web"]);
        assert_eq!(upgraded(&f), 1);
    }

    #[test]
    fn restore_confirm_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let id = UnlockedVault::open(&p, "master").unwrap().data.vault_id;
        let backup = f.vault_dir.join("backup.rmvault");
        let folder = Folder { id: Uuid::new_v4(), parent: None, name: "alt".into(), modified_ms: 1, modified_by: None, icon: None, color: None };
        let data = VaultData { vault_id: id, folders: vec![folder], ..VaultData::default() };
        UnlockedVault::create_at_version(&backup, "master", KdfParams::MIN, data, 3).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        assert_eq!(f.svc.tree().unwrap().folders.len(), 0, "nothing restored yet");
        f.svc.vault_format4_upgrade(true).unwrap();
        assert_eq!(format_version(&p), 4);
        f.svc.vault_restore_confirm().unwrap(); // repeated with the same pick
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert_eq!(v.data.folders.len(), 1);
        let actions: Vec<_> = v.data.audit.iter().map(|e| e.action).collect();
        assert_eq!(actions.first(), Some(&rm_vault::audit::AuditAction::FormatUpgraded), "{actions:?}");
        assert_eq!(actions.last(), Some(&rm_vault::audit::AuditAction::Restored), "{actions:?}");
    }

    #[test]
    fn change_password_asks_format4_on_v3_team_file() {
        let mut f = team_v3();
        let p = f.path();
        let before = fs::read(&p).unwrap();
        assert_eq!(f.svc.vault_change_password("master", "neues-passwort").unwrap_err().code, "vault.format4_question");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        f.svc.vault_format4_upgrade(true).unwrap();
        f.svc.vault_change_password("master", "neues-passwort").unwrap();
        assert_eq!(format_version(&p), 4);
        assert!(UnlockedVault::open(&p, "neues-passwort").is_ok());
    }
}
