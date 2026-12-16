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

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The token of an import preview: the file's SHA-256, the vault revision, mode and scope,
/// hashed. Nothing of the vault's content goes into it (it reaches the page).
fn import_token(file_hash: &[u8; 32], revision: u64, mode: ImportMode, scope: Option<Uuid>) -> String {
    let mode = match mode {
        ImportMode::Merge => "merge",
        ImportMode::Sync => "sync",
    };
    let scope = scope.map(|s| s.to_string()).unwrap_or_default();
    let mut input = b"rak-import-1\0".to_vec();
    input.extend_from_slice(file_hash);
    input.extend_from_slice(format!("\0{revision}\0{mode}\0{scope}").as_bytes());
    sha256(&input).iter().map(|x| format!("{x:02x}")).collect()
}

/// [`audit::verify`] of `log` against this PC's chain `mark`, except for a break the user
/// already acknowledged: the file keeps a broken chain for good (it is never repaired), so
/// a break counts as seen when the log holds a `CheckAcknowledged` entry for exactly that
/// break, after it and at or before the mark (which the acknowledgement moved past it), and
/// the history before the break is still the one acknowledged ([`break_acknowledged`]).
/// The chain after such a break is still checked, as is the mark.
fn audit_status(log: &[AuditEntry], mark: Option<&ChainMark>) -> ChainStatus {
    audit_check(log, mark).0
}

/// [`audit_status`] and, for a break, its position in `log`. Breaks are followed by
/// position, each strictly after the one before, so a crafted log (a repeated or falling
/// `seq`, forged acknowledgements) ends after at most `log.len()` rounds.
fn audit_check(log: &[AuditEntry], mark: Option<&ChainMark>) -> (ChainStatus, Option<usize>) {
    let status = audit::verify(log, mark);
    let ChainStatus::Broken { .. } = status else { return (status, None) };
    let Some(mut pos) = audit::first_break(log) else { return (status, None) };
    let broken = |pos: usize| (ChainStatus::Broken { at_seq: log[pos].seq }, Some(pos));
    let Some(m) = mark else { return broken(pos) };
    let acks = Acknowledgements::of(log);
    for _ in 0..log.len() {
        if !break_acknowledged(log, &acks, pos, m.seq) {
            break;
        }
        match status_after(log, pos, m) {
            Ok(status) => return (status, None),
            Err(next) if next > pos => pos = next,
            Err(_) => break,
        }
    }
    broken(pos)
}

/// What an acknowledgement of a break at `pos` records as the history before it: the stored
/// hash (hex) of the entry right before; for the first entry the anchor of a logged prune it
/// links to (the entries before it were pruned, the anchor pins them). `None` otherwise.
fn hash_before(log: &[AuditEntry], pos: usize) -> Option<String> {
    match pos.checked_sub(1) {
        Some(i) => log.get(i).map(|e| audit::hex(&e.hash)),
        None => {
            let first = log.first()?;
            audit::prune_anchors(log)
                .filter(|(seq, hash)| seq.checked_add(1) == Some(first.seq) && *hash == first.prev)
                .last()
                .map(|(_, hash)| audit::hex(&hash))
        }
    }
}

/// The `CheckAcknowledged` entries of a log that acknowledge a break: per `found_seq`, their
/// position, own `seq` and `before_hash`. Read once per check.
struct Acknowledgements(HashMap<u64, Vec<(usize, u64, Option<String>)>>);

impl Acknowledgements {
    fn of(log: &[AuditEntry]) -> Self {
        let mut map: HashMap<u64, Vec<(usize, u64, Option<String>)>> = HashMap::new();
        let value = |e: &AuditEntry, name: &str| e.fields.iter().find(|f| f.field == name).and_then(|f| f.new.clone());
        for (i, e) in log.iter().enumerate() {
            if e.action != AuditAction::CheckAcknowledged || value(e, "found").as_deref() != Some("broken") {
                continue;
            }
            let Some(found) = value(e, "found_seq").and_then(|v| v.parse::<u64>().ok()) else { continue };
            map.entry(found).or_default().push((i, e.seq, value(e, "before_hash")));
        }
        Acknowledgements(map)
    }
}

/// Whether `log` holds a `CheckAcknowledged` entry for the break at position `pos`, after
/// it and at or before `mark_seq`, made while the entries before the break were the ones
/// there now: its `before_hash` is the stored hash of the entry right before the break (the
/// chain up to it was found intact, so that hash covers all of them). For a break at the
/// first entry it is the anchor of a logged prune the break follows (`anchor_seq` is one
/// below it: the entries before were pruned since), or none when the break was the first
/// entry of the log already. A history rewritten before an acknowledged break is reported again.
fn break_acknowledged(log: &[AuditEntry], acks: &Acknowledgements, pos: usize, mark_seq: u64) -> bool {
    let Some(at) = log.get(pos) else { return false };
    let Some(candidates) = acks.0.get(&at.seq) else { return false };
    let before = pos.checked_sub(1).map(|i| audit::hex(&log[i].hash));
    let anchors: Vec<String> = if pos == 0 {
        audit::prune_anchors(log)
            .filter(|(seq, _)| seq.checked_add(1) == Some(at.seq))
            .map(|(_, hash)| audit::hex(&hash))
            .collect()
    } else {
        Vec::new()
    };
    candidates.iter().any(|(i, seq, before_hash)| {
        *i > pos
            && *seq > at.seq
            && *seq <= mark_seq
            && (*before_hash == before || before_hash.as_ref().is_some_and(|h| anchors.contains(h)))
    })
}

/// The chain after the (acknowledged) break at position `pos`: every later entry matches its
/// hash and follows its predecessor (`Err` with the position of the first that does not),
/// and `mark` is among them.
fn status_after(log: &[AuditEntry], pos: usize, mark: &ChainMark) -> Result<ChainStatus, usize> {
    let rest = log.get(pos..).unwrap_or_default();
    for (i, w) in rest.windows(2).enumerate() {
        let (prev, e) = (&w[0], &w[1]);
        if e.hash != audit::entry_hash(e) || prev.seq.checked_add(1) != Some(e.seq) || e.prev != prev.hash {
            return Err(pos.saturating_add(i).saturating_add(1));
        }
    }
    if rest.iter().skip(1).any(|e| e.seq == mark.seq && e.hash == mark.hash) {
        Ok(ChainStatus::Ok)
    } else {
        Ok(ChainStatus::MarkMissing { mark_seq: mark.seq })
    }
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

    /// Where this PC keeps the audit chain mark of the open vault file: [`mark_key`] of the
    /// file's `vault_id` (as last read or written) and its path. Looked up by the path alone
    /// ([`Self::audit_mark`]), so a changed `vault_id` does not lose it.
    fn audit_key(&self) -> Option<String> {
        let (v, path) = (self.vault.as_ref()?, self.mark_path.as_deref()?);
        Some(mark_key(v.base().vault_id, path))
    }

    /// This PC's audit chain mark of the open vault file, by its path under any `vault_id`
    /// (the file's `vault_id` is whatever its last writer put there).
    fn audit_mark(&self) -> Option<ChainMark> {
        self.settings.audit_mark_for_path(self.mark_path.as_deref()?)
    }

    /// Plan 13 (spec 9.4): check the audit log of the file as last read or written against
    /// this PC's chain mark. In order: the mark moves to the newest entry (the settings are
    /// written when it changed) and a warning ends. Otherwise `audit_warning` is set and the
    /// mark stays where it is, until the user acknowledges ([`Self::audit_acknowledge`]).
    /// After every open, take-over and own write.
    fn check_audit(&mut self) {
        let Some(key) = self.audit_key() else { return };
        let Some(v) = self.vault.as_ref() else { return };
        let log = &v.base().audit;
        let status = audit_status(log, self.audit_mark().as_ref());
        let tip = log.last().map(ChainMark::of);
        self.audit_warning = AuditWarningDto::of(status);
        if let (ChainStatus::Ok, Some(tip)) = (status, tip) {
            if self.settings.set_audit_mark(key, tip) {
                let _ = self.settings.save(&self.data_dir);
            }
        }
    }

    /// "Hinweis gesehen" after a failed audit check (the command asked natively first): a
    /// `CheckAcknowledged` entry with the remembered mark and the finding is written, and only
    /// then the mark moves to the new newest entry. Should the save fail, the entry is taken
    /// back and the mark stays. Without a warning: `input.invalid`.
    pub fn audit_acknowledge(&mut self) -> Res<()> {
        self.vault()?;
        let found = self.audit_warning.clone().ok_or_else(CommandError::invalid)?;
        self.audit_key().ok_or_else(CommandError::invalid)?;
        let remembered = self.audit_mark().map(|m| m.seq.to_string());
        let was_unsaved = self.unsaved;
        let mut fields = vec![
            audit::plain("mark_seq", None, remembered),
            audit::plain("found", None, Some(found.kind.clone())),
            audit::plain("found_seq", None, Some(found.seq.to_string())),
        ];
        // A break: pin the history before it ([`break_acknowledged`]), at the very break the
        // warning reports (by position: a crafted log may repeat its `seq`).
        if found.kind == "broken" {
            let log = &self.vault()?.base().audit;
            if let (ChainStatus::Broken { .. }, Some(pos)) = audit_check(log, self.audit_mark().as_ref()) {
                if let Some(h) = hash_before(log, pos) {
                    fields.push(audit::plain("before_hash", None, Some(h)));
                }
            }
        }
        self.vault_mut()?.push_event(PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields,
            note: None,
        });
        if let Err((e, _)) = self.persist(&Picks::new()) {
            if let Some(v) = self.vault.as_mut() {
                v.retract_last_event();
            }
            // The acknowledgement alone is no change to keep (a rollback's state still is).
            if !self.rolled_back {
                self.unsaved = was_unsaved;
            }
            return Err(e);
        }
        let key = self.audit_key().ok_or_else(CommandError::invalid)?;
        if let Some(tip) = self.vault()?.base().audit.last().map(ChainMark::of) {
            self.settings.set_audit_mark(key, tip);
            let _ = self.settings.save(&self.data_dir);
        }
        self.check_audit();
        Ok(())
    }

    // ----- audit log: list and retention (plan 13, task 5) ----------------------------------

    /// The entries of the log as last read or written that pass `filter`, newest first.
    pub fn audit_list(&self, filter: &AuditFilter) -> Res<Vec<AuditEntryDto>> {
        Ok(audit_cmd::list(&self.vault()?.base().audit, filter))
    }

    /// The session tree as XML, or the subtree of folder `folder_id` (no secrets; plan 13).
    pub fn sessions_export_xml(&self, folder_id: Option<&str>) -> Res<String> {
        let root = folder_id.map(parse_id).transpose()?;
        let data = &self.vault()?.data;
        if root.is_some_and(|r| !data.folders.iter().any(|f| f.id == r)) {
            return Err(CommandError::invalid());
        }
        Ok(crate::sessions_xml::emit(data, root))
    }

    // ----- XML import (plan 13, task 11) ----------------------------------------------------

    /// Plans importing the file `bytes` (read from `path`, a path the core's own dialog
    /// chose) in `mode`; `scope_folder_id`: the folder a folder export was made of. Nothing
    /// changes. Without errors the preview carries the token `sessions_import_apply` takes.
    pub fn sessions_import_preview(
        &mut self,
        path: &Path,
        bytes: &[u8],
        mode: ImportMode,
        scope_folder_id: Option<&str>,
    ) -> Res<ImportPreviewDto> {
        let scope = scope_folder_id.map(parse_id).transpose()?;
        self.import_pending = None;
        let v = self.vault()?;
        if scope.is_some_and(|s| !v.data.folders.iter().any(|f| f.id == s)) {
            return Err(CommandError::invalid());
        }
        let mut preview = crate::import::plan(&v.data, bytes, mode, scope, now_ms()).preview;
        if preview.errors.is_empty() {
            let file_hash = sha256(bytes);
            preview.token = import_token(&file_hash, v.floor().revision, mode, scope);
            let pending = ImportPending {
                token: preview.token.clone(),
                path: path.to_path_buf(),
                file_hash,
                mode,
                scope,
                seen: v.data.clone(),
                preview: preview.clone(),
            };
            self.import_pending = Some(Box::new(pending));
        }
        Ok(preview)
    }

    /// The file the preview with `token` read; `import.stale` for any other token.
    pub fn import_pending_path(&self, token: &str) -> Res<PathBuf> {
        self.vault()?;
        match &self.import_pending {
            Some(p) if !token.is_empty() && p.token == token => Ok(p.path.clone()),
            _ => Err(CommandError::new("import.stale")),
        }
    }

    /// The preview with `token`, planned again from the file `bytes` (read again) and the
    /// vault now: `import.stale` unless file, vault revision and state, mode, scope and the
    /// outcome are exactly what the preview showed.
    fn import_replan(&self, token: &str, bytes: &[u8]) -> Res<crate::import::Plan> {
        let stale = || CommandError::new("import.stale");
        let v = self.vault()?;
        let p = self.import_pending.as_deref().filter(|p| !token.is_empty() && p.token == token).ok_or_else(stale)?;
        let file_hash = sha256(bytes);
        if file_hash != p.file_hash
            || import_token(&file_hash, v.floor().revision, p.mode, p.scope) != p.token
            || v.data != p.seen
        {
            return Err(stale());
        }
        let mut plan = crate::import::plan(&v.data, bytes, p.mode, p.scope, now_ms());
        plan.preview.token.clone_from(&p.token);
        if plan.data.is_none() || plan.preview != p.preview {
            return Err(stale());
        }
        Ok(plan)
    }

    /// What applying the preview `token` deletes or removes (names), for the native
    /// question; checked like the apply.
    pub fn sessions_import_confirmation(&self, token: &str, bytes: &[u8]) -> Res<crate::import::Confirmation> {
        Ok(self.import_replan(token, bytes)?.confirmation())
    }

    /// Applies the preview `token` to the file `bytes` (read again): the in-memory state
    /// becomes the planned one and is saved like any change (merge, conflicts, format-4
    /// question). Every entry of this write is noted "import", plus an `Imported` summary.
    /// Deleting records or removing stored passwords and keys needs `confirmed` to name
    /// exactly them (the command asked natively). Unsaved own changes or queued vault events
    /// are `import.unsaved`: nothing is applied, so the note "import" can only ever go to
    /// the records the import changes (later hand edits get none). No
    /// target is confirmed (spec 10.6): a changed or new target with a stored secret asks on
    /// connect. A failed save that keeps no change undoes all of it, summary and note
    /// included; a change that waits (question, conflict, busy) keeps them for its save.
    pub fn sessions_import_apply(&mut self, token: &str, bytes: &[u8], confirmed: &crate::import::Confirmation) -> Res<ImportResultDto> {
        let plan = self.import_replan(token, bytes)?;
        let needed = plan.confirmation();
        if !needed.is_empty() && needed != *confirmed {
            return Err(CommandError::invalid());
        }
        let v = self.vault()?;
        if self.unsaved || v.has_own_change() || v.has_pending_events() {
            return Err(CommandError::new("import.unsaved"));
        }
        let preview = &plan.preview;
        let result = ImportResultDto {
            created: preview.created,
            changed: preview.changed,
            deleted: u32::try_from(preview.deleted.len()).unwrap_or(u32::MAX),
        };
        let Some(data) = plan.data else { return Err(CommandError::new("import.stale")) };
        // A file that changes nothing (the vault's own export, read in again) writes
        // nothing: no file write, no `Imported` entry in the log.
        if data == self.vault()?.data {
            self.import_pending = None;
            return Ok(result);
        }
        let count = |n: u32| Some(n.to_string());
        let before = self.snapshot()?;
        let team = self.team_id()?;
        self.import_pending = None;
        let v = self.vault_mut()?;
        v.data = data;
        v.set_change_note(Some("import".into()), plan.touched.clone());
        v.push_event(PendingEntry {
            action: AuditAction::Imported,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("created", None, count(result.created)),
                audit::plain("changed", None, count(result.changed)),
                audit::plain("deleted", None, count(result.deleted)),
            ],
            note: Some("import".into()),
        });
        let saved = self.persist(&Picks::new());
        let kept = saved.as_ref().err().is_none_or(|(_, kept)| *kept);
        if !kept {
            if let Some(v) = self.vault.as_mut() {
                v.data = before;
                v.retract_last_event();
                v.set_change_note(None, Default::default());
            }
        } else if let Some(vault_id) = team {
            // A new target: the Telnet warning comes again, as after an editor save.
            for id in plan.retargeted {
                if self.vault.as_ref().is_some_and(|v| v.data.sessions.iter().any(|s| s.id == id)) {
                    let _ = self.set_personal(vault_id, id, |p| p.insecure_ack = None);
                }
            }
        }
        saved.map_err(|(e, _)| e)?;
        Ok(result)
    }

    /// The distinct writers in the log, for the filter.
    pub fn audit_who(&self) -> Res<Vec<String>> {
        Ok(audit_cmd::who(&self.vault()?.base().audit))
    }

    /// The retention in force (the defaults when the vault has none).
    pub fn audit_policy_get(&self) -> Res<AuditPolicyDto> {
        Ok(audit_cmd::policy_dto(&self.vault()?.data.audit_policy.clone().unwrap_or_default()))
    }

    /// Checks a new retention: below the minimums is `input.invalid`. `Some(n)`: it lowers
    /// a limit and `n` entries would go now (the command asks natively first); `None`: it
    /// keeps or raises both limits.
    pub fn audit_policy_plan(&self, max_age_days: u32, max_entries: u32) -> Res<Option<usize>> {
        audit_cmd::check_policy(max_age_days, max_entries)?;
        let v = self.vault()?;
        let current = v.data.audit_policy.clone().unwrap_or_default();
        if max_age_days >= current.max_age_days && max_entries >= current.max_entries {
            return Ok(None);
        }
        let new = AuditPolicy { max_age_days, max_entries, ..current };
        Ok(Some(audit_cmd::would_go(&v.base().audit, &new, &writer_name(), now_ms())))
    }

    /// Sets the retention and saves (like any change, so the format-4 question applies). The
    /// `PolicyChanged` entry is made at write time from what the merge kept
    /// ([`audit::own_changes`]); the log is pruned in the same write. The caller asked first
    /// when [`Self::audit_policy_plan`] said so.
    pub fn audit_policy_set(&mut self, max_age_days: u32, max_entries: u32) -> Res<()> {
        audit_cmd::check_policy(max_age_days, max_entries)?;
        let before = self.snapshot()?;
        let v = self.vault_mut()?;
        let current = v.data.audit_policy.clone().unwrap_or_default();
        if (current.max_age_days, current.max_entries) == (max_age_days, max_entries) {
            return Ok(());
        }
        v.data.audit_policy = Some(AuditPolicy { max_age_days, max_entries, modified_ms: now_ms(), modified_by: None });
        self.commit(before)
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

    /// The folders this user collapsed in the tree (per team vault, this PC only).
    pub fn tree_collapsed(&self) -> Res<Vec<String>> {
        let Some(id) = self.team_id()? else { return Ok(Vec::new()) };
        Ok(self.settings.tree_collapsed.get(&id.to_string()).cloned().unwrap_or_default())
    }

    /// Remember the collapsed folders; ids that are no folder of the vault (nor the favorites
    /// group) are dropped. Without `vault_id` nothing is kept.
    pub fn tree_set_collapsed(&mut self, ids: Vec<String>) -> Res<()> {
        let Some(vault_id) = self.team_id()? else { return Ok(()) };
        let folders = &self.vault()?.data.folders;
        let mut kept: Vec<String> = Vec::new();
        for id in ids {
            let known = id == FAVORITES_GROUP || Uuid::parse_str(&id).is_ok_and(|u| folders.iter().any(|f| f.id == u));
            if known && !kept.contains(&id) {
                kept.push(id);
            }
        }
        let key = vault_id.to_string();
        if kept.is_empty() {
            self.settings.tree_collapsed.remove(&key);
        } else {
            self.settings.tree_collapsed.insert(key, kept);
        }
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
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

    // ----- vault lifecycle -------------------------------------------------------------

    pub fn vault_status(&self) -> VaultStatus {
        match &self.vault {
            Some(v) => VaultStatus {
                unlocked: true,
                path: Some(v.path().to_string_lossy().into_owned()),
                name: v.path().file_stem().map(|s| s.to_string_lossy().into_owned()),
                recovery: self.recovery_path(),
                unsaved: self.unsaved,
                audit_warning: self.audit_warning.clone(),
                settings_reset: self.settings.settings_reset.clone(),
            },
            None => VaultStatus {
                unlocked: false,
                path: None,
                name: None,
                recovery: self.recovery_path(),
                unsaved: false,
                audit_warning: None,
                settings_reset: self.settings.settings_reset.clone(),
            },
        }
    }

    /// The user saw that the settings could not be read and their protection was reset
    /// ([`Settings::settings_reset`]): vaults open again, each one this PC has no mark for as
    /// a first contact. Kept in the settings, if they can be written.
    pub fn settings_reset_acknowledge(&mut self) {
        if self.settings.settings_reset.take().is_some() {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    pub fn vault_create(&mut self, path: &Path, password: &str) -> Res<VaultStatus> {
        self.vault_lock();
        // A team vault from the start: nobody with an older RAK has used it yet.
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        let v = UnlockedVault::create_with(path, password, self.kdf(), data)?;
        let _ = lockfile::write(v.path(), lock_host());
        self.install(v);
        self.failed_attempts = 0;
        // A new file: the marks of whatever lay at this path before do not apply to it, nor
        // what this PC confirmed there.
        let canonical = canonical_path(path);
        self.settings.forget_marks_of_path(&canonical);
        self.settings.forget_legacy_baseline(&canonical);
        self.mark_path = Some(canonical);
        self.raise_mark();
        self.adopt_bindings();
        self.check_audit();
        self.remember(path);
        Ok(self.vault_status())
    }

    /// Open the vault file at `path`. Is it below this PC's high-water mark for that file,
    /// `vault.rolled_back` (`file`, `mark`, `otherKey`) is told from its header before the
    /// password is tried; see [`Self::vault_open_accept_older`]. Without a mark (first
    /// contact) nothing is checked and the mark is created.
    pub fn vault_open(&mut self, path: &Path, password: &str) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, password, None)
    }

    /// The user chose to take over a file below the mark (`vault.rolled_back` with
    /// `otherKey: false`) at revision `expected_revision`, the `file` they confirmed: it is
    /// opened and at once written back above the mark (current key, revision mark + 1), so
    /// the other PCs take it as the newest state. A file below the mark at another revision
    /// (put there since) or with another key (an earlier master password) is refused with
    /// `vault.rolled_back` and its values now. Should the write-back fail, the vault is not
    /// left open.
    pub fn vault_open_accept_older(&mut self, path: &Path, password: &str, expected_revision: u64) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, password, Some(expected_revision))
    }

    /// [`Self::vault_open`] (`accept_revision`: [`Self::vault_open_accept_older`]) with the
    /// service behind `svc`: the back-off delay and the key derivation run without its lock
    /// (see [`unlock_outside`]). The current vault is locked first. Attempts must not overlap
    /// (the caller serialises them), so each one waits the back-off of the failures before it.
    pub fn open_outside<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        password: &str,
        accept_revision: Option<u64>,
    ) -> Res<OpenResult> {
        // Resolved without the lock: on a share this may take a moment.
        let canonical = canonical_path(path);
        unlock_outside(
            svc,
            |s| s.open_begin(&canonical),
            |plan| {
                std::thread::sleep(plan.delay);
                UnlockedVault::open_above(path, password, plan.mark, accept_revision)
            },
            |s, plan, opened| s.open_finish(path, &canonical, accept_revision, plan, opened),
        )
    }

    fn open_begin(&mut self, canonical: &str) -> Res<OpenPlan> {
        self.vault_lock();
        // Without its marks and confirmed targets this PC would take the file and its targets
        // as they are, without a word: the user acknowledges that first.
        if self.settings.settings_reset.is_some() {
            return Err(CommandError::new("vault.settings_reset_unconfirmed"));
        }
        Ok(OpenPlan { mark: self.settings.mark_for_path(canonical), delay: backoff(self.failed_attempts), epoch: self.epoch })
    }

    /// Install the vault opened without the lock, if the service still holds no vault and the
    /// file's mark is still the one it was checked against. A wrong password counts in any
    /// case.
    fn open_finish(
        &mut self,
        path: &Path,
        canonical: &str,
        accept_revision: Option<u64>,
        plan: OpenPlan,
        opened: Result<UnlockedVault, VaultError>,
    ) -> Unlocked<OpenResult> {
        let v = match opened {
            // Told from the header: no password was tried.
            Err(VaultError::RolledBack { .. }) | Ok(_) if self.epoch != plan.epoch => {
                // Another vault was opened or created meanwhile: it stays.
                return Unlocked::Done(Err(CommandError::new("vault.changed_meanwhile")));
            }
            // The mark was raised or forgotten meanwhile: the file is checked against it again.
            Err(VaultError::RolledBack { .. }) | Ok(_) if self.settings.mark_for_path(canonical) != plan.mark => {
                return Unlocked::Again;
            }
            Err(e @ VaultError::RolledBack { .. }) => return Unlocked::Done(Err(e.into())),
            Err(e) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                return Unlocked::Done(Err(e.into()));
            }
            Ok(v) => v,
        };
        self.failed_attempts = 0;
        self.mark_path = Some(canonical.to_string());
        let lock_holder = lock_notice(path, rm_vault::now_ms(), crate::platform::process_alive);
        let _ = lockfile::write(path, lock_host());
        self.install(v);
        self.raise_mark();
        self.adopt_bindings();
        self.check_audit();
        if self.settings.pending_recovery.as_deref() == Some(path) {
            self.settings.pending_recovery = None;
        }
        self.remember(path);
        let opened = OpenResult { status: self.vault_status(), lock_holder };
        if accept_revision.is_none() {
            return Unlocked::Done(Ok(opened));
        }
        if let Err((e, _)) = self.write_with(|v| v.write_back()) {
            self.unsaved = false; // the file's own state: nothing to keep in a recovery copy
            self.vault_lock();
            return Unlocked::Done(Err(e));
        }
        Unlocked::Done(Ok(OpenResult { status: self.vault_status(), ..opened }))
    }

    /// What a reload, reopen or password change of the open vault derives its key against.
    fn key_plan(&self) -> Res<KeyPlan> {
        let v = self.vault()?;
        Ok(KeyPlan { path: v.path().to_path_buf(), floor: v.floor(), key: v.key_fingerprint(), epoch: self.epoch })
    }

    /// After a derivation without the lock for `plan`: `Some` to stop with, when the vault it
    /// began with was locked (`vault.locked`) or replaced (`vault.changed_meanwhile`) meanwhile.
    fn key_plan_gone(&self, plan: &KeyPlan) -> Option<CommandError> {
        match &self.vault {
            _ if self.epoch == plan.epoch => None,
            None => Some(CommandError::locked()),
            Some(_) => Some(CommandError::new("vault.changed_meanwhile")),
        }
    }

    fn recovery_path(&self) -> Option<String> {
        self.settings.pending_recovery.as_ref().filter(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
    }

    fn recovery_dir(&self) -> PathBuf {
        self.data_dir.join("recovery")
    }

    /// The user saw the recovery notice and does not want it any more (the copy stays).
    pub fn recovery_dismiss(&mut self) {
        if self.settings.pending_recovery.take().is_some() {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// A free name `<stem>-<secs>[-n].rmvault` in `dir`.
    fn recovery_name(dir: &Path, stem: &str) -> PathBuf {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        (0u32..)
            .map(|n| if n == 0 { format!("{stem}-{secs}.rmvault") } else { format!("{stem}-{secs}-{n}.rmvault") })
            .map(|name| dir.join(name))
            .find(|p| !p.exists())
            .expect("one of 2^32 numbered names is unused")
    }

    /// Whether a save converted the vault file to format 4 since the last call.
    pub fn take_format_raised(&mut self) -> bool {
        std::mem::take(&mut self.format_raised)
    }

    /// Forget the decrypted vault (the data key is wiped on drop). Changes that could not
    /// be saved are kept first in `<data dir>/recovery/<name>-<time>.rmvault`, encrypted
    /// like the vault itself, instead of being lost silently.
    pub fn vault_lock(&mut self) {
        self.rolled_back = false;
        self.upgrade_declined = false;
        self.upgrade_pending = false;
        self.format4_pending = false;
        self.format4_accepted = false;
        self.format_raised = false;
        self.audit_warning = None;
        self.conflicts.clear();
        self.restored.clear();
        self.mark_path = None;
        self.picked_backup = None;
        self.bound_scope = None;
        self.import_pending = None;
        if let Some(v) = self.vault.take() {
            self.epoch = self.epoch.wrapping_add(1);
            if std::mem::take(&mut self.unsaved) {
                let stem = v.path().file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                // The data folder first; if that fails, next to the vault itself.
                let dirs = [self.recovery_dir(), v.path().parent().map(Path::to_path_buf).unwrap_or_default()];
                let saved = dirs.iter().find_map(|dir| {
                    let dest = Self::recovery_name(dir, &format!("{stem}-recovery"));
                    (std::fs::create_dir_all(dir).is_ok() && v.save_as_copy(&dest).is_ok()).then_some(dest)
                });
                if let Some(dest) = saved {
                    self.settings.pending_recovery = Some(dest);
                    let _ = self.settings.save(&self.data_dir);
                }
            }
            lockfile::remove(v.path(), lock_host());
        }
    }

    pub fn vault_change_password(&mut self, old: &str, new: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::change_password_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), old, new)
    }

    /// [`Self::vault_change_password`] with the service behind `svc`: checking the old
    /// password, calibrating and deriving the new key, and re-encrypting the recovery copies
    /// run without its lock (see [`unlock_outside`]).
    pub fn change_password_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, old: &str, new: &str) -> Res<()> {
        let rekey = unlock_outside(
            svc,
            |s| s.change_password_begin(),
            |(plan, kdf, _)| -> Result<(NewKey, KdfParams), VaultError> {
                // The old password is checked against the file; one below the mark is not even tried.
                UnlockedVault::open_above(&plan.path, old, Some(plan.floor), None)?;
                let kdf = kdf.unwrap_or_else(|| KdfParams::calibrate(Duration::from_millis(1000)));
                Ok((NewKey::derive(new, kdf)?, kdf))
            },
            |s, (plan, _, copies), derived| s.change_password_finish(plan, copies, derived),
        )?;
        for c in rekey.copies {
            if UnlockedVault::rekey_file(&c, old, new, rekey.kdf).is_err() {
                // Better lose the copy than keep the old password working.
                let _ = std::fs::remove_file(&c);
            }
        }
        Ok(())
    }

    fn change_password_begin(&mut self) -> Res<(KeyPlan, Option<KdfParams>, Vec<PathBuf>)> {
        self.format4_first()?;
        let plan = self.key_plan()?;
        // Recovery copies of this vault use its current key: after the change the old
        // password must open none of them either.
        let copies: Vec<PathBuf> = std::fs::read_dir(self.recovery_dir())
            .map(|d| d.flatten().map(|e| e.path()).filter(|p| self.vault().is_ok_and(|v| v.shares_key_with(p))).collect())
            .unwrap_or_default();
        Ok((plan, self.kdf_override, copies))
    }

    fn change_password_finish(
        &mut self,
        plan: KeyPlan,
        copies: Vec<PathBuf>,
        derived: Result<(NewKey, KdfParams), VaultError>,
    ) -> Unlocked<Rekey> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        // A colleague's new password was taken over meanwhile: the old one is checked again.
        if self.vault.as_ref().map(UnlockedVault::key_fingerprint) != Some(plan.key) {
            return Unlocked::Again;
        }
        let (key, kdf) = match derived {
            Ok(k) => k,
            Err(e) => return Unlocked::Done(Err(self.vault_error(e))),
        };
        let Some(v) = self.vault.as_mut() else { return Unlocked::Done(Err(CommandError::locked())) };
        let version_before = v.file_version();
        let changed = v.change_password_to(key);
        // Rewriting the file makes it format 4 (also with `vault.backup_not_rotated`).
        self.format_raised |= format_was_raised(version_before, v.file_version());
        // Also after `vault.backup_not_rotated`: the file uses the new key already.
        self.raise_mark();
        if let Err(e) = changed {
            return Unlocked::Done(Err(self.vault_error(e)));
        }
        self.check_audit();
        Unlocked::Done(Ok(Rekey { copies, kdf }))
    }

    pub fn vault_export(&self, dest: &Path) -> Res<()> {
        self.vault()?.export_backup(dest).map_err(Into::into)
    }

    pub fn vault_save_as_copy(&self, dest: &Path) -> Res<()> {
        self.vault()?.save_as_copy(dest).map_err(Into::into)
    }

    /// Discard unsaved changes and re-read the file (after a conflict). A file below the mark
    /// is not taken: `vault.rolled_back`, the state in memory stays.
    pub fn vault_reload(&mut self, password: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::reload_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), password)
    }

    /// [`Self::vault_reload`] with the service behind `svc`: the file is opened without its
    /// lock (see [`unlock_outside`]). A save or a state taken over meanwhile reads it again.
    pub fn reload_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, password: &str) -> Res<()> {
        unlock_outside(
            svc,
            |s| s.key_plan(),
            |plan| UnlockedVault::open_above(&plan.path, password, Some(plan.floor), None),
            |s, plan, fresh| s.reload_finish(plan, fresh),
        )
    }

    fn reload_finish(&mut self, plan: KeyPlan, fresh: Result<UnlockedVault, VaultError>) -> Unlocked<()> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        if self.vault.as_ref().map(UnlockedVault::floor) != Some(plan.floor) {
            return Unlocked::Again;
        }
        let fresh = match fresh {
            Ok(fresh) => fresh,
            Err(e) => return Unlocked::Done(Err(self.vault_error(e))),
        };
        self.install(fresh);
        self.unsaved = false;
        self.rolled_back = false;
        self.upgrade_pending = false;
        // The queued events went with the old state: a FormatUpgraded entry is asked for again.
        self.format4_pending = false;
        self.format4_accepted = false;
        self.conflicts.clear();
        self.follow_binding_scope();
        self.raise_mark();
        self.check_audit();
        Unlocked::Done(Ok(()))
    }

    /// "Meinen Stand zurückschreiben" after `vault.rolled_back`: the state in memory is
    /// written above the mark with the current key (revision mark + 1), not merged with the
    /// older file. Is the file no longer older (a colleague wrote back first), it is a normal
    /// save that merges with theirs.
    pub fn vault_write_back(&mut self) -> Res<()> {
        self.format4_first()?;
        self.write_with(|v| v.write_back()).map_err(|(e, _)| e)
    }

    /// "Aus Sicherung wiederherstellen", step 1: open the backup file at `backup` with its own
    /// `password` and keep its content until [`Self::vault_restore_confirm`]; nothing changes
    /// yet. Returns what the user confirms: revision, time, last writer, number of sessions.
    /// A backup of another vault (another `vault_id`) is `vault.backup_foreign`; one without
    /// `vault_id` (before the team upgrade) is taken. A previous pick is dropped first, also
    /// when this one fails.
    pub fn vault_restore_pick(&mut self, backup: &Path, password: &str) -> Res<BackupInfo> {
        self.picked_backup = None;
        let own_id = self.team_id()?;
        let mut b = UnlockedVault::open(backup, password)?;
        if b.data.vault_id.is_some_and(|id| Some(id) != own_id) {
            return Err(CommandError::new("vault.backup_foreign"));
        }
        let content = std::mem::take(&mut b.data);
        let mtime_ms = std::fs::metadata(backup)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_millis()).ok());
        let info = BackupInfo {
            revision: b.floor().revision,
            saved_at_ms: content.last_writer.as_ref().map(|w| w.at_ms).or(mtime_ms),
            by: content.last_writer.as_ref().map(|w| w.who.clone()),
            sessions: content.sessions.len(),
        };
        self.picked_backup = Some((content, info.revision));
        Ok(info)
    }

    /// The user does not restore the picked backup: its content is dropped (and wiped).
    pub fn vault_restore_cancel(&mut self) {
        self.picked_backup = None;
    }

    /// "Aus Sicherung wiederherstellen", step 2, after the user confirmed what
    /// [`Self::vault_restore_pick`] showed: its content replaces sessions, folders,
    /// credentials and known hosts; the vault keeps its `vault_id` and key. Written under the
    /// write lock with the current key and revision max(mark, file) + 1, so neither an old
    /// revision nor an old password reaches the share and every PC takes it as the newest
    /// state. Without a pick: `input.invalid`.
    pub fn vault_restore_confirm(&mut self) -> Res<()> {
        let own_id = self.team_id()?;
        if self.picked_backup.is_none() {
            return Err(CommandError::invalid());
        }
        // The pick stays: the restore is repeated once the question is answered.
        self.format4_first()?;
        let (content, revision) = self.picked_backup.take().ok_or_else(CommandError::invalid)?;
        if content.vault_id.is_some_and(|id| Some(id) != own_id) {
            return Err(CommandError::new("vault.backup_foreign"));
        }
        let before = self.snapshot()?;
        self.vault_mut()?.replace_content(content, revision);
        self.write_with(|v| v.write_back()).map_err(|(e, kept)| {
            if let (false, Some(v)) = (kept, self.vault.as_mut()) {
                v.data = before;
                // Nothing was restored: the queued `Restored` event goes too.
                v.retract_last_event();
            }
            e
        })
    }

    /// This PC forgets every high-water mark of the vault file at `path` (under any
    /// `vault_id`): the next open is a first contact again, the password is tried and a new
    /// mark is made. The way back when the file there was replaced on purpose by one with
    /// another key (e.g. restored from a NAS backup older than the last password change).
    pub fn vault_forget_mark(&mut self, path: &Path) -> Res<()> {
        let canonical = canonical_path(path);
        if self.mark_path.as_deref() == Some(canonical.as_str()) {
            // The open vault would raise it again at once.
            return Err(CommandError::invalid());
        }
        self.settings.forget_marks_of_path(&canonical);
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
    }

    /// The open vault's file and the files beside it that belong to it: its `.bak`, the
    /// advisory `.lock` and the write lock. An export must never be written over any of them.
    pub fn vault_files(&self) -> Vec<PathBuf> {
        let Some(v) = self.vault.as_ref() else { return Vec::new() };
        let path = v.path();
        vec![
            path.to_path_buf(),
            rm_vault::store::bak_path(path),
            lockfile::lock_path(path),
            rm_vault::writelock::writing_path(path),
        ]
    }

    /// The open vault's path, for renewing its lock file; also with an unsaved change.
    pub fn lock_target(&self) -> Option<PathBuf> {
        self.vault.as_ref().map(|v| v.path().to_path_buf())
    }

    /// Where the background poll looks: the vault file and the stamp it was last read at.
    /// `None` while locked or while an own change is not saved yet (nothing is taken over),
    /// except after a rollback: then the poll keeps looking until the file is repaired.
    pub fn watch_target(&self) -> Option<(PathBuf, Option<FileStamp>)> {
        let v = self.vault.as_ref().filter(|_| !self.unsaved || self.rolled_back)?;
        Some((v.path().to_path_buf(), v.stamp()))
    }

    /// Take over the file's state read by the poll (`bytes` at `stamp`, no lock held while
    /// reading). Checks again that the vault is unlocked and has no unsaved change, as
    /// either may have changed since [`Self::watch_target`]. A damaged or unreadable file
    /// keeps the old state, quietly: it is probably being written right now. A file below
    /// the mark is not taken over; the newer state in memory then counts as unsaved until
    /// the file is back at or above the mark ([`Self::after_rollback`]).
    pub fn apply_refresh(&mut self, bytes: &[u8], stamp: FileStamp) -> Res<RefreshOutcome> {
        if self.unsaved && !self.rolled_back {
            return Ok(RefreshOutcome::Unchanged);
        }
        let waiting = self.rolled_back;
        let Some(v) = self.vault.as_mut() else { return Ok(RefreshOutcome::Unchanged) };
        // A repair (write-back, restore) is always above the mark. Another state at exactly
        // the mark's revision was saved onto the older file by a PC that never saw the
        // newest one: taking it over would drop this PC's newer state. It waits for the user.
        if waiting
            && rm_vault::peek(bytes).is_ok_and(|file| file.revision == v.floor().revision)
            && !v.is_last_read(bytes)
        {
            return Ok(RefreshOutcome::Unchanged);
        }
        Ok(match v.refresh_from(bytes, stamp) {
            // After a rollback this happens only without an own change (data == base).
            Ok(Refreshed::Updated { by }) => {
                self.unsaved = false;
                self.rolled_back = false;
                self.follow_binding_scope();
                self.raise_mark();
                self.check_audit();
                RefreshOutcome::Updated { by: by.map(|w| w.who) }
            }
            Ok(Refreshed::Unchanged) if waiting => self.after_rollback(bytes),
            Err(VaultError::PasswordChanged) => RefreshOutcome::PasswordChanged,
            Err(VaultError::RolledBack { file, mark, .. }) => {
                self.unsaved = true;
                self.rolled_back = true;
                RefreshOutcome::RolledBack { file, mark }
            }
            Ok(Refreshed::Unchanged) | Err(_) => RefreshOutcome::Unchanged,
        })
    }

    /// The poll read `bytes` while this PC waits after a rollback, and nothing was taken
    /// over. Still below the mark (or read while it was being replaced): the wait goes on.
    /// Otherwise the file holds exactly this PC's last state (the wait ends), or this PC
    /// changed something meanwhile: that change is saved onto the file, merged like any
    /// save (it runs under the service lock, once per repair). A conflict waits for the
    /// user as after a failed save; a file put back again, or busy, waits for the next poll.
    fn after_rollback(&mut self, bytes: &[u8]) -> RefreshOutcome {
        let Some(v) = self.vault.as_ref() else { return RefreshOutcome::Unchanged };
        if rm_vault::peek(bytes).map_or(true, |file| v.floor().refuses(&file)) {
            return RefreshOutcome::Unchanged;
        }
        if !v.has_own_change() {
            self.unsaved = false;
            self.rolled_back = false;
            self.raise_mark();
            return RefreshOutcome::Updated { by: None };
        }
        match self.vault_save() {
            Ok(()) => RefreshOutcome::Updated { by: None },
            Err(e) if Self::needs_the_user(&e.code) => {
                self.rolled_back = false;
                RefreshOutcome::SaveProblem { code: e.code }
            }
            Err(_) => RefreshOutcome::Unchanged,
        }
    }

    /// After a repaired rollback, a save error the user has to decide (a conflict, also the
    /// 1.1 one of a vault that stayed personal after "Nein" to the team upgrade: every later
    /// poll would only run into it again; the team-upgrade question) ends the wait; any other
    /// (busy, put back again, a share error) is tried again at the next poll.
    fn needs_the_user(code: &str) -> bool {
        matches!(
            code,
            "vault.merge_conflict" | "vault.conflict" | "vault.upgrade_question" | "vault.format4_question" | "vault.format5_question"
        )
    }

    /// A colleague changed the master password (`vault.password_changed`): continue with
    /// the new one. An unsaved change is merged onto the file's state and saved; should
    /// that conflict, `vault.merge_conflict` lists the records (`vault_conflicts`). A file
    /// below the mark is refused before the password is tried (`vault.rolled_back`).
    pub fn vault_reopen(&mut self, password: &str) -> Res<()> {
        let cell = RefCell::new(self);
        Self::reopen_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), password)
    }

    /// [`Self::vault_reopen`] with the service behind `svc`: the file is opened with the new
    /// password without its lock (see [`unlock_outside`]).
    pub fn reopen_outside<G: DerefMut<Target = VaultService>>(svc: impl Fn() -> G, password: &str) -> Res<()> {
        unlock_outside(
            svc,
            |s| s.key_plan(),
            |plan| open_for_reopen(&plan.path, password, plan.floor),
            |s, plan, fresh| s.reopen_finish(plan, fresh),
        )
    }

    fn reopen_finish(&mut self, plan: KeyPlan, fresh: Result<UnlockedVault, VaultError>) -> Unlocked<()> {
        if let Some(e) = self.key_plan_gone(&plan) {
            return Unlocked::Done(Err(e));
        }
        let Some(v) = self.vault.as_mut() else { return Unlocked::Done(Err(CommandError::locked())) };
        if v.floor() != plan.floor {
            return Unlocked::Again;
        }
        let id_before = v.data.vault_id;
        let reopened = fresh.and_then(|fresh| v.reopen_with(fresh));
        v.set_writer(writer_name());
        self.follow_vault_id(id_before);
        if reopened.is_ok() {
            self.follow_binding_scope();
            self.check_audit();
        }
        // The file was checked against the mark (also when the merge conflicts).
        self.raise_mark();
        Unlocked::Done(match reopened {
            Ok(()) if self.unsaved => self.vault_save(),
            Ok(()) => Ok(()),
            Err(VaultError::MergeConflict(c)) => {
                self.conflicts = c;
                self.unsaved = true;
                Err(CommandError::new("vault.merge_conflict"))
            }
            Err(e) => Err(self.vault_error(e)),
        })
    }

    // ----- tree --------------------------------------------------------------------------

    pub fn tree(&self) -> Res<TreeDto> {
        let d = &self.vault()?.data;
        Ok(TreeDto {
            folders: d
                .folders
                .iter()
                .map(|f| FolderDto {
                    id: f.id.to_string(),
                    parent_id: f.parent.map(|p| p.to_string()),
                    name: f.name.clone(),
                    icon: f.icon.clone(),
                    color: f.color.clone(),
                })
                .collect(),
            sessions: d.sessions.iter().map(|s| summary(s, self.personal_of(s))).collect(),
        })
    }

    fn session(&self, id: &str) -> Res<&Session> {
        let id = parse_id(id)?;
        self.vault()?.data.sessions.iter().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)
    }

    fn folder_exists(&self, id: Uuid) -> Res<bool> {
        Ok(self.vault()?.data.folders.iter().any(|f| f.id == id))
    }

    pub fn session_get(&self, id: &str) -> Res<SessionDetail> {
        let s = self.session(id)?;
        let (has_password, has_private_key, has_passphrase) = match &s.auth {
            Auth::Password { password } => (!password.is_empty(), false, false),
            Auth::Key { private_key, passphrase } => (false, !private_key.is_empty(), non_empty(passphrase)),
            _ => (false, false, false),
        };
        let personal = self.personal_of(s);
        Ok(SessionDetail {
            summary: summary(s, personal),
            notes: s.notes.clone(),
            options: s.options.clone().into(),
            has_password,
            has_private_key,
            has_passphrase,
            modified_ms: s.modified_ms,
            modified_by: s.modified_by.clone(),
            personal: personal_view(s, personal),
        })
    }

    pub fn session_save(&mut self, input: SessionInput) -> Res<String> {
        self.vault()?;
        let id = opt_id(&input.id)?;
        let folder = opt_id(&input.folder_id)?;
        let key_capable = matches!(input.protocol, Protocol::Ssh | Protocol::Sftp);
        // Host and user name as the core stores them, whatever the editor trimmed already.
        let host = clean_name(&input.host);
        let username = input.username.as_deref().map(clean_name).filter(|u| !u.is_empty());
        // A name of invisible characters only is no name: export and import clean it to nothing.
        let valid = !clean_name(&input.name).is_empty()
            // a Hyper-V session names its VM by id (`Get-VM | Select-Object Name, Id`)
            && (input.protocol != Protocol::HyperV || input.options.hyperv_vm.as_deref().is_some_and(valid_vm_id))
            // a serial session has no host and no port: its port is picked per PC
            && (input.protocol == Protocol::Serial || (!host.is_empty() && input.port != 0))
            && FONT_SIZE_RANGE.contains(&input.options.font_size)
            && (key_capable || !input.options.legacy_algorithms)
            && (key_capable || !matches!(input.auth.kind, AuthKind::Key | AuthKind::Agent))
            && valid_rdp_options(&input.options)
            // a recording folder must be absolute: never relative to wherever RAK runs
            && input.options.log_dir.as_deref().is_none_or(|d| d.trim().is_empty() || Path::new(d.trim()).is_absolute());
        if !valid {
            return Err(CommandError::invalid());
        }
        if input.auth.kind == AuthKind::Credential {
            let known = input
                .auth
                .credential_id
                .as_deref()
                .and_then(|c| Uuid::parse_str(c).ok())
                .is_some_and(|c| self.vault().is_ok_and(|v| v.data.credential(c).is_some()));
            if !known {
                return Err(CommandError::invalid());
            }
        }
        // A VNC tunnel must name an existing SSH session.
        if let Some(t) = &input.options.vnc_tunnel {
            let ok = Uuid::parse_str(t)
                .ok()
                .and_then(|u| self.vault().ok()?.data.sessions.iter().find(|s| s.id == u).map(|s| s.protocol))
                .is_some_and(|p| p == Protocol::Ssh);
            if !ok {
                return Err(CommandError::invalid());
            }
        }
        if let Some(f) = folder {
            if !self.folder_exists(f)? {
                return Err(CommandError::invalid());
            }
        }
        // An id that does not exist yet is a create with a client-chosen id, so retrying
        // a create never makes a second session.
        let prev = id.and_then(|id| self.vault().ok()?.data.sessions.iter().find(|s| s.id == id).cloned());
        form_up_to_date(
            input.base_modified_ms,
            input.overwrite,
            prev.as_ref().map(|p| (p.modified_ms, p.modified_by.clone())),
            "session.changed_elsewhere",
        )?;
        let team = self.team_id()?;
        let same_target = prev.as_ref().is_some_and(|p| {
            clean_name(&p.host) == host && p.port == input.port && p.protocol == input.protocol
        });
        let shown_favorite = prev.as_ref().is_some_and(|p| personal_view(p, self.personal_of(p)).favorite);
        let session = Session {
            id: id.unwrap_or_else(Uuid::new_v4),
            folder,
            name: input.name.trim().to_string(),
            protocol: input.protocol,
            host,
            port: input.port,
            username,
            auth: build_auth(&input.auth, prev.as_ref().map(|p| &p.auth)),
            // In a team vault the editor's tick is personal (below); the vault keeps its value.
            favorite: match team {
                Some(_) => prev.as_ref().is_some_and(|p| p.favorite),
                None => input.favorite,
            },
            notes: input.notes.clone(),
            options: SessionOptions {
                // Only `session_ack_insecure` sets this; the editor cannot change it. A new
                // target (host, port, protocol) means the user is warned again.
                insecure_ack: same_target && prev.as_ref().is_some_and(|p| p.options.insecure_ack),
                hyperv_vm: input.options.hyperv_vm.as_deref().map(|v| v.trim().to_lowercase()).filter(|_| input.protocol == Protocol::HyperV),
                ..input.options.clone().into()
            },
            modified_ms: now_ms(),
            modified_by: None,
        };
        let sid = session.id;
        // M5: the target the user saved in the editor is confirmed on this PC if this PC made
        // it: a new session, one it may send to already, or one whose target this edit changed.
        // A colleague's target it was never asked about stays unconfirmed (an edit of the
        // notes is no answer to "send the password there?"): the next connect asks. "Changed"
        // is decided on both sides spelled the same way ([`comparable`]): the editor trims,
        // the vault holds whatever a colleague wrote.
        let submitted = self.binding_now(&session);
        let confirm = prev
            .as_ref()
            .is_none_or(|p| self.may_send(p) || !comparable(&submitted).same_target(&comparable(&self.binding_now(p))));
        let before = self.snapshot()?;
        let sessions = &mut self.vault_mut()?.data.sessions;
        match sessions.iter_mut().find(|s| s.id == session.id) {
            Some(slot) => *slot = session,
            None => sessions.push(session),
        }
        let result = self.commit(before);
        if let Some(vault_id) = team {
            let favorite = (input.favorite != shown_favorite).then_some(input.favorite);
            self.keep_editor_personal(vault_id, sid, favorite, prev.is_some() && !same_target);
        }
        // Only if it is in memory like that (saved, or waiting); a merge may have changed
        // its entry's user name meanwhile: then that asks.
        self.confirm_saved(confirm.then_some((sid, submitted)).into_iter().collect());
        result?;
        Ok(sid.to_string())
    }

    /// The personal part of an editor save in a team vault: the favorite tick (`Some` if
    /// the user changed it) and, for a new target, forgetting the Telnet confirmation. Only
    /// for a session still in memory. Not reported if it fails: the shared save stands on
    /// its own, and a retry of the form would find its own change "changed elsewhere".
    fn keep_editor_personal(&mut self, vault_id: Uuid, session: Uuid, favorite: Option<bool>, new_target: bool) {
        let exists = self.vault.as_ref().is_some_and(|v| v.data.sessions.iter().any(|s| s.id == session));
        if exists && (favorite.is_some() || new_target) {
            let _ = self.set_personal(vault_id, session, |p| {
                p.favorite = favorite.or(p.favorite);
                if new_target {
                    p.insecure_ack = None;
                }
            });
        }
    }

    pub fn session_delete(&mut self, id: &str) -> Res<()> {
        let id = self.session(id)?.id;
        let before = self.snapshot()?;
        self.vault_mut()?.data.sessions.retain(|s| s.id != id);
        self.commit(before)
    }

    /// A copy of a session. M5: the copy is confirmed on this PC as far as the original is;
    /// a copy of a session it would ask about asks as well.
    pub fn session_duplicate(&mut self, id: &str) -> Res<String> {
        let original = self.session(id)?;
        let mut copy = original.clone();
        let confirmed = self.may_send(original).then(|| self.binding_now(original));
        copy.id = Uuid::new_v4();
        copy.name = format!("{} (2)", copy.name);
        copy.modified_ms = now_ms();
        let (copy_id, new_id) = (copy.id, copy.id.to_string());
        let before = self.snapshot()?;
        self.vault_mut()?.data.sessions.push(copy);
        let result = self.commit(before);
        self.confirm_saved(confirmed.map(|b| (copy_id, b)).into_iter().collect());
        result?;
        Ok(new_id)
    }

    pub fn session_move(&mut self, id: &str, folder_id: Option<String>) -> Res<()> {
        let id = self.session(id)?.id;
        let folder = opt_id(&folder_id)?;
        if let Some(f) = folder {
            if !self.folder_exists(f)? {
                return Err(CommandError::folder_not_found());
            }
        }
        let before = self.snapshot()?;
        let s = self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?;
        s.folder = folder;
        s.modified_ms = now_ms();
        self.commit(before)
    }

    /// Create (`id = None`) or rename/move a folder. `icon`/`color` replace the stored values;
    /// `None` clears them. A value must be a known key or the one the folder already has (an
    /// unknown key from a newer version survives a rename or move).
    pub fn folder_save(
        &mut self,
        id: Option<String>,
        parent_id: Option<String>,
        name: String,
        icon: Option<String>,
        color: Option<String>,
    ) -> Res<String> {
        let id = opt_id(&id)?;
        let parent = opt_id(&parent_id)?;
        let name = name.trim().to_string();
        if clean_name(&name).is_empty() {
            return Err(CommandError::invalid());
        }
        let folders = &self.vault()?.data.folders;
        let current = id.and_then(|me| folders.iter().find(|f| f.id == me));
        let allowed = |new: &Option<String>, known: &[&str], stored: Option<&Option<String>>| match new {
            None => true,
            Some(v) => known.contains(&v.as_str()) || stored.is_some_and(|s| s.as_deref() == Some(v.as_str())),
        };
        if !allowed(&icon, &rm_vault::model::FOLDER_ICONS, current.map(|f| &f.icon))
            || !allowed(&color, &rm_vault::model::FOLDER_COLORS, current.map(|f| &f.color))
        {
            return Err(CommandError::invalid());
        }
        if let Some(p) = parent {
            if !folders.iter().any(|f| f.id == p) {
                return Err(CommandError::invalid());
            }
            // Walk up from the new parent; meeting `id` would create a cycle. A loop already
            // in the data ends the walk as well.
            if let Some(me) = id {
                let mut seen = std::collections::HashSet::new();
                let mut cur = Some(p);
                while let Some(c) = cur {
                    if c == me || !seen.insert(c) {
                        return Err(CommandError::invalid());
                    }
                    cur = folders.iter().find(|f| f.id == c).and_then(|f| f.parent);
                }
            }
        }
        let before = self.snapshot()?;
        let result_id = match id {
            Some(me) => {
                let f = self
                    .vault_mut()?
                    .data
                    .folders
                    .iter_mut()
                    .find(|f| f.id == me)
                    .ok_or_else(CommandError::folder_not_found)?;
                f.name = name;
                f.parent = parent;
                f.icon = icon;
                f.color = color;
                f.modified_ms = now_ms();
                me
            }
            None => {
                let f = Folder { id: Uuid::new_v4(), parent, name, modified_ms: now_ms(), modified_by: None, icon, color };
                let new_id = f.id;
                self.vault_mut()?.data.folders.push(f);
                new_id
            }
        };
        self.commit(before)?;
        Ok(result_id.to_string())
    }

    /// Delete a folder; its sub-folders and sessions move up to its parent.
    pub fn folder_delete(&mut self, id: &str) -> Res<()> {
        let id = parse_id(id)?;
        let before = self.snapshot()?;
        let data = &mut self.vault_mut()?.data;
        let parent = data.folders.iter().find(|f| f.id == id).ok_or_else(CommandError::folder_not_found)?.parent;
        let now = now_ms();
        for f in data.folders.iter_mut().filter(|f| f.parent == Some(id)) {
            f.parent = parent;
            f.modified_ms = now;
        }
        for s in data.sessions.iter_mut().filter(|s| s.folder == Some(id)) {
            s.folder = parent;
            s.modified_ms = now;
        }
        data.folders.retain(|f| f.id != id);
        self.commit(before)
    }

    /// The only way a stored secret leaves the core; only called on explicit user action.
    pub fn reveal_secret(&self, id: &str, field: SecretField) -> Res<Secret> {
        let s = self.session(id)?;
        let found = match (&s.auth, field) {
            (Auth::Password { password }, SecretField::Password) => Some(password),
            (Auth::Key { private_key, .. }, SecretField::PrivateKey) => Some(private_key),
            (Auth::Key { passphrase: Some(p), .. }, SecretField::Passphrase) => Some(p),
            _ => None,
        };
        found.filter(|s| !s.is_empty()).cloned().ok_or_else(CommandError::invalid)
    }

    // ----- confirmed targets (M5) ----------------------------------------------------------
    //
    // A stored password, key or central entry goes only to a target this PC confirmed: the
    // binding (target + source of the secret) recorded in its own settings. What counts as
    // "own" is that record, never `modified_by`: anybody with the master password can write
    // any name there.

    fn session_by_id(&self, id: Uuid) -> Res<&Session> {
        self.vault()?.data.sessions.iter().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)
    }

    /// Where the stored secret of `s` comes from.
    fn secret_source(&self, s: &Session) -> SecretSource {
        match &s.auth {
            Auth::Password { password } if !password.is_empty() => SecretSource::Own,
            Auth::Key { private_key, .. } if !private_key.is_empty() => SecretSource::Own,
            Auth::Credential { id } if self.vault().is_ok_and(|v| v.data.credential(*id).is_some()) => {
                SecretSource::Credential(*id)
            }
            _ => SecretSource::None,
        }
    }

    /// Where `s` points its stored secret now (without a fingerprint).
    fn binding_now(&self, s: &Session) -> Binding {
        Binding {
            host: hostkeys::normalize_host(&s.host),
            port: s.port,
            protocol: Some(s.protocol),
            username: self.login_name(s).filter(|u| !u.is_empty()),
            secret: self.secret_source(s),
            tunnel: s.options.vnc_tunnel.filter(|_| s.protocol == Protocol::Vnc),
            fingerprint: None,
        }
    }

    /// The binding this PC confirmed for session `id` of the open vault.
    fn confirmed(&self, id: Uuid) -> Option<&Binding> {
        self.settings.binding(self.bound_scope.as_deref()?, id)
    }

    /// May the stored secret of `s` go where it points now? Without a stored secret it
    /// goes nowhere; otherwise only to exactly the binding this PC confirmed.
    fn may_send(&self, s: &Session) -> bool {
        let now = self.binding_now(s);
        now.secret == SecretSource::None || self.confirmed(s.id).is_some_and(|c| c.same_target(&now))
    }

    /// The sessions whose stored secrets a connection of `s` uses: `s`, and for VNC the SSH
    /// session it tunnels through (if it still exists).
    fn secret_chain<'a>(&'a self, s: &'a Session) -> Vec<&'a Session> {
        let jump = s
            .options
            .vnc_tunnel
            .filter(|_| s.protocol == Protocol::Vnc)
            .and_then(|t| self.vault().ok()?.data.sessions.iter().find(|j| j.id == t && j.protocol == Protocol::Ssh));
        std::iter::once(s).chain(jump).collect()
    }

    /// The first session of the chain of `s` whose secret may not go out, with its binding now.
    fn first_unconfirmed<'a>(&'a self, s: &'a Session) -> Option<(&'a Session, Binding)> {
        self.secret_chain(s).into_iter().find(|x| !self.may_send(x)).map(|x| (x, self.binding_now(x)))
    }

    /// `b` for the confirmation dialog: names instead of ids; the UI words it.
    fn describe(&self, b: &Binding) -> TargetDto {
        let data = self.vault().ok().map(|v| &v.data);
        let (secret_kind, secret_name) = match &b.secret {
            SecretSource::Own => (SecretKind::Own, None),
            SecretSource::Credential(id) => {
                (SecretKind::Credential, data.and_then(|d| d.credential(*id)).map(|c| c.name.clone()))
            }
            SecretSource::None => (SecretKind::None, None),
        };
        TargetDto {
            host: b.host.clone(),
            port: b.port,
            username: b.username.clone(),
            protocol: b.protocol,
            secret_kind,
            secret_name,
            tunnel_name: b.tunnel.and_then(|t| data?.sessions.iter().find(|s| s.id == t).map(|s| s.name.clone())),
        }
    }

    /// What `session_confirm_target` needs back to confirm binding `b` of `session`: a hash
    /// of all of it, ids included (the names shown may repeat; the ids do not).
    fn target_token(session: Uuid, b: &Binding) -> String {
        use sha2::{Digest, Sha256};
        let b = Binding { fingerprint: None, ..b.clone() };
        let bytes = serde_json::to_vec(&(session, b)).unwrap_or_default();
        Sha256::digest(bytes).iter().map(|x| format!("{x:02x}")).collect()
    }

    /// What this PC is asked about `s`, which points its secret at `now`.
    fn target_change(&self, s: &Session, now: &Binding) -> TargetChange {
        TargetChange {
            by: s.modified_by.clone().unwrap_or_else(|| "?".into()),
            old: self.confirmed(s.id).map(|b| self.describe(b)),
            new: self.describe(now),
            token: Self::target_token(s.id, now),
        }
    }

    /// `session.target_unconfirmed` for `s`, which points its secret at `now`.
    fn target_unconfirmed(&self, s: &Session, now: &Binding) -> CommandError {
        CommandError::target_unconfirmed(self.target_change(s, now))
    }

    /// M5, one check for every protocol: may the stored secrets of session `session_id` go
    /// where it points now? `Ok` if it uses none, or this PC confirmed exactly this binding
    /// (the fingerprint does not count). Else `session.target_unconfirmed { by, old, new }`.
    /// A VNC session's SSH tunnel is checked too; if that one is unconfirmed, it is reported.
    pub fn check_binding(&self, session_id: Uuid) -> Res<()> {
        let s = self.session_by_id(session_id)?;
        match self.first_unconfirmed(s) {
            Some((x, now)) => Err(self.target_unconfirmed(x, &now)),
            None => Ok(()),
        }
    }

    /// This PC confirms `now` for `session`. The fingerprint it trusted stays while host and
    /// port do. Returns whether anything changed (not saved yet).
    fn confirm_binding(&mut self, session: Uuid, mut now: Binding) -> bool {
        let Some(scope) = self.bound_scope.clone() else { return false };
        now.fingerprint = self
            .settings
            .binding(&scope, session)
            .filter(|old| old.host == now.host && old.port == now.port)
            .and_then(|old| old.fingerprint.clone());
        self.settings.set_binding(&scope, session, now)
    }

    /// An own change was saved, or waits in memory: each session is confirmed where its change
    /// pointed it (`expected`, taken before saving), if it is like that in memory now. A
    /// colleague's change merged in meanwhile is not confirmed with it. Not reported if the
    /// settings cannot be written: the vault change stands on its own.
    fn confirm_saved(&mut self, expected: Vec<(Uuid, Binding)>) {
        let mut changed = false;
        for (id, e) in expected {
            let Ok(s) = self.session_by_id(id) else { continue };
            let now = self.binding_now(s);
            if now.same_target(&e) {
                changed |= self.confirm_binding(id, now);
            }
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// Of `ids`, the sessions whose stored secrets may go out now. An own change that keeps
    /// their targets (merging into an entry, another user name in an entry) keeps them
    /// confirmed; one this PC was asked about stays unconfirmed.
    fn sendable(&self, ids: impl IntoIterator<Item = Uuid>) -> Vec<Uuid> {
        ids.into_iter().filter(|id| self.session_by_id(*id).is_ok_and(|s| self.may_send(s))).collect()
    }

    /// The bindings of `ids` in memory now.
    fn bindings_now(&self, ids: &[Uuid]) -> Vec<(Uuid, Binding)> {
        ids.iter().filter_map(|id| Some((*id, self.binding_now(self.session_by_id(*id).ok()?)))).collect()
    }

    /// "Senden und merken": this PC confirms the target `check_binding` reported for session
    /// `session_id` (its own, or its VNC tunnel's). `token` is the one that report carried:
    /// another target there now (changed again while the user looked) is reported again with
    /// its own token, nothing confirmed. Nothing to confirm: `Ok`.
    pub fn session_confirm_target(&mut self, session_id: &str, token: &str) -> Res<()> {
        let s = self.session(session_id)?;
        let Some((x, now)) = self.first_unconfirmed(s) else { return Ok(()) };
        if Self::target_token(x.id, &now) != token {
            return Err(self.target_unconfirmed(x, &now));
        }
        let id = x.id;
        if self.confirm_binding(id, now) {
            self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        }
        Ok(())
    }

    /// What the core's own question before [`Self::session_confirm_target`] shows, checked the
    /// same way (a wrong token: `session.target_unconfirmed` with the current one), nothing
    /// changed. `None`: nothing to confirm (any more).
    pub fn session_confirm_target_question(&self, session_id: &str, token: &str) -> Res<Option<TargetChange>> {
        let s = self.session(session_id)?;
        let Some((x, now)) = self.first_unconfirmed(s) else { return Ok(None) };
        if Self::target_token(x.id, &now) != token {
            return Err(self.target_unconfirmed(x, &now));
        }
        Ok(Some(self.target_change(x, &now)))
    }

    /// "Vertrauen" in the "Host-Schlüssel geändert" dialog of an SSH (or SFTP) session, when
    /// the change was the vault's (`changedBy` set, M5), after the core's own question
    /// `shown` ([`Self::session_trust_key_question`]): this PC pins exactly `fingerprint`, the
    /// new key that question showed, as the one it trusts for the session's target. Allowed
    /// when the vault trusts exactly that key there, or has no key for that target any more.
    /// Refused (`input.invalid`): another key in the vault, a fingerprint that is no SSH
    /// fingerprint, another protocol, a session pointing elsewhere now, or anything the question
    /// showed that is not so any more (the vault changed while it was open). Only the local
    /// settings change; nothing is confirmed about where the secret goes.
    pub fn session_trust_key(&mut self, session_id: &str, fingerprint: &str, shown: &TrustKeyQuestion) -> Res<()> {
        let trust = self.key_trust(session_id, fingerprint)?;
        if trust.question != *shown {
            return Err(CommandError::invalid());
        }
        if self.settings.set_binding(&trust.scope, trust.session, trust.binding) {
            self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        }
        Ok(())
    }

    /// What the core's own question before [`Self::session_trust_key`] names, checked the same
    /// way, nothing changed.
    pub fn session_trust_key_question(&self, session_id: &str, fingerprint: &str) -> Res<TrustKeyQuestion> {
        Ok(self.key_trust(session_id, fingerprint)?.question)
    }

    /// The check behind [`Self::session_trust_key`] and the binding it would keep.
    fn key_trust(&self, session_id: &str, fingerprint: &str) -> Res<KeyTrust> {
        let s = self.session(session_id)?;
        let ssh = |p: Protocol| matches!(p, Protocol::Ssh | Protocol::Sftp);
        if !ssh(s.protocol) || !hostkeys::is_ssh_fingerprint(fingerprint) {
            return Err(CommandError::invalid());
        }
        let (id, host, port) = (s.id, hostkeys::normalize_host(&s.host), s.port);
        let Some(scope) = self.bound_scope.clone() else { return Err(CommandError::invalid()) };
        let Some(mut b) = self
            .settings
            .binding(&scope, id)
            .filter(|b| b.host == host && b.port == port && b.protocol.is_some_and(ssh))
            .cloned()
        else {
            return Err(CommandError::invalid());
        };
        let entries: Vec<&KnownHost> = self
            .vault()?
            .data
            .known_hosts
            .iter()
            .filter(|k| k.kind == TrustKind::SshHostKey && k.host == host && k.port == port)
            .collect();
        let entry = entries.iter().find(|k| k.fingerprint_sha256 == fingerprint);
        if entry.is_none() && !entries.is_empty() {
            return Err(CommandError::invalid());
        }
        b.fingerprint = Some(fingerprint.to_string());
        let question = TrustKeyQuestion {
            host,
            port,
            changed_by: entry
                .and_then(|k| k.modified_by.clone())
                .unwrap_or_else(|| hostkeys::UNKNOWN_CHANGER.to_string()),
            in_vault: entry.is_some(),
        };
        Ok(KeyTrust { scope, session: id, binding: b, question })
    }

    /// A connection of session `session_id` to `host:port` accepted the SSH host key or RDP
    /// certificate `fingerprint` (the vault and this PC trust it, or the user just did). With
    /// a confirmed binding to that target, this PC remembers it as the one it trusts there.
    /// A session without a stored secret is not affected: only its target is followed. On an
    /// unconfirmed target nothing is remembered. Only the local settings change.
    pub fn session_key_seen(&mut self, session_id: &str, host: &str, port: u16, fingerprint: &str) -> Res<()> {
        let s = self.session(session_id)?;
        if hostkeys::normalize_host(&s.host) != hostkeys::normalize_host(host) || s.port != port {
            return Ok(()); // a tab still connected to where the session pointed before
        }
        let (id, now) = (s.id, self.binding_now(s));
        let Some(scope) = self.bound_scope.clone() else { return Ok(()) };
        let new = match self.confirmed(id) {
            _ if now.secret == SecretSource::None => now,
            Some(c) if c.same_target(&now) => Binding { fingerprint: Some(fingerprint.to_string()), ..c.clone() },
            _ => return Ok(()),
        };
        if self.settings.set_binding(&scope, id, new) {
            let _ = self.settings.save(&self.data_dir);
        }
        Ok(())
    }

    /// The fingerprint this PC trusted for `s` at its current target, if any.
    fn confirmed_fingerprint(&self, s: &Session) -> Option<String> {
        self.confirmed(s.id)
            .filter(|b| b.host == hostkeys::normalize_host(&s.host) && b.port == s.port)
            .and_then(|b| b.fingerprint.clone())
    }

    /// A password typed at the login prompt of a connection to `host:port`, "save" ticked:
    /// stored like [`Self::session_store_password`]. Points the session there still and was
    /// its target confirmed (or it had no stored secret), the new binding is confirmed: the
    /// user just logged in there. Otherwise it asks before the password goes anywhere.
    pub fn session_store_login(&mut self, session_id: &str, host: &str, port: u16, password: &str) -> Res<()> {
        let s = self.session(session_id)?;
        let here = hostkeys::normalize_host(&s.host) == hostkeys::normalize_host(host) && s.port == port;
        // Where it points once the password is stored: an entry gets it, else the session.
        let mut expected = self.binding_now(s);
        if !matches!(expected.secret, SecretSource::Credential(_)) {
            expected.secret = SecretSource::Own;
        }
        let confirm = (here && self.may_send(s)).then_some((s.id, expected));
        self.session_store_password(session_id, password)?;
        self.confirm_saved(confirm.into_iter().collect());
        Ok(())
    }

    /// The vault's entry for the certificate of `host:port`, with the fingerprint this PC
    /// trusted for session `session_id` there (M5; `None`: a quick connect).
    pub fn rdp_cert_known(&self, session_id: Option<&str>, host: &str, port: u16) -> Res<hostkeys::KnownCert> {
        let confirmed = match session_id {
            Some(id) => {
                let s = self.session(id)?;
                let here = hostkeys::normalize_host(&s.host) == hostkeys::normalize_host(host) && s.port == port;
                self.confirmed_fingerprint(s).filter(|_| here)
            }
            None => None,
        };
        Ok(hostkeys::known_cert(&self.vault()?.data.known_hosts, host, port, confirmed))
    }

    /// Auth without anything stored ("Ohne gespeichertes Passwort verbinden"): the connection
    /// asks. The SSH agent is no stored secret and stays.
    fn without_stored(auth: &Auth) -> Auth {
        match auth {
            Auth::Agent => Auth::Agent,
            _ => Auth::None,
        }
    }

    // ----- connecting --------------------------------------------------------------------

    /// Connection parameters for a stored SSH session, with the connection's own copy of
    /// the credentials (spec 6.4). [`Self::check_binding`] first (M5). With
    /// `without_stored_secret` (the user declined the target): no stored password, key or
    /// entry, not even its user name, and nothing typed is saved.
    pub fn connect_params(&self, session_id: &str, cols: u16, rows: u16, without_stored_secret: bool) -> Res<ConnectParams> {
        let s = self.session(session_id)?;
        if !matches!(s.protocol, Protocol::Ssh | Protocol::Sftp) {
            return Err(CommandError::invalid());
        }
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Self::without_stored(&s.auth))
        } else {
            self.check_binding(s.id)?;
            self.resolve(s)
        };
        Ok(ConnectParams {
            host: s.host.clone(),
            port: s.port,
            username: username.filter(|u| !u.is_empty()).unwrap_or_else(os_user),
            auth,
            legacy: s.options.legacy_algorithms,
            charset: s.options.charset,
            cols,
            rows,
            // Only offer "save password" where it cannot replace a key or agent setup.
            can_save: !without_stored_secret && matches!(s.auth, Auth::Password { .. } | Auth::None | Auth::Credential { .. }),
            connect_timeout: crate::ssh::client::CONNECT_TIMEOUT,
            confirmed_key: self.confirmed_fingerprint(s),
        })
    }

    /// Parameters for a quick-connect target: no stored credentials, nothing to save.
    pub fn quick_params(&self, host: &str, port: u16, user: Option<String>, cols: u16, rows: u16) -> Res<ConnectParams> {
        self.vault()?;
        Ok(ConnectParams {
            host: host.to_string(),
            port,
            username: user.filter(|u| !u.is_empty()).unwrap_or_else(os_user),
            auth: Auth::None,
            legacy: false,
            charset: rm_vault::Charset::Utf8,
            cols,
            rows,
            can_save: false,
            connect_timeout: crate::ssh::client::CONNECT_TIMEOUT,
            confirmed_key: None,
        })
    }

    // ----- Telnet ------------------------------------------------------------------------

    /// Nothing is sent by itself (spec 7), but a session with a stored password is checked
    /// here already (M5), so the question comes before the tab is open. Declined
    /// (`without_stored_secret`): it connects, and "send password" stays refused.
    pub fn telnet_params(&self, session_id: &str, cols: u16, rows: u16, without_stored_secret: bool) -> Res<TelnetParams> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Telnet {
            return Err(CommandError::invalid());
        }
        if !without_stored_secret {
            self.check_binding(s.id)?;
        }
        Ok(TelnetParams {
            host: s.host.clone(),
            port: s.port,
            charset: s.options.charset,
            cols,
            rows,
            connect_timeout: crate::telnet::client::CONNECT_TIMEOUT,
        })
    }

    pub fn quick_telnet_params(&self, host: &str, port: u16, cols: u16, rows: u16) -> Res<TelnetParams> {
        self.vault()?;
        Ok(TelnetParams {
            host: host.to_string(),
            port,
            charset: rm_vault::Charset::Utf8,
            cols,
            rows,
            connect_timeout: crate::telnet::client::CONNECT_TIMEOUT,
        })
    }

    /// "Save font size for this session" from the tab menu (zoom made permanent). In a team
    /// vault it is the user's own value and wins over the editor's (shared) font size.
    pub fn session_set_font_size(&mut self, session_id: &str, size: u16) -> Res<()> {
        if !FONT_SIZE_RANGE.contains(&size) {
            return Err(CommandError::invalid());
        }
        let id = self.session(session_id)?.id;
        if let Some(vault_id) = self.team_id()? {
            return self.set_personal(vault_id, id, |p| p.font_size = Some(size));
        }
        let before = self.snapshot()?;
        let s = self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?;
        s.options.font_size = size;
        s.modified_ms = now_ms();
        self.commit(before)
    }

    /// The star in the tree. Personal in a team vault; otherwise saved in the vault as in 1.1
    /// (which first asks for the team upgrade).
    pub fn session_set_favorite(&mut self, session_id: &str, favorite: bool) -> Res<()> {
        let id = self.session(session_id)?.id;
        if let Some(vault_id) = self.team_id()? {
            return self.set_personal(vault_id, id, |p| p.favorite = Some(favorite));
        }
        let before = self.snapshot()?;
        self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?.favorite = favorite;
        self.commit(before)
    }

    /// The user confirmed the "unencrypted" warning for this session (spec 7); personal in
    /// a team vault.
    pub fn session_ack_insecure(&mut self, session_id: &str) -> Res<()> {
        let id = self.session(session_id)?.id;
        if let Some(vault_id) = self.team_id()? {
            return self.set_personal(vault_id, id, |p| p.insecure_ack = Some(true));
        }
        let before = self.snapshot()?;
        let s = self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?;
        s.options.insecure_ack = true;
        self.commit(before)
    }

    /// The stored password of a Telnet session, for an explicit "send password". `host` and
    /// `port` are those the tab is connected to: if the session was edited meanwhile, the
    /// (possibly new) password is refused instead of being typed to the old server. A target
    /// this PC has not confirmed is refused (`session.target_unconfirmed`, M5).
    pub fn telnet_password(&self, session_id: &str, host: &str, port: u16) -> Res<Zeroizing<String>> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Telnet {
            return Err(CommandError::invalid());
        }
        self.check_binding(s.id)?;
        if s.host != host || s.port != port {
            return Err(CommandError::new("telnet.session_changed"));
        }
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => Ok(Zeroizing::new(password.expose().to_string())),
            _ => Err(CommandError::new("telnet.no_password")),
        }
    }

    // ----- Serial ------------------------------------------------------------------------

    #[cfg(test)]
    pub(crate) fn set_port_lister(&mut self, f: fn() -> Vec<crate::serial::ports::PortInfo>) {
        self.port_lister = f;
    }

    pub fn serial_list_ports(&self) -> Vec<crate::serial::ports::PortInfo> {
        (self.port_lister)()
    }

    /// The (valid) serial session `session_id` of the open vault.
    fn serial_session(&self, session_id: &str) -> Res<&Session> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Serial {
            return Err(CommandError::invalid());
        }
        Ok(s)
    }

    /// Remember this PC's port for a serial session (empty: forget it). Only the local
    /// settings are written, never the vault.
    pub fn serial_set_port(&mut self, session_id: &str, port: &str) -> Res<()> {
        let id = self.serial_session(session_id)?.id;
        let scope = self.bound_scope.clone().ok_or_else(CommandError::invalid)?;
        self.settings.set_serial_port(&scope, id, port);
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
    }

    /// This PC's port for a serial session, for the session editor (also while its adapter is
    /// unplugged); `None` until one is chosen.
    pub fn serial_get_port(&self, session_id: &str) -> Res<Option<String>> {
        let id = self.serial_session(session_id)?.id;
        Ok(self.bound_scope.as_deref().and_then(|scope| self.settings.serial_port(scope, id)).map(str::to_string))
    }

    /// Nothing leaves the PC, so there is no target to confirm. The port is this PC's own:
    /// none set asks for one (`serial.port_needed`). A saved port is always tried, even when
    /// the OS list does not show it (adapters appear late); the connect reports `not_found`.
    pub fn serial_params(&self, session_id: &str) -> Res<crate::serial::client::SerialParams> {
        let s = self.serial_session(session_id)?;
        let port = self
            .bound_scope
            .as_deref()
            .and_then(|scope| self.settings.serial_port(scope, s.id))
            .ok_or_else(|| CommandError::new("serial.port_needed"))?;
        Ok(crate::serial::client::SerialParams {
            port: port.to_string(),
            line: s.options.serial.clone().unwrap_or_default(),
            charset: s.options.charset,
        })
    }

    /// The stored password of a serial session, for an explicit "send password". Like
    /// [`Self::telnet_password`] without the target check: the line has no network target.
    pub fn serial_password(&self, session_id: &str) -> Res<Zeroizing<String>> {
        let s = self.serial_session(session_id)?;
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => Ok(Zeroizing::new(password.expose().to_string())),
            _ => Err(CommandError::new("serial.no_password")),
        }
    }

    // ----- Ping --------------------------------------------------------------------------

    /// Host and port a ping tab probes for session `session_id`. Nothing stored leaves, so
    /// no binding check. Not for serial sessions (no host) nor for a VNC session reached
    /// through an SSH tunnel (its host is only meaningful from the tunnel's end).
    pub fn ping_target(&self, session_id: &str) -> Res<(String, u16)> {
        let s = self.session(session_id)?;
        let tunnelled = s.protocol == Protocol::Vnc && s.options.vnc_tunnel.is_some();
        if s.protocol == Protocol::Serial || tunnelled || s.host.trim().is_empty() {
            return Err(CommandError::invalid());
        }
        Ok((s.host.trim().to_string(), s.port))
    }

    // ----- RDP ---------------------------------------------------------------------------

    /// [`Self::check_binding`] first (M5); `without_stored_secret` as in [`Self::connect_params`].
    pub fn rdp_params(&self, session_id: &str, without_stored_secret: bool) -> Res<RdpParams> {
        let s = self.session(session_id)?;
        if !matches!(s.protocol, Protocol::Rdp | Protocol::HyperV) {
            return Err(CommandError::invalid());
        }
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Auth::None)
        } else {
            self.check_binding(s.id)?;
            self.resolve(s)
        };
        let password = match auth {
            Auth::Password { password } if !password.is_empty() => Some(Zeroizing::new(password.expose().to_string())),
            _ => None,
        };
        Ok(RdpParams {
            host: s.host.clone(),
            port: s.port,
            username: username.unwrap_or_default(),
            password,
            resolution: s.options.rdp_resolution,
            color_depth: s.options.rdp_color_depth,
            clipboard: s.options.rdp_clipboard,
            session_id: Some(s.id.to_string()),
            keyboard_layout: 0,
            vm_id: s.options.hyperv_vm.clone().filter(|_| s.protocol == Protocol::HyperV),
        })
    }

    pub fn quick_rdp_params(&self, host: &str, port: u16, user: Option<String>) -> Res<RdpParams> {
        self.vault()?;
        let o = SessionOptions::default();
        Ok(RdpParams {
            host: host.to_string(),
            port,
            username: user.unwrap_or_default(),
            password: None,
            resolution: o.rdp_resolution,
            color_depth: o.rdp_color_depth,
            clipboard: o.rdp_clipboard,
            session_id: None,
            keyboard_layout: 0,
            vm_id: None,
        })
    }

    // ----- VNC ---------------------------------------------------------------------------

    /// [`Self::check_binding`] first (M5): the VNC session and the SSH session it tunnels
    /// through. `without_stored_secret`: neither of them sends anything stored.
    pub fn vnc_params(&self, session_id: &str, without_stored_secret: bool) -> Res<VncParams> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Vnc {
            return Err(CommandError::invalid());
        }
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Auth::None)
        } else {
            self.check_binding(s.id)?;
            self.resolve(s)
        };
        let password = match &auth {
            Auth::Password { password } if !password.is_empty() => Some(Zeroizing::new(password.expose().to_string())),
            _ => None,
        };
        let (tunnel, tunnel_name) = match s.options.vnc_tunnel {
            None => (None, None),
            Some(t) => {
                let jump = self
                    .vault()?
                    .data
                    .sessions
                    .iter()
                    .find(|j| j.id == t && j.protocol == Protocol::Ssh)
                    .ok_or_else(|| CommandError::new("vnc.tunnel_session_missing"))?;
                let ssh = self.connect_params(&jump.id.to_string(), 80, 24, without_stored_secret)?;
                (Some(ssh), Some(jump.name.clone()))
            }
        };
        Ok(VncParams {
            host: s.host.clone(),
            port: s.port,
            username: username.filter(|u| !u.is_empty()),
            password,
            quality: s.options.vnc_quality,
            view_only: s.options.vnc_view_only,
            clipboard: s.options.vnc_clipboard,
            tunnel,
            tunnel_name,
            tunnel_session_id: s.options.vnc_tunnel.map(|t| t.to_string()),
            session_id: Some(s.id.to_string()),
        })
    }

    pub fn quick_vnc_params(&self, host: &str, port: u16) -> Res<VncParams> {
        self.vault()?;
        let o = SessionOptions::default();
        Ok(VncParams {
            host: host.to_string(),
            port,
            username: None,
            password: None,
            quality: o.vnc_quality,
            view_only: o.vnc_view_only,
            clipboard: o.vnc_clipboard,
            tunnel: None,
            tunnel_name: None,
            tunnel_session_id: None,
            session_id: None,
        })
    }

    pub fn rdp_cert_check(&self, host: &str, port: u16, fingerprint: &str) -> Res<CertStatus> {
        Ok(hostkeys::check_cert(&self.vault()?.data.known_hosts, host, port, fingerprint))
    }

    /// Remember a certificate the user confirmed. Replaces the previous one for host:port,
    /// because Windows renews self-signed RDP certificates by itself (spec 7).
    pub fn rdp_cert_trust(&mut self, host: &str, port: u16, fingerprint: &str) -> Res<()> {
        if self.rdp_cert_check(host, port, fingerprint)? == CertStatus::Trusted {
            return Ok(());
        }
        let host = hostkeys::normalize_host(host);
        let before = self.snapshot()?;
        let known = &mut self.vault_mut()?.data.known_hosts;
        known.retain(|k| !(k.kind == TrustKind::RdpCert && k.port == port && k.host == host));
        known.push(KnownHost {
            id: Uuid::new_v4(),
            host,
            port,
            kind: TrustKind::RdpCert,
            algorithm: "x509".to_string(),
            fingerprint_sha256: fingerprint.to_string(),
            added_ms: now_ms(),
            modified_by: None,
        });
        self.commit(before)
    }

    /// Known hosts for the host-key check while connecting.
    pub fn known_hosts_raw(&self) -> Res<Vec<KnownHost>> {
        Ok(self.vault()?.data.known_hosts.clone())
    }

    /// Save a password the user typed at the prompt and ticked "save".
    pub fn session_store_password(&mut self, session_id: &str, password: &str) -> Res<()> {
        let current = self.session(session_id)?;
        // A session using a central entry: the entry gets the new password, so every session
        // that refers to it uses it from now on (the UI said so when asking).
        if let Auth::Credential { id } = current.auth {
            if self.vault()?.data.credential(id).is_some() {
                let before = self.snapshot()?;
                let c = self.vault_mut()?.data.credentials.iter_mut().find(|c| c.id == id).ok_or_else(|| CommandError::new("credentials.not_found"))?;
                c.password = Secret::new(password.to_string());
                c.modified_ms = now_ms();
                return self.commit(before);
            }
        }
        if !matches!(current.auth, Auth::Password { .. } | Auth::None | Auth::Credential { .. }) {
            return Err(CommandError::invalid());
        }
        let id = current.id;
        let before = self.snapshot()?;
        let s = self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?;
        s.auth = Auth::Password { password: Secret::new(password.to_string()) };
        s.modified_ms = now_ms();
        self.commit(before)
    }

    // ----- session recording ---------------------------------------------------------------

    /// The session's own recording folder, if it has one that exists on this PC (in a
    /// shared vault it may be a folder only a colleague has). `None` = the default folder.
    pub fn session_log_dir(&self, session_id: &str) -> Res<Option<PathBuf>> {
        let s = self.session(session_id)?;
        Ok(s.options
            .log_dir
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .filter(|d| d.is_dir()))
    }

    /// Stored secrets of a session (its own or its central entry's): masked in recordings.
    pub fn session_log_secrets(&self, session_id: &str) -> Res<Vec<Zeroizing<String>>> {
        let s = self.session(session_id)?;
        let mut out = Vec::new();
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => out.push(Zeroizing::new(password.expose().to_string())),
            Auth::Key { passphrase: Some(p), .. } if !p.is_empty() => out.push(Zeroizing::new(p.expose().to_string())),
            _ => {}
        }
        Ok(out)
    }

    // ----- central credentials -----------------------------------------------------------

    /// Username and auth a session connects with: a central entry is resolved here, in the
    /// core, at connect time. A missing entry means "no password" (the connect asks).
    fn resolve(&self, s: &Session) -> (Option<String>, Auth) {
        let auth = match s.auth {
            Auth::Credential { id } => match self.vault().ok().and_then(|v| v.data.credential(id)) {
                Some(c) => Auth::Password { password: c.password.clone() },
                None => Auth::Password { password: Secret::new(String::new()) },
            },
            _ => s.auth.clone(),
        };
        (self.login_name(s), auth)
    }

    /// The user name `s` logs in with: its central entry's, or (an entry without one, VNC
    /// password only, or none) the session's own.
    fn login_name(&self, s: &Session) -> Option<String> {
        let entry = match s.auth {
            Auth::Credential { id } => self.vault().ok().and_then(|v| v.data.credential(id)),
            _ => None,
        };
        entry.map(|c| c.username.clone()).filter(|u| !u.is_empty()).or_else(|| s.username.clone())
    }

    fn credential_id(&self, id: &str) -> Res<Uuid> {
        let id = parse_id(id)?;
        self.vault()?.data.credential(id).map(|c| c.id).ok_or_else(|| CommandError::new("credentials.not_found"))
    }

    pub fn credentials_list(&self) -> Res<Vec<CredentialDto>> {
        let data = &self.vault()?.data;
        let mut v: Vec<CredentialDto> = data
            .credentials
            .iter()
            .map(|c| {
                let mut used_by: Vec<String> = data
                    .sessions
                    .iter()
                    .filter(|s| matches!(s.auth, Auth::Credential { id } if id == c.id))
                    .map(|s| s.name.clone())
                    .collect();
                used_by.sort_by_key(|n| n.to_lowercase());
                CredentialDto {
                    id: c.id.to_string(),
                    name: c.name.clone(),
                    username: c.username.clone(),
                    notes: c.notes.clone(),
                    has_password: !c.password.is_empty(),
                    used_by,
                    modified_ms: c.modified_ms,
                    modified_by: c.modified_by.clone(),
                }
            })
            .collect();
        v.sort_by_key(|c| c.name.to_lowercase());
        Ok(v)
    }

    /// Create or change an entry. Names are unique (case-insensitive). Another entry with the
    /// same username and password is reported instead of saved, unless `allow_duplicate`.
    pub fn credential_save(&mut self, input: CredentialInput) -> Res<CredentialSaveResult> {
        let name = input.name.trim().to_string();
        let username = input.username.trim().to_string();
        if name.is_empty() {
            return Err(CommandError::invalid());
        }
        let id = match &input.id {
            Some(i) => Some(self.credential_id(i)?),
            None => None,
        };
        let data = &self.vault()?.data;
        if let Some(c) = id.and_then(|i| data.credential(i)) {
            form_up_to_date(
                input.base_modified_ms,
                input.overwrite,
                Some((c.modified_ms, c.modified_by.clone())),
                "credential.changed_elsewhere",
            )?;
        }
        if data.credentials.iter().any(|c| Some(c.id) != id && c.name.to_lowercase() == name.to_lowercase()) {
            return Err(CommandError::new("input.duplicate_name"));
        }
        let password = match (&input.password, id.and_then(|i| data.credential(i))) {
            (Some(p), _) => Secret::new(p.clone()),
            (None, Some(old)) => old.password.clone(),
            (None, None) => Secret::new(String::new()),
        };
        if !input.allow_duplicate && !password.is_empty() {
            if let Some(other) = data
                .credentials
                .iter()
                .find(|c| Some(c.id) != id && c.username == username && c.password.expose() == password.expose())
            {
                return Ok(CredentialSaveResult::Duplicate { id: other.id.to_string(), name: other.name.clone() });
            }
        }
        let entry = Credential {
            id: id.unwrap_or_else(Uuid::new_v4),
            name,
            username,
            password,
            notes: input.notes.clone(),
            modified_ms: now_ms(),
            modified_by: None,
        };
        let new_id = entry.id.to_string();
        // M5: another user name in the entry is another target of the sessions using it; those
        // this PC may send to now stay confirmed with this own change.
        let users = self.vault()?.data.sessions.iter().filter(|s| matches!(s.auth, Auth::Credential { id: c } if c == entry.id));
        let keep = self.sendable(users.map(|s| s.id).collect::<Vec<_>>());
        let before = self.snapshot()?;
        let list = &mut self.vault_mut()?.data.credentials;
        match list.iter_mut().find(|c| c.id == entry.id) {
            Some(slot) => *slot = entry,
            None => list.push(entry),
        }
        let expected = self.bindings_now(&keep);
        let result = self.commit(before);
        self.confirm_saved(expected);
        result?;
        Ok(CredentialSaveResult::Saved { id: new_id })
    }

    /// Delete an entry. Sessions using it keep its username and ask for the password when
    /// connecting.
    pub fn credential_delete(&mut self, id: &str) -> Res<()> {
        let id = self.credential_id(id)?;
        let before = self.snapshot()?;
        let data = &mut self.vault_mut()?.data;
        let username = data.credential(id).map(|c| c.username.clone()).unwrap_or_default();
        for s in data.sessions.iter_mut().filter(|s| matches!(s.auth, Auth::Credential { id: c } if c == id)) {
            s.username = Some(username.clone()).filter(|u| !u.is_empty());
            s.auth = Auth::Password { password: Secret::new(String::new()) };
            s.modified_ms = now_ms();
        }
        data.credentials.retain(|c| c.id != id);
        self.commit(before)
    }

    /// The stored password of an entry, for an explicit "show" or "copy".
    pub fn credential_reveal(&self, id: &str) -> Res<Secret> {
        let id = self.credential_id(id)?;
        Ok(self.vault()?.data.credential(id).ok_or_else(|| CommandError::new("credentials.not_found"))?.password.clone())
    }

    /// Sessions storing their own, identical username and password (2 or more per group).
    /// The comparison happens here; the UI only gets names.
    pub fn credential_merge_candidates(&self) -> Res<Vec<MergeGroupDto>> {
        let data = &self.vault()?.data;
        let mut groups: Vec<((&str, &str), Vec<&Session>)> = Vec::new();
        for s in &data.sessions {
            if let Auth::Password { password } = &s.auth {
                if password.is_empty() {
                    continue;
                }
                let key = (s.username.as_deref().unwrap_or(""), password.expose());
                match groups.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, v)) => v.push(s),
                    None => groups.push((key, vec![s])),
                }
            }
        }
        let entry_for = |user: &str, pw: &str| {
            data.credentials.iter().find(|c| c.username == user && c.password.expose() == pw)
        };
        let mut out: Vec<MergeGroupDto> = groups
            .into_iter()
            // two or more sessions with the same copy, or one copy of an existing entry
            .filter(|((user, pw), v)| v.len() >= 2 || entry_for(user, pw).is_some())
            .map(|((user, pw), mut v)| {
                v.sort_by_key(|s| s.name.to_lowercase());
                MergeGroupDto {
                    username: user.to_string(),
                    sessions: v.iter().map(|s| SessionRefDto { id: s.id.to_string(), name: s.name.clone() }).collect(),
                    existing: entry_for(user, pw).map(|c| SessionRefDto { id: c.id.to_string(), name: c.name.clone() }),
                }
            })
            .collect();
        out.sort_by_key(|g| g.username.to_lowercase());
        Ok(out)
    }

    /// Turn sessions with identical username and password into one central entry: they
    /// refer to it afterwards and their own copies are gone. All or nothing.
    pub fn credential_merge(&mut self, session_ids: Vec<String>, name: String) -> Res<String> {
        let mismatch = || CommandError::new("credentials.merge_mismatch");
        let mut ids: Vec<Uuid> = session_ids.iter().map(|i| parse_id(i)).collect::<Res<_>>()?;
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            return Err(mismatch());
        }
        let data = &self.vault()?.data;
        let mut key: Option<(String, Secret)> = None;
        for id in &ids {
            let s = data.sessions.iter().find(|s| s.id == *id).ok_or_else(mismatch)?;
            let Auth::Password { password } = &s.auth else { return Err(mismatch()) };
            if password.is_empty() {
                return Err(mismatch());
            }
            let this = (s.username.clone().unwrap_or_default(), password.clone());
            match &key {
                None => key = Some(this),
                Some(k) if k.0 == this.0 && k.1.expose() == this.1.expose() => {}
                Some(_) => return Err(mismatch()),
            }
        }
        let (username, password) = key.ok_or_else(mismatch)?;
        // M5: the sessions this PC may send their passwords to now stay confirmed with the entry.
        let keep = self.sendable(ids.iter().copied());
        // An entry with exactly this login exists: link to it, never a second copy.
        if let Some(existing) = data
            .credentials
            .iter()
            .find(|c| c.username == username && c.password.expose() == password.expose())
            .map(|c| c.id)
        {
            let before = self.snapshot()?;
            for s in self.vault_mut()?.data.sessions.iter_mut().filter(|s| ids.contains(&s.id)) {
                s.auth = Auth::Credential { id: existing };
                s.modified_ms = now_ms();
            }
            let expected = self.bindings_now(&keep);
            let result = self.commit(before);
            self.confirm_saved(expected);
            result?;
            return Ok(existing.to_string());
        }
        // A new entry only for two or more sessions.
        if ids.len() < 2 {
            return Err(mismatch());
        }
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err(CommandError::invalid());
        }
        if data.credentials.iter().any(|c| c.name.to_lowercase() == name.to_lowercase()) {
            return Err(CommandError::new("input.duplicate_name"));
        }
        let entry = Credential { id: Uuid::new_v4(), name, username, password, notes: String::new(), modified_ms: now_ms(), modified_by: None };
        let cid = entry.id;
        let before = self.snapshot()?;
        let data = &mut self.vault_mut()?.data;
        for s in data.sessions.iter_mut().filter(|s| ids.contains(&s.id)) {
            s.auth = Auth::Credential { id: cid };
            s.modified_ms = now_ms();
        }
        data.credentials.push(entry);
        let expected = self.bindings_now(&keep);
        let result = self.commit(before);
        self.confirm_saved(expected);
        result?;
        Ok(cid.to_string())
    }

    // ----- known hosts -------------------------------------------------------------------

    pub fn known_host_check(&self, host: &str, port: u16, algorithm: &str, fingerprint: &str) -> Res<HostKeyStatus> {
        Ok(hostkeys::check(&self.vault()?.data.known_hosts, host, port, algorithm, fingerprint))
    }

    /// Remember a host key the user confirmed. Never replaces a different key for the same
    /// host/port/algorithm — that one must be deleted explicitly first.
    pub fn known_host_trust(&mut self, host: &str, port: u16, algorithm: &str, fingerprint: &str) -> Res<()> {
        match self.known_host_check(host, port, algorithm, fingerprint)? {
            HostKeyStatus::Trusted => return Ok(()),
            HostKeyStatus::Changed { .. } => return Err(CommandError::invalid()),
            HostKeyStatus::Unknown { .. } => {}
        }
        let before = self.snapshot()?;
        self.vault_mut()?.data.known_hosts.push(KnownHost {
            id: Uuid::new_v4(),
            host: hostkeys::normalize_host(host),
            port,
            kind: TrustKind::SshHostKey,
            algorithm: algorithm.to_string(),
            fingerprint_sha256: fingerprint.to_string(),
            added_ms: now_ms(),
            modified_by: None,
        });
        self.commit(before)
    }

    pub fn known_hosts_list(&self) -> Res<Vec<KnownHostDto>> {
        let mut v: Vec<KnownHostDto> = self
            .vault()?
            .data
            .known_hosts
            .iter()
            .map(|k| KnownHostDto {
                id: k.id.to_string(),
                host: k.host.clone(),
                port: k.port,
                kind: match k.kind {
                    TrustKind::SshHostKey => "ssh".into(),
                    TrustKind::RdpCert => "rdp".into(),
                },
                algorithm: k.algorithm.clone(),
                fingerprint: k.fingerprint_sha256.clone(),
                added_ms: k.added_ms,
            })
            .collect();
        v.sort_by(|a, b| (a.host.as_str(), a.port).cmp(&(b.host.as_str(), b.port)));
        Ok(v)
    }

    /// Host and port of a known host, for the question before it is deleted.
    pub fn known_host_target(&self, id: &str) -> Res<(String, u16)> {
        let id = parse_id(id)?;
        let vault = self.vault()?;
        let k = vault.data.known_hosts.iter().find(|k| k.id == id).ok_or_else(CommandError::invalid)?;
        Ok((k.host.clone(), k.port))
    }

    pub fn known_host_delete(&mut self, id: &str) -> Res<()> {
        let id = parse_id(id)?;
        if !self.vault()?.data.known_hosts.iter().any(|k| k.id == id) {
            return Err(CommandError::invalid());
        }
        let before = self.snapshot()?;
        self.vault_mut()?.data.known_hosts.retain(|k| k.id != id);
        self.commit(before)
    }

    // ----- settings ----------------------------------------------------------------------

    pub fn settings_get(&self) -> Settings {
        self.settings.clone()
    }

    /// Settings from the UI. The list of recent vaults belongs to the core (it changes on
    /// every open): a dialog opened earlier must not reset it with its old copy.
    pub fn settings_set(&mut self, mut settings: Settings) -> Res<()> {
        settings.recent_vaults = self.settings.recent_vaults.clone();
        settings.pending_recovery = self.settings.pending_recovery.clone();
        // Personal session values are set through their own commands only.
        settings.personal = self.settings.personal.clone();
        // High-water marks only rise, and only the core raises them.
        settings.marks = self.settings.marks.clone();
        // So do the audit chain marks: they move only after a check (plan 13).
        settings.audit_marks = self.settings.audit_marks.clone();
        // What this PC confirmed (M5) is the core's alone, as are the targets in `personal`.
        settings.binding_baseline = self.settings.binding_baseline.clone();
        // When the core last asked GitHub; the UI only switches the start check on or off.
        settings.update_last_check_ms = self.settings.update_last_check_ms;
        // The collapsed folders change through their own command; a UI copy is only as new as its load.
        settings.tree_collapsed = self.settings.tree_collapsed.clone();
        // Biometric enrolments change through their own commands, after the master password.
        settings.biometric = self.settings.biometric.clone();
        // A file that could not be read is not replaced by the UI's copy either: `vault.io`.
        settings.unreadable = self.settings.unreadable;
        // Only the user's acknowledgement ends the notice (`settings_reset_acknowledge`).
        settings.settings_reset = self.settings.settings_reset.clone();
        settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        self.settings = settings;
        Ok(())
    }

    /// Remember when the core last asked GitHub for updates (ms since 1970). A failed save
    /// only means the next start checks again.
    pub fn note_update_check(&mut self, now_ms: i64) {
        self.settings.update_last_check_ms = Some(now_ms);
        let _ = self.settings.save(&self.data_dir);
    }

    // ----- biometric unlock (spec 21; the logic is in crate::biometric) --------------------

    /// Open the vault file at `path` with its unlock key: the way of [`Self::vault_open`]
    /// (settings-reset refusal, back-off, mark, epoch, lock file, bindings, audit), only
    /// without the key derivation. Never takes over an older file.
    pub fn vault_open_with_key(&mut self, path: &Path, key: &rm_vault::UnlockKey) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_with_key_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, key)
    }

    /// [`Self::vault_open_with_key`] with the service behind `svc`, as
    /// [`Self::open_outside`]: the back-off runs without its lock.
    pub fn open_with_key_outside<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        key: &rm_vault::UnlockKey,
    ) -> Res<OpenResult> {
        let canonical = canonical_path(path);
        unlock_outside(
            svc,
            |s| s.open_begin(&canonical),
            |plan| {
                std::thread::sleep(plan.delay);
                UnlockedVault::open_above_with_key(path, key, plan.mark, None)
            },
            |s, plan, opened| s.open_finish(path, &canonical, None, plan, opened),
        )
    }

    /// The open vault for biometric enrolment: its file, its mark key ([`mark_key`]) and
    /// what checks the master password against its key. `vault.locked` if none is open.
    pub fn biometric_target(&self) -> Res<(PathBuf, String, rm_vault::KeyCheck)> {
        let v = self.vault()?;
        let canonical = self.mark_path.clone().unwrap_or_else(|| canonical_path(v.path()));
        Ok((v.path().to_path_buf(), mark_key(v.data.vault_id, &canonical), v.key_check()))
    }

    /// Change the biometric enrolments in the settings and write them. The core alone
    /// changes them; `settings_set` keeps them.
    pub fn biometric_update<R>(&mut self, change: impl FnOnce(&mut Settings) -> R) -> (R, std::io::Result<()>) {
        let r = change(&mut self.settings);
        let saved = self.settings.save(&self.data_dir);
        (r, saved)
    }

    /// Where the wrapped unlock keys are kept: `<data dir>/biometric`.
    pub fn biometric_dir(&self) -> PathBuf {
        self.data_dir.join("biometric")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_vault::{ChangeKind, Protocol, Side};
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    struct Fixture {
        _dir: tempfile::TempDir,
        data_dir: PathBuf,
        vault_dir: PathBuf,
        svc: VaultService,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let vault_dir = dir.path().join("vaults");
        fs::create_dir_all(&vault_dir).unwrap();
        let svc = VaultService::new(data_dir.clone(), Some(KdfParams::MIN));
        Fixture { _dir: dir, data_dir, vault_dir, svc }
    }

    impl Fixture {
        fn path(&self) -> PathBuf {
            self.vault_dir.join("main.rmvault")
        }
    }

    /// A vault as RAK 1.1 left it (no `vault_id`), opened by the service; the user declined
    /// the team upgrade (as after "Nein"), so it saves like 1.1 until it is opened again.
    fn unlocked() -> Fixture {
        let mut f = fixture();
        UnlockedVault::create(&f.path(), "master", KdfParams::MIN).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        f.svc.upgrade_declined = true;
        f
    }

    /// A vault created by this version: a team vault (format version 3) from the start.
    fn team() -> Fixture {
        let mut f = fixture();
        f.svc.vault_create(&f.path(), "master").unwrap();
        f
    }

    /// `f`'s vault (made with `unlocked()`) opened again: the upgrade question comes back.
    fn reopened(f: &mut Fixture) {
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
    }

    /// A colleague's RAK (other PC: its own data folder) on the same vault file.
    fn colleague(f: &Fixture) -> VaultService {
        let mut svc = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        svc.vault_open(&f.path(), "master").unwrap();
        svc
    }

    /// Format version in the file header (bytes 8..10).
    fn format_version(p: &Path) -> u16 {
        let b = fs::read(p).unwrap();
        u16::from_le_bytes([b[8], b[9]])
    }

    fn input(name: &str, protocol: Protocol, auth: AuthInput) -> SessionInput {
        SessionInput {
            id: None,
            folder_id: None,
            name: name.into(),
            protocol,
            host: "host.example".into(),
            port: protocol.default_port(),
            username: Some("admin".into()),
            favorite: false,
            notes: "my notes".into(),
            auth,
            options: SessionOptionsDto::default(),
            base_modified_ms: None,
            overwrite: false,
        }
    }

    /// `i` as a change of the existing session `id`.
    fn edited(mut i: SessionInput, id: &str) -> SessionInput {
        i.id = Some(id.into());
        i
    }

    fn ssh(name: &str) -> SessionInput {
        input(name, Protocol::Ssh, keep(AuthKind::None))
    }

    fn pick(id: &str, side: Side) -> PickDto {
        PickDto { kind: RecordKind::Session, key: id.into(), side }
    }

    fn pw(p: &str) -> AuthInput {
        AuthInput { kind: AuthKind::Password, password: Some(p.into()), private_key: None, passphrase: None, credential_id: None }
    }

    fn keep(kind: AuthKind) -> AuthInput {
        AuthInput { kind, password: None, private_key: None, passphrase: None, credential_id: None }
    }

    #[test]
    fn rdp_cert_trust_replaces_old_entry() {
        let mut f = unlocked();
        f.svc.rdp_cert_trust("DC01", 3389, "SHA256:AA").unwrap();
        assert_eq!(f.svc.rdp_cert_check("dc01", 3389, "SHA256:AA").unwrap(), CertStatus::Trusted);
        f.svc.rdp_cert_trust("dc01", 3389, "SHA256:BB").unwrap();
        assert_eq!(f.svc.rdp_cert_known(None, "DC01", 3389).unwrap().shared.as_deref(), Some("SHA256:BB"));
        assert_eq!(f.svc.rdp_cert_known(None, "dc02", 3389).unwrap().shared, None);
        let rdp: Vec<_> =
            f.svc.known_hosts_raw().unwrap().into_iter().filter(|k| k.kind == TrustKind::RdpCert).collect();
        assert_eq!(rdp.len(), 1);
        assert_eq!(rdp[0].fingerprint_sha256, "SHA256:BB");
        assert_eq!(rdp[0].algorithm, "x509");
        // An SSH key on the same host:port is untouched.
        f.svc.known_host_trust("dc01", 3389, "ssh-ed25519", "SHA256:SSH").unwrap();
        f.svc.rdp_cert_trust("dc01", 3389, "SHA256:CC").unwrap();
        assert_eq!(f.svc.known_hosts_raw().unwrap().len(), 2);
    }

    const VM_A: &str = "0a1b2c3d-0000-4000-8000-000000000001";
    const VM_B: &str = "0a1b2c3d-0000-4000-8000-000000000002";

    fn hyperv(name: &str, vm: Option<&str>) -> SessionInput {
        let mut i = input(name, Protocol::HyperV, keep(AuthKind::None));
        i.options.hyperv_vm = vm.map(Into::into);
        i
    }

    #[test]
    fn hyperv_params_use_port_2179_and_vm() {
        let mut f = unlocked();
        let id = f.svc.session_save(hyperv("vm", Some(VM_A))).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!((p.port, p.vm_id.as_deref()), (2179, Some(VM_A)));
        let rdp = f.svc.session_save(input("rdp", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.rdp_params(&rdp, false).unwrap().vm_id, None);
    }

    #[test]
    fn hyperv_without_vm_is_invalid() {
        let mut f = unlocked();
        for vm in [None, Some(""), Some("  "), Some("Win11"), Some("0a1b2c3d-0000-4000-8000-00000000000"), Some("{0a1b2c3d-0000-4000-8000-000000000001}x")] {
            assert_eq!(f.svc.session_save(hyperv("vm", vm)).unwrap_err().code, "input.invalid", "{vm:?}");
        }
        f.svc.session_save(hyperv("ok", Some(&VM_A.to_uppercase()))).unwrap();
        // the VM field is only for Hyper-V sessions
        let mut ssh = ssh("s");
        ssh.options.hyperv_vm = Some(VM_A.into());
        let id = f.svc.session_save(ssh).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().options.hyperv_vm, None);
    }

    #[test]
    fn hyperv_params_apply_the_rdp_options() {
        let mut f = unlocked();
        let mut i = hyperv("vm", Some(VM_A));
        i.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 1280, height: 720 };
        i.options.rdp_color_depth = 16;
        i.options.rdp_clipboard = false;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!(p.resolution, rm_vault::RdpResolution::Fixed { width: 1280, height: 720 });
        assert_eq!((p.color_depth, p.clipboard), (16, false));
    }

    #[test]
    fn hyperv_cert_trust_is_per_host() {
        let mut f = unlocked();
        let a = f.svc.session_save(hyperv("a", Some(VM_A))).unwrap();
        let b = f.svc.session_save(hyperv("b", Some(VM_B))).unwrap();
        let pa = f.svc.rdp_params(&a, false).unwrap();
        let pb = f.svc.rdp_params(&b, false).unwrap();
        assert_eq!((pa.host.as_str(), pa.port), (pb.host.as_str(), pb.port));
        f.svc.rdp_cert_trust(&pa.host, pa.port, "SHA256:HV").unwrap();
        let known = f.svc.rdp_cert_known(Some(&b), &pb.host, pb.port).unwrap();
        assert_eq!(known.status("SHA256:HV"), CertStatus::Trusted, "second VM on the same host does not ask");
        // another port on the same host is another trust entry
        assert_ne!(f.svc.rdp_cert_known(None, &pa.host, 3389).unwrap().status("SHA256:HV"), CertStatus::Trusted);
    }

    #[test]
    fn rdp_params_reads_options_and_password() {
        let mut f = unlocked();
        let mut i = input("dc", Protocol::Rdp, pw("s3cret"));
        i.username = Some("CORP\\alice".into());
        i.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 1280, height: 720 };
        i.options.rdp_color_depth = 16;
        i.options.rdp_clipboard = false;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!(p.host, "host.example");
        assert_eq!(p.port, 3389);
        assert_eq!(p.username, "CORP\\alice");
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("s3cret"));
        assert_eq!(p.resolution, rm_vault::RdpResolution::Fixed { width: 1280, height: 720 });
        assert_eq!(p.color_depth, 16);
        assert!(!p.clipboard);
        assert_eq!(p.session_id.as_deref(), Some(id.as_str()));

        let none = f.svc.session_save(input("dc2", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        assert!(f.svc.rdp_params(&none, false).unwrap().password.is_none());

        let q = f.svc.quick_rdp_params("srv", 3390, Some("bob".into())).unwrap();
        assert_eq!((q.host.as_str(), q.port, q.username.as_str()), ("srv", 3390, "bob"));
        assert!(q.password.is_none() && q.clipboard && q.session_id.is_none());
        assert_eq!(q.resolution, rm_vault::RdpResolution::Fit);
    }

    #[test]
    fn rdp_params_rejects_ssh_session() {
        let mut f = unlocked();
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.rdp_params(&ssh, false).err().unwrap().code, "input.invalid");
    }

    #[test]
    fn vnc_params_reads_options_password_and_tunnel() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("sshpw"))).unwrap();
        let mut i = input("console", Protocol::Vnc, pw("vncpw"));
        i.host = "localhost".into();
        i.options.vnc_quality = rm_vault::VncQuality::Low;
        i.options.vnc_view_only = true;
        i.options.vnc_clipboard = false;
        i.options.vnc_tunnel = Some(jump.clone());
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.vnc_params(&id, false).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("localhost", 5900));
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("vncpw"));
        assert_eq!(p.quality, rm_vault::VncQuality::Low);
        assert!(p.view_only && !p.clipboard);
        let t = p.tunnel.expect("tunnel params");
        assert_eq!((t.host.as_str(), t.port), ("host.example", 22));
        assert_eq!(p.tunnel_name.as_deref(), Some("jump"));
        assert_eq!(p.session_id.as_deref(), Some(id.as_str()));
    }

    #[test]
    fn vnc_params_without_tunnel_session_reports_missing() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("x"))).unwrap();
        let mut i = input("console", Protocol::Vnc, pw("x"));
        i.options.vnc_tunnel = Some(jump.clone());
        let id = f.svc.session_save(i).unwrap();
        f.svc.session_delete(&jump).unwrap();
        assert_eq!(f.svc.vnc_params(&id, false).err().unwrap().code, "vnc.tunnel_session_missing");
        assert_eq!(f.svc.vnc_params(&jump, false).err().unwrap().code, "session.not_found");
    }

    #[test]
    fn ping_target_of_ssh_session_is_host_and_port() {
        let mut f = unlocked();
        let mut i = input("s", Protocol::Ssh, pw("x"));
        i.port = 2222;
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap(), ("host.example".to_string(), 2222));
        // VNC without a tunnel pings the VNC host itself.
        let vnc = f.svc.session_save(input("v", Protocol::Vnc, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.ping_target(&vnc).unwrap(), ("host.example".to_string(), 5900));
    }

    #[test]
    fn ping_target_refuses_serial() {
        let mut f = unlocked();
        let id = f.svc.session_save(serial_input("com", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn ping_target_refuses_tunnelled_vnc() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("x"))).unwrap();
        let mut i = input("console", Protocol::Vnc, keep(AuthKind::None));
        i.options.vnc_tunnel = Some(jump);
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn ping_target_unknown_session_fails() {
        let f = unlocked();
        let unknown = "0a1b2c3d-0000-4000-8000-0000000000ff";
        assert_eq!(f.svc.ping_target(unknown).unwrap_err().code, "session.not_found");
        assert_eq!(f.svc.ping_target("not-a-uuid").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn session_save_rejects_tunnel_to_non_ssh_session() {
        let mut f = unlocked();
        let rdp = f.svc.session_save(input("dc", Protocol::Rdp, pw("x"))).unwrap();
        let mut i = input("console", Protocol::Vnc, pw("x"));
        i.options.vnc_tunnel = Some(rdp);
        assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid");
        let mut j = input("console", Protocol::Vnc, pw("x"));
        j.options.vnc_tunnel = Some(Uuid::new_v4().to_string());
        assert_eq!(f.svc.session_save(j).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn quick_vnc_params_defaults() {
        let f = unlocked();
        let p = f.svc.quick_vnc_params("server", 5901).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("server", 5901));
        assert!(p.password.is_none() && p.tunnel.is_none() && !p.view_only && p.clipboard);
        assert_eq!(p.quality, rm_vault::VncQuality::High);
    }

    #[test]
    fn session_save_rejects_odd_width_and_depth_8() {
        let mut f = unlocked();
        let mut odd = input("dc", Protocol::Rdp, pw("x"));
        odd.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 1281, height: 720 };
        assert_eq!(f.svc.session_save(odd).unwrap_err().code, "input.invalid");
        let mut small = input("dc", Protocol::Rdp, pw("x"));
        small.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 100, height: 720 };
        assert_eq!(f.svc.session_save(small).unwrap_err().code, "input.invalid");
        let mut depth = input("dc", Protocol::Rdp, pw("x"));
        depth.options.rdp_color_depth = 8;
        assert_eq!(f.svc.session_save(depth).unwrap_err().code, "input.invalid");
        let mut ok = input("dc", Protocol::Rdp, pw("x"));
        ok.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 8192, height: 200 };
        ok.options.rdp_color_depth = 24;
        assert!(f.svc.session_save(ok).is_ok());
    }

    // ----- Serial (plan 14, task 3) ------------------------------------------------------

    fn serial_input(name: &str, auth: AuthInput) -> SessionInput {
        SessionInput { host: String::new(), port: 0, username: None, ..input(name, Protocol::Serial, auth) }
    }

    fn ports(names: &[&str]) -> Vec<crate::serial::ports::PortInfo> {
        names.iter().map(|n| crate::serial::ports::PortInfo { name: (*n).into(), label: None }).collect()
    }

    #[test]
    fn serial_session_with_empty_host_saves() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.summary.host.as_str(), d.summary.port), ("", 0));
        // other protocols still need a host and a port
        let mut bad = input("x", Protocol::Ssh, keep(AuthKind::None));
        bad.host = String::new();
        assert_eq!(f.svc.session_save(bad).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_port_lives_in_settings_not_vault() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.serial_set_port(&id, "/dev/cu.rak-test").unwrap();
        let settings = fs::read_to_string(f.data_dir.join("settings.json")).unwrap();
        assert!(settings.contains("/dev/cu.rak-test"), "{settings}");
        let bytes = format!("{:?}", UnlockedVault::open(&f.path(), "master").unwrap().data);
        assert!(!bytes.contains("/dev/cu.rak-test"));
        assert!(!fs::read(f.path()).unwrap().windows(16).any(|w| w == b"/dev/cu.rak-test"));
        // it is this PC's: the colleague's PC knows nothing of it
        f.svc.set_port_lister(|| ports(&["/dev/cu.rak-test"]));
        assert_eq!(f.svc.serial_params(&id).unwrap().port, "/dev/cu.rak-test");
        assert_eq!(colleague(&f).serial_params(&id).unwrap_err().code, "serial.port_needed");
        // empty forgets it; another protocol has none
        f.svc.serial_set_port(&id, "").unwrap();
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_set_port(&ssh, "COM1").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_get_port_shows_this_pcs_port_for_the_editor() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.serial_get_port(&id).unwrap(), None);
        f.svc.serial_set_port(&id, "COM7").unwrap();
        // also while the adapter is unplugged: the editor marks it, connecting asks
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_get_port(&id).unwrap().as_deref(), Some("COM7"));
        assert_eq!(colleague(&f).serial_get_port(&id).unwrap(), None);
        f.svc.serial_set_port(&id, "").unwrap();
        assert_eq!(f.svc.serial_get_port(&id).unwrap(), None);
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_get_port(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_port_also_works_in_a_vault_without_vault_id() {
        let mut f = unlocked();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.set_port_lister(|| ports(&["/dev/cu.a"]));
        f.svc.serial_set_port(&id, "/dev/cu.a").unwrap();
        let p = f.svc.serial_params(&id).unwrap();
        assert_eq!(p.port, "/dev/cu.a");
        assert_eq!(p.line, rm_vault::SerialLine::default());
    }

    #[test]
    fn serial_connect_without_port_asks() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.set_port_lister(|| ports(&["/dev/cu.a"]));
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_params(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_params_uses_this_pcs_port_even_when_not_listed() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.serial_set_port(&id, "COM9").unwrap();
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_params(&id).unwrap().port, "COM9");
        // the colleague's PC has no port of its own
        assert_eq!(colleague(&f).serial_params(&id).unwrap_err().code, "serial.port_needed");
    }

    #[test]
    fn serial_params_without_a_port_asks() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
    }

    #[test]
    fn serial_send_password_skips_target_check() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", pw("geheim"))).unwrap();
        // this PC confirmed nothing: a network session would ask now
        f.svc.settings.personal.clear();
        assert!(f.svc.check_binding(Uuid::parse_str(&id).unwrap()).is_err());
        assert_eq!(f.svc.serial_password(&id).unwrap().as_str(), "geheim");
        let none = f.svc.session_save(serial_input("leer", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.serial_password(&none).unwrap_err().code, "serial.no_password");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_password(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn telnet_params_only_for_telnet() {
        let mut f = unlocked();
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.telnet_params(&ssh, 80, 24, false).unwrap_err().code, "input.invalid");
        let mut i = input("t", Protocol::Telnet, pw("x"));
        i.port = 2323;
        i.options.charset = rm_vault::Charset::Latin1;
        let tel = f.svc.session_save(i).unwrap();
        let p = f.svc.telnet_params(&tel, 100, 30, false).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.cols, p.rows), ("host.example", 2323, 100, 30));
        assert_eq!(p.charset, rm_vault::Charset::Latin1);
        let q = f.svc.quick_telnet_params("router", 23, 80, 24).unwrap();
        assert_eq!((q.host.as_str(), q.port, q.charset), ("router", 23, rm_vault::Charset::Utf8));
        f.svc.vault_lock();
        assert_eq!(f.svc.telnet_params(&tel, 80, 24, false).unwrap_err().code, "vault.locked");
        assert_eq!(f.svc.quick_telnet_params("h", 23, 80, 24).unwrap_err().code, "vault.locked");
    }

    #[test]
    fn ack_insecure_is_persisted_and_not_overwritten_by_save() {
        let mut f = unlocked();
        let tel = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        assert!(!f.svc.session_get(&tel).unwrap().options.insecure_ack);
        f.svc.session_ack_insecure(&tel).unwrap();
        assert!(f.svc.session_get(&tel).unwrap().options.insecure_ack);
        let mut again = input("t2", Protocol::Telnet, keep(AuthKind::Password));
        again.id = Some(tel.clone());
        again.options.insecure_ack = false;
        f.svc.session_save(again).unwrap();
        assert!(f.svc.session_get(&tel).unwrap().options.insecure_ack, "the editor cannot reset it");
        let p = f.vault_dir.join("main.rmvault");
        assert!(UnlockedVault::open(&p, "master").unwrap().data.sessions[0].options.insecure_ack);
    }

    #[test]
    fn telnet_password_only_when_stored() {
        let mut f = unlocked();
        let with = f.svc.session_save(input("a", Protocol::Telnet, pw("secret"))).unwrap();
        assert_eq!(f.svc.telnet_password(&with, "host.example", 23).unwrap().as_str(), "secret");
        let without = f.svc.session_save(input("b", Protocol::Telnet, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.telnet_password(&without, "host.example", 23).unwrap_err().code, "telnet.no_password");
        let ssh = f.svc.session_save(input("c", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.telnet_password(&ssh, "host.example", 22).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn telnet_password_refuses_when_target_changed() {
        // A tab still connected to the old host must never get the password meant for the new one.
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Telnet, pw("old"))).unwrap();
        assert!(f.svc.telnet_password(&id, "host.example", 23).is_ok());
        let mut edited = input("a", Protocol::Telnet, pw("new"));
        edited.id = Some(id.clone());
        edited.host = "other.example".into();
        f.svc.session_save(edited).unwrap();
        assert_eq!(f.svc.telnet_password(&id, "host.example", 23).unwrap_err().code, "telnet.session_changed");
        assert_eq!(f.svc.telnet_password(&id, "other.example", 23).unwrap().as_str(), "new");
        assert_eq!(f.svc.telnet_password(&id, "other.example", 2323).unwrap_err().code, "telnet.session_changed");
    }

    #[test]
    fn ack_is_reset_when_target_changes() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        f.svc.session_ack_insecure(&id).unwrap();
        let resave = |host: &str, port: u16| {
            let mut i = input("t", Protocol::Telnet, keep(AuthKind::Password));
            i.id = Some(id.clone());
            i.host = host.into();
            i.port = port;
            i
        };
        f.svc.session_save(resave("host.example", 23)).unwrap();
        assert!(f.svc.session_get(&id).unwrap().options.insecure_ack, "same target: kept");
        f.svc.session_save(resave("other.example", 23)).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().options.insecure_ack, "new host: warn again");
        f.svc.session_ack_insecure(&id).unwrap();
        f.svc.session_save(resave("other.example", 2323)).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().options.insecure_ack, "new port: warn again");
    }

    #[test]
    fn connect_params_accepts_sftp_sessions() {
        let mut f = unlocked();
        let files = f.svc.session_save(input("files", Protocol::Sftp, pw("x"))).unwrap();
        assert!(f.svc.connect_params(&files, 80, 24, false).is_ok());
        for p in [Protocol::Rdp, Protocol::Telnet, Protocol::Vnc] {
            let id = f.svc.session_save(input("other", p, pw("x"))).unwrap();
            assert_eq!(f.svc.connect_params(&id, 80, 24, false).unwrap_err().code, "input.invalid");
        }
    }

    #[test]
    fn connect_params_requires_unlocked_and_ssh_protocol() {
        let mut f = unlocked();
        let rdp = f.svc.session_save(input("dc", Protocol::Rdp, pw("x"))).unwrap();
        assert_eq!(f.svc.connect_params(&rdp, 80, 24, false).unwrap_err().code, "input.invalid");
        let ssh = f.svc.session_save(input("web", Protocol::Ssh, pw("x"))).unwrap();
        assert!(f.svc.connect_params(&ssh, 80, 24, false).is_ok());
        f.svc.vault_lock();
        assert_eq!(f.svc.connect_params(&ssh, 80, 24, false).unwrap_err().code, "vault.locked");
        assert_eq!(f.svc.quick_params("h", 22, None, 80, 24).unwrap_err().code, "vault.locked");
    }

    #[test]
    fn connect_params_copies_credentials() {
        let mut f = unlocked();
        let mut i = input("web", Protocol::Ssh, pw("pw"));
        i.options.legacy_algorithms = true;
        i.options.charset = rm_vault::Charset::Latin1;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.connect_params(&id, 100, 30, false).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str()), ("host.example", 22, "admin"));
        assert_eq!((p.cols, p.rows), (100, 30));
        assert!(p.legacy && p.can_save);
        assert_eq!(p.charset, rm_vault::Charset::Latin1);
        match &p.auth {
            Auth::Password { password } => assert_eq!(password.expose(), "pw"),
            _ => panic!(),
        }
        // the copy is independent of the vault
        f.svc.vault_lock();
        drop(p);
    }

    #[test]
    fn quick_params_have_no_credentials_and_cannot_save() {
        let f = unlocked();
        let p = f.svc.quick_params("Web01", 2222, Some("root".into()), 80, 24).unwrap();
        assert!(matches!(p.auth, Auth::None));
        assert!(!p.can_save);
        assert_eq!((p.host.as_str(), p.port, p.username.as_str()), ("Web01", 2222, "root"));
        let p = f.svc.quick_params("h", 22, None, 80, 24).unwrap();
        assert!(!p.username.is_empty(), "falls back to the OS user name");
    }

    #[test]
    fn password_saving_is_never_offered_for_key_or_agent_sessions() {
        let mut f = unlocked();
        let key = AuthInput {
            kind: AuthKind::Key,
            password: None,
            private_key: Some("-----BEGIN KEY-----".into()),
            passphrase: None,
            credential_id: None,
        };
        let k = f.svc.session_save(input("k", Protocol::Ssh, key)).unwrap();
        let a = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        assert!(!f.svc.connect_params(&k, 80, 24, false).unwrap().can_save);
        assert!(!f.svc.connect_params(&a, 80, 24, false).unwrap().can_save);
        assert_eq!(f.svc.session_store_password(&k, "pw").unwrap_err().code, "input.invalid");
        // the key is still there
        assert_eq!(f.svc.reveal_secret(&k, SecretField::PrivateKey).unwrap().expose(), "-----BEGIN KEY-----");
    }

    #[test]
    fn store_password_switches_auth_to_password() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_store_password(&id, "new-pw").unwrap();
        assert_eq!(f.svc.reveal_secret(&id, SecretField::Password).unwrap().expose(), "new-pw");
        assert_eq!(f.svc.session_get(&id).unwrap().summary.auth_kind, AuthKind::Password);
    }

    #[test]
    fn trust_is_persisted_and_does_not_overwrite_changed_key() {
        use crate::hostkeys::HostKeyStatus;
        let mut f = unlocked();
        f.svc.known_host_trust("Web01", 22, "ssh-ed25519", "SHA256:a").unwrap();
        assert_eq!(f.svc.known_host_check("web01", 22, "ssh-ed25519", "SHA256:a").unwrap(), HostKeyStatus::Trusted);
        assert_eq!(
            f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:b").unwrap_err().code,
            "input.invalid"
        );
        let list = f.svc.known_hosts_list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].host, "web01");
        assert_eq!(list[0].fingerprint, "SHA256:a");
        // persisted
        let p = f.vault_dir.join("main.rmvault");
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.known_hosts.len(), 1);
        f.svc.known_host_delete(&list[0].id).unwrap();
        assert!(f.svc.known_hosts_list().unwrap().is_empty());
    }

    #[test]
    fn known_host_target_finds_host_and_port() {
        let mut f = unlocked();
        f.svc.known_host_trust("Web01", 2222, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        assert_eq!(f.svc.known_host_target(&id).unwrap(), ("web01".to_string(), 2222));
        assert_eq!(f.svc.known_host_target(&Uuid::new_v4().to_string()).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.known_host_target("kein-uuid").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn known_host_delete_after_lock_fails_cleanly() {
        // The vault locks while the native question is open: the delete must fail, not vanish.
        let mut f = unlocked();
        f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        f.svc.vault_lock();
        assert_eq!(f.svc.known_host_delete(&id).unwrap_err().code, "vault.locked");
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.known_hosts_list().unwrap().len(), 1, "the entry is still there");
    }

    #[test]
    fn session_options_are_saved_and_validated() {
        let mut f = unlocked();
        let mut i = input("a", Protocol::Ssh, keep(AuthKind::None));
        i.options = SessionOptionsDto {
            legacy_algorithms: true,
            font_size: 18,
            theme: rm_vault::TerminalTheme::Solarized,
            charset: rm_vault::Charset::Latin1,
            insecure_ack: false,
            ..Default::default()
        };
        let id = f.svc.session_save(i).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert!(d.options.legacy_algorithms);
        assert_eq!(d.options.font_size, 18);
        assert_eq!(d.options.charset, rm_vault::Charset::Latin1);

        let mut bad = input("b", Protocol::Ssh, keep(AuthKind::None));
        bad.options.font_size = 99;
        assert_eq!(f.svc.session_save(bad).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn create_reports_status_and_remembers_vault() {
        let f = unlocked();
        let st = f.svc.vault_status();
        assert!(st.unlocked);
        assert_eq!(st.name.as_deref(), Some("main"));
        assert_eq!(f.svc.settings_get().recent_vaults.len(), 1);
        assert!(lockfile::read(&f.vault_dir.join("main.rmvault")).is_some());
    }

    #[test]
    fn tree_json_never_contains_secrets() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw("PwXyz!"))).unwrap();
        let key = AuthInput {
            kind: AuthKind::Key,
            password: None,
            private_key: Some("-----BEGIN KEY-----".into()),
            passphrase: Some("PpQ".into()),
            credential_id: None,
        };
        let id2 = f.svc.session_save(input("b", Protocol::Ssh, key)).unwrap();
        let json = serde_json::to_string(&f.svc.tree().unwrap()).unwrap()
            + &serde_json::to_string(&f.svc.session_get(&id).unwrap()).unwrap()
            + &serde_json::to_string(&f.svc.session_get(&id2).unwrap()).unwrap();
        for s in ["PwXyz!", "-----BEGIN KEY-----", "PpQ"] {
            assert!(!json.contains(s), "{s} leaked");
        }
        let d = f.svc.session_get(&id2).unwrap();
        assert!(d.has_private_key && d.has_passphrase && !d.has_password);
        assert_eq!(d.summary.auth_kind, AuthKind::Key);
        assert_eq!(d.notes, "my notes");
    }

    #[test]
    fn save_with_unchanged_password_keeps_it() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw("old-pw"))).unwrap();
        let mut edit = input("renamed", Protocol::Ssh, keep(AuthKind::Password));
        edit.id = Some(id.clone());
        f.svc.session_save(edit).unwrap();
        assert_eq!(f.svc.reveal_secret(&id, SecretField::Password).unwrap().expose(), "old-pw");
        assert_eq!(f.svc.session_get(&id).unwrap().summary.name, "renamed");
    }

    #[test]
    fn empty_string_clears_password() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw("old-pw"))).unwrap();
        let mut edit = input("a", Protocol::Ssh, pw(""));
        edit.id = Some(id.clone());
        f.svc.session_save(edit).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().has_password);
        assert_eq!(f.svc.reveal_secret(&id, SecretField::Password).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn switching_auth_kind_drops_old_secret() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw("old-pw"))).unwrap();
        let mut edit = input("a", Protocol::Ssh, keep(AuthKind::Agent));
        edit.id = Some(id.clone());
        f.svc.session_save(edit).unwrap();
        assert_eq!(f.svc.reveal_secret(&id, SecretField::Password).unwrap_err().code, "input.invalid");
        // and switching back without a new value does not resurrect it
        let mut back = input("a", Protocol::Ssh, keep(AuthKind::Password));
        back.id = Some(id.clone());
        f.svc.session_save(back).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().has_password);
    }

    #[test]
    fn invalid_input_is_rejected() {
        let mut f = unlocked();
        let mut bad_port = input("a", Protocol::Ssh, keep(AuthKind::None));
        bad_port.port = 0;
        let mut no_host = input("a", Protocol::Ssh, keep(AuthKind::None));
        no_host.host = "  ".into();
        let no_name = input(" ", Protocol::Ssh, keep(AuthKind::None));
        let key_for_rdp = input("a", Protocol::Rdp, keep(AuthKind::Key));
        let agent_for_vnc = input("a", Protocol::Vnc, keep(AuthKind::Agent));
        let mut unknown_folder = input("a", Protocol::Ssh, keep(AuthKind::None));
        unknown_folder.folder_id = Some(Uuid::new_v4().to_string());
        for i in [bad_port, no_host, no_name, key_for_rdp, agent_for_vnc, unknown_folder] {
            assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid");
        }
    }

    #[test]
    fn changes_are_persisted_immediately() {
        let mut f = unlocked();
        f.svc.session_save(input("a", Protocol::Rdp, pw("x"))).unwrap();
        let p = f.vault_dir.join("main.rmvault");
        let v = UnlockedVault::open(&p, "master").unwrap();
        assert_eq!(v.data.sessions.len(), 1);
    }

    #[test]
    fn folder_delete_moves_children_to_parent() {
        let mut f = unlocked();
        let top = f.svc.folder_save(None, None, "Top".into(), None, None).unwrap();
        let mid = f.svc.folder_save(None, Some(top.clone()), "Mid".into(), None, None).unwrap();
        let low = f.svc.folder_save(None, Some(mid.clone()), "Low".into(), None, None).unwrap();
        let mut s = input("a", Protocol::Ssh, keep(AuthKind::None));
        s.folder_id = Some(mid.clone());
        let sid = f.svc.session_save(s).unwrap();
        f.svc.folder_delete(&mid).unwrap();
        let t = f.svc.tree().unwrap();
        assert!(t.folders.iter().all(|x| x.id != mid));
        assert_eq!(t.folders.iter().find(|x| x.id == low).unwrap().parent_id.as_deref(), Some(top.as_str()));
        assert_eq!(t.sessions.iter().find(|x| x.id == sid).unwrap().folder_id.as_deref(), Some(top.as_str()));
    }

    #[test]
    fn folder_save_accepts_known_keys_and_rejects_others() {
        let mut f = unlocked();
        let id = f.svc.folder_save(None, None, "A".into(), Some("cloud".into()), Some("teal".into())).unwrap();
        let tree = f.svc.tree().unwrap();
        assert_eq!((tree.folders[0].icon.as_deref(), tree.folders[0].color.as_deref()), (Some("cloud"), Some("teal")));
        for (icon, color) in [(Some("bogus"), None), (None, Some("pink")), (Some("Cloud"), None)] {
            let r = f.svc.folder_save(Some(id.clone()), None, "A".into(), icon.map(String::from), color.map(String::from));
            assert_eq!(r.unwrap_err().code, "input.invalid");
        }
        assert_eq!(f.svc.folder_save(None, None, "B".into(), Some("bogus".into()), None).unwrap_err().code, "input.invalid");
        // None clears.
        f.svc.folder_save(Some(id), None, "A".into(), None, None).unwrap();
        let tree = f.svc.tree().unwrap();
        assert_eq!((tree.folders[0].icon.clone(), tree.folders[0].color.clone()), (None, None));
    }

    #[test]
    fn a_name_of_invisible_characters_only_is_refused() {
        // `clean_name` empties it, as export and import do.
        let mut f = team();
        assert_eq!(f.svc.session_save(ssh("\u{200B}")).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.folder_save(None, None, "\u{200B}".into(), None, None).unwrap_err().code, "input.invalid");
        let tree = f.svc.tree().unwrap();
        assert!(tree.sessions.is_empty() && tree.folders.is_empty());
    }

    #[test]
    fn a_name_of_noncharacters_only_is_refused() {
        // The export's XML drops U+FFFE and U+FFFF: such a name would be written as `name=""`.
        let mut f = team();
        assert_eq!(f.svc.session_save(ssh("\u{FFFF}")).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.folder_save(None, None, "\u{FFFF}".into(), None, None).unwrap_err().code, "input.invalid");
        let tree = f.svc.tree().unwrap();
        assert!(tree.sessions.is_empty() && tree.folders.is_empty());
    }

    #[test]
    fn folder_save_keeps_unknown_stored_key_when_unchanged() {
        let mut f = unlocked();
        let id = f.svc.folder_save(None, None, "A".into(), None, None).unwrap();
        let uid = parse_id(&id).unwrap();
        {
            let fo = f.svc.vault_mut().unwrap().data.folders.iter_mut().find(|x| x.id == uid).unwrap();
            fo.icon = Some("future-icon".into());
            fo.color = Some("future-color".into());
        }
        f.svc
            .folder_save(Some(id.clone()), None, "Renamed".into(), Some("future-icon".into()), Some("future-color".into()))
            .unwrap();
        let t = f.svc.tree().unwrap();
        assert_eq!((t.folders[0].icon.as_deref(), t.folders[0].color.as_deref()), (Some("future-icon"), Some("future-color")));
        // Another unknown value is still refused.
        let r = f.svc.folder_save(Some(id), None, "Renamed".into(), Some("other-future".into()), None);
        assert_eq!(r.unwrap_err().code, "input.invalid");
    }

    #[test]
    fn tree_dto_carries_icon_and_color() {
        let mut f = unlocked();
        f.svc.folder_save(None, None, "A".into(), Some("lab".into()), Some("red".into())).unwrap();
        f.svc.folder_save(None, None, "B".into(), None, None).unwrap();
        let t = f.svc.tree().unwrap();
        let a = t.folders.iter().find(|x| x.name == "A").unwrap();
        assert_eq!((a.icon.as_deref(), a.color.as_deref()), (Some("lab"), Some("red")));
        let json = serde_json::to_value(a).unwrap();
        assert_eq!(json["icon"], "lab");
        assert_eq!(json["color"], "red");
    }

    #[test]
    fn folder_cannot_become_its_own_descendant() {
        let mut f = unlocked();
        let a = f.svc.folder_save(None, None, "A".into(), None, None).unwrap();
        let b = f.svc.folder_save(None, Some(a.clone()), "B".into(), None, None).unwrap();
        assert_eq!(f.svc.folder_save(Some(a.clone()), Some(b), "A".into(), None, None).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.folder_save(Some(a.clone()), Some(a), "A".into(), None, None).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn folder_save_with_a_cycle_in_the_data_does_not_hang() {
        let mut f = team();
        let a = parse_id(&f.svc.folder_save(None, None, "A".into(), None, None).unwrap()).unwrap();
        let b = parse_id(&f.svc.folder_save(None, None, "B".into(), None, None).unwrap()).unwrap();
        let c = f.svc.folder_save(None, None, "C".into(), None, None).unwrap();
        // Data with a loop (as a merge of crossing moves could write it before the fix).
        for (id, parent) in [(a, b), (b, a)] {
            f.svc.vault_mut().unwrap().data.folders.iter_mut().find(|x| x.id == id).unwrap().parent = Some(parent);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = f.svc.folder_save(Some(c), Some(a.to_string()), "C".into(), None, None);
            let _ = tx.send(r.map_err(|e| e.code));
        });
        let r = rx.recv_timeout(Duration::from_secs(10)).expect("folder_save hangs on a loop");
        assert_eq!(r.unwrap_err(), "input.invalid");
    }

    #[test]
    fn session_move_and_delete() {
        let mut f = unlocked();
        let folder = f.svc.folder_save(None, None, "F".into(), None, None).unwrap();
        let id = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_move(&id, Some(folder.clone())).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().summary.folder_id, Some(folder));
        f.svc.session_delete(&id).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap_err().code, "session.not_found");
    }

    #[test]
    fn duplicate_copies_credentials_with_new_id() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("web", Protocol::Ssh, pw("dup-pw"))).unwrap();
        let copy = f.svc.session_duplicate(&id).unwrap();
        assert_ne!(copy, id);
        assert_eq!(f.svc.session_get(&copy).unwrap().summary.name, "web (2)");
        assert_eq!(f.svc.reveal_secret(&copy, SecretField::Password).unwrap().expose(), "dup-pw");
    }

    #[test]
    fn operations_when_locked_return_vault_locked() {
        let mut f = unlocked();
        f.svc.vault_lock();
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(f.svc.tree().unwrap_err().code, "vault.locked");
        assert_eq!(
            f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap_err().code,
            "vault.locked"
        );
        assert!(lockfile::read(&f.vault_dir.join("main.rmvault")).is_none());
    }

    #[test]
    fn opening_second_vault_locks_first() {
        let mut f = unlocked();
        let a = f.vault_dir.join("main.rmvault");
        let b = f.vault_dir.join("second.rmvault");
        f.svc.vault_create(&b, "other").unwrap();
        f.svc.vault_open(&a, "master").unwrap();
        f.svc.vault_open(&b, "other").unwrap();
        assert!(lockfile::read(&a).is_none());
        assert_eq!(f.svc.vault_status().path.as_deref(), Some(b.to_string_lossy().as_ref()));
    }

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

    /// Lock the vault, put `lock` as its lock file and unlock again: what does unlocking say?
    fn reopen_with_lock(lock: &str) -> (Fixture, Option<LockHolderDto>) {
        let mut f = unlocked();
        let p = f.path();
        f.svc.vault_lock();
        fs::write(lockfile::lock_path(&p), lock).unwrap();
        let h = f.svc.vault_open(&p, "master").unwrap().lock_holder;
        (f, h)
    }

    #[test]
    fn open_reports_a_two_line_lock_as_legacy_with_the_file_time() {
        let mut f = unlocked();
        let p = f.path();
        f.svc.vault_lock();
        fs::write(lockfile::lock_path(&p), "OTHER-PC\n4242\n").unwrap();
        let written = lockfile::modified_ms(&p);
        let h = f.svc.vault_open(&p, "master").unwrap().lock_holder.unwrap();
        assert_eq!((h.host.as_str(), h.pid, h.state, h.at), ("OTHER-PC", 4242, LockState::Legacy, written));
        assert!(written.is_some());
    }

    #[test]
    fn open_reports_a_fresh_foreign_lock_as_open() {
        let (_f, h) = reopen_with_lock(&format!("OTHER-PC\n4242\n{}\n", rm_vault::now_ms()));
        let h = h.unwrap();
        assert_eq!((h.host.as_str(), h.state), ("OTHER-PC", LockState::Open));
        assert!(h.at.is_some());
    }

    #[test]
    fn open_reports_an_old_foreign_lock_as_stale() {
        let at = rm_vault::now_ms() - 20 * 60 * 1000;
        let (_f, h) = reopen_with_lock(&format!("OTHER-PC\n4242\n{at}\n"));
        let h = h.unwrap();
        assert_eq!((h.state, h.at), (LockState::Stale, Some(at)));
    }

    #[test]
    fn open_writes_its_own_lock_with_a_time() {
        let (f, _) = reopen_with_lock("OTHER-PC\n4242\n");
        let h = lockfile::read(&f.path()).unwrap();
        assert_eq!(h.host, lock_host());
        assert!(h.at.is_some());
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
    fn lock_target_follows_lock_and_unlock() {
        let mut f = unlocked();
        assert_eq!(f.svc.lock_target(), Some(f.path()));
        f.svc.vault_lock();
        assert_eq!(f.svc.lock_target(), None);
    }

    #[test]
    fn wrong_password_counts_failures_and_success_resets() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        f.svc.vault_lock();
        assert_eq!(f.svc.vault_open(&p, "wrong").unwrap_err().code, "vault.wrong_password");
        assert_eq!(f.svc.failed_attempts(), 1);
        f.svc.vault_open(&p, "master").unwrap();
        assert_eq!(f.svc.failed_attempts(), 0);
    }

    /// Run `f` as if while the next key is derived on this thread: right after the derivation,
    /// before the service lock is taken again.
    fn while_next_derivation(f: impl FnOnce() + 'static) {
        WHILE_DERIVING.with(|w| w.borrow_mut().push(Box::new(f)));
    }

    type Shared = std::sync::Arc<std::sync::Mutex<VaultService>>;

    /// `f`'s service behind a lock, as the app holds it; with the vault's path.
    fn shared(f: Fixture) -> (Shared, PathBuf, tempfile::TempDir) {
        let path = f.path();
        (std::sync::Arc::new(std::sync::Mutex::new(f.svc)), path, f._dir)
    }

    /// While the next key is derived: the service lock is free, and the vault is (not) open.
    fn probe(svc: &Shared, unlocked: bool) {
        let s = svc.clone();
        while_next_derivation(move || {
            let svc = s.try_lock().expect("the service lock is free while the key is derived");
            assert_eq!(svc.vault_status().unlocked, unlocked);
        });
    }

    #[test]
    fn keys_are_derived_without_the_service_lock() {
        let (svc, path, dir) = shared(team());
        let lock = || svc.lock().unwrap();
        probe(&svc, true);
        VaultService::reload_outside(lock, "master").unwrap();
        probe(&svc, true);
        VaultService::change_password_outside(lock, "master", "neu").unwrap();
        // An open locks the vault first; the old one is gone while the new one is derived.
        probe(&svc, false);
        VaultService::open_outside(lock, &path, "neu", None).unwrap();
        // A colleague changes the master password; this PC continues with the new one.
        let mut colleague = VaultService::new(dir.path().join("data-colleague"), Some(KdfParams::MIN));
        colleague.vault_open(&path, "neu").unwrap();
        colleague.vault_change_password("neu", "drei").unwrap();
        probe(&svc, true);
        VaultService::reopen_outside(lock, "drei").unwrap();
        WHILE_DERIVING.with(|w| assert!(w.borrow().is_empty(), "every step derived once"));
        lock().session_save(ssh("web")).unwrap();
        assert_eq!(UnlockedVault::open(&path, "drei").unwrap().data.sessions.len(), 1);
    }

    #[test]
    fn a_vault_opened_while_the_key_is_derived_stays_open() {
        let (svc, path, dir) = shared(team());
        svc.lock().unwrap().vault_lock();
        let other = dir.path().join("vaults").join("other.rmvault");
        let (s, o) = (svc.clone(), other.clone());
        while_next_derivation(move || {
            s.lock().unwrap().vault_create(&o, "zwei").unwrap();
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "master", None).unwrap_err();
        assert_eq!(e.code, "vault.changed_meanwhile");
        let svc = svc.lock().unwrap();
        assert_eq!(svc.vault_status().path.map(PathBuf::from), Some(other));
        assert_eq!(svc.failed_attempts(), 0);
    }

    #[test]
    fn a_mark_raised_while_the_key_is_derived_is_checked_again() {
        let mut f = team();
        let (id, floor) = (f.svc.vault().unwrap().data.vault_id, f.svc.vault().unwrap().floor());
        f.svc.vault_lock();
        let (svc, path, _dir) = shared(f);
        let (s, key) = (svc.clone(), mark_key(id, &canonical_path(&path)));
        // Another window of this PC saw a newer state of the file meanwhile.
        while_next_derivation(move || {
            s.lock().unwrap().settings.raise_mark(key, Floor { revision: floor.revision + 5, ..floor });
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "master", None).unwrap_err();
        assert_eq!(e.code, "vault.rolled_back");
        let svc = svc.lock().unwrap();
        assert!(!svc.vault_status().unlocked);
        assert_eq!(svc.failed_attempts(), 0, "no password was wrong");
    }

    #[test]
    fn a_save_while_a_reload_derives_its_key_is_read_again() {
        let (svc, _path, _dir) = shared(team());
        let s = svc.clone();
        while_next_derivation(move || {
            s.lock().unwrap().session_save(ssh("web")).unwrap();
        });
        VaultService::reload_outside(|| svc.lock().unwrap(), "master").unwrap();
        assert_eq!(svc.lock().unwrap().tree().unwrap().sessions.len(), 1, "the state after the save");
    }

    #[test]
    fn a_save_while_the_new_key_is_derived_is_kept_by_the_password_change() {
        let (svc, path, _dir) = shared(team());
        let s = svc.clone();
        while_next_derivation(move || {
            s.lock().unwrap().session_save(ssh("web")).unwrap();
        });
        VaultService::change_password_outside(|| svc.lock().unwrap(), "master", "neu").unwrap();
        assert_eq!(UnlockedVault::open(&path, "neu").unwrap().data.sessions.len(), 1);
        assert!(UnlockedVault::open(&path, "master").is_err());
    }

    #[test]
    fn a_lock_while_the_key_is_derived_wins() {
        for step in ["reload", "reopen", "change_password"] {
            let (svc, _path, _dir) = shared(team());
            let s = svc.clone();
            while_next_derivation(move || s.lock().unwrap().vault_lock());
            let lock = || svc.lock().unwrap();
            let r = match step {
                "reload" => VaultService::reload_outside(lock, "master"),
                "reopen" => VaultService::reopen_outside(lock, "master"),
                _ => VaultService::change_password_outside(lock, "master", "neu"),
            };
            assert_eq!(r.unwrap_err().code, "vault.locked", "{step}");
            assert!(!svc.lock().unwrap().vault_status().unlocked, "{step}");
        }
    }

    #[test]
    fn a_wrong_password_counts_even_if_another_vault_was_opened_meanwhile() {
        let (svc, path, dir) = shared(team());
        svc.lock().unwrap().vault_lock();
        let (s, o) = (svc.clone(), dir.path().join("vaults").join("other.rmvault"));
        while_next_derivation(move || {
            s.lock().unwrap().vault_create(&o, "zwei").unwrap();
        });
        let e = VaultService::open_outside(|| svc.lock().unwrap(), &path, "falsch", None).unwrap_err();
        assert_eq!(e.code, "vault.wrong_password");
        assert_eq!(svc.lock().unwrap().failed_attempts(), 1);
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

    #[test]
    fn change_password_requires_old_password() {
        let mut f = unlocked();
        assert_eq!(f.svc.vault_change_password("wrong", "neu").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_change_password("master", "neu").unwrap();
        let p = f.vault_dir.join("main.rmvault");
        assert!(UnlockedVault::open(&p, "neu").is_ok());
    }

    #[test]
    fn conflict_then_save_as_copy_keeps_unsaved_changes() {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        // someone else writes the file
        let mut other = UnlockedVault::open(&p, "master").unwrap();
        other.data.folders.push(Folder { id: Uuid::new_v4(), parent: None, name: "x".into(), modified_ms: 0, modified_by: None, icon: None, color: None });
        other.save().unwrap();
        let err = f.svc.session_save(input("mine", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.conflict");
        let copy = f.vault_dir.join("copy.rmvault");
        f.svc.vault_save_as_copy(&copy).unwrap();
        assert_eq!(UnlockedVault::open(&copy, "master").unwrap().data.sessions[0].name, "mine");
        // reload discards our change and shows theirs
        f.svc.vault_reload("master").unwrap();
        let t = f.svc.tree().unwrap();
        assert!(t.sessions.is_empty());
        assert_eq!(t.folders.len(), 1);
    }

    #[test]
    fn settings_from_the_ui_do_not_overwrite_recent_vaults() {
        let mut f = unlocked();
        let stale = Settings { recent_vaults: vec![], language: Some("fr".into()), ..f.svc.settings_get() };
        f.svc.settings_set(stale).unwrap();
        let s = f.svc.settings_get();
        assert_eq!(s.language.as_deref(), Some("fr"));
        assert_eq!(s.recent_vaults, vec![f.vault_dir.join("main.rmvault")]);
        assert_eq!(Settings::load(&f.data_dir).recent_vaults, s.recent_vaults);
    }

    #[test]
    fn settings_that_could_not_be_read_stay_on_disk_and_the_vault_still_opens() {
        let f = fixture();
        let file = f.data_dir.join("settings.json");
        let kept = r#"{"language":"fr"}"#;
        // Unreadable when RAK starts (a folder in its place stands in for a held file)…
        fs::create_dir_all(&file).unwrap();
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        // …and readable again once whatever held it lets go.
        fs::remove_dir(&file).unwrap();
        fs::write(&file, kept).unwrap();
        svc.vault_create(&f.path(), "master").unwrap();
        svc.session_save(ssh("web")).unwrap();
        svc.vault_lock();
        assert_eq!(svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.settings_reset_unconfirmed");
        svc.settings_reset_acknowledge();
        svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(svc.tree().unwrap().sessions.len(), 1);
        assert_eq!(fs::read_to_string(&file).unwrap(), kept, "create, save, lock and open do not replace it");
        // The settings dialog sends its copy as JSON: the change is reported as not saved.
        let mut from_ui: Settings = serde_json::from_value(serde_json::to_value(svc.settings_get()).unwrap()).unwrap();
        from_ui.language = Some("de".into());
        assert_eq!(svc.settings_set(from_ui).unwrap_err().code, "vault.io");
        assert_eq!(fs::read_to_string(&file).unwrap(), kept);
    }

    #[test]
    fn damaged_settings_are_reported_and_a_vault_opens_only_after_acknowledging() {
        let mut f = team();
        let p = f.path();
        f.svc.vault_lock();
        let settings = f.data_dir.join("settings.json");
        let damaged = fs::read(&settings).unwrap()[..20].to_vec();
        fs::write(&settings, &damaged).unwrap();

        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        let reset = svc.vault_status().settings_reset.expect("reported while locked");
        assert_eq!(reset.kind, crate::settings::ResetKind::Damaged);
        assert_eq!(fs::read(reset.copy.as_ref().unwrap()).unwrap(), damaged, "the file as read is kept");
        // The UI's copy of the settings does not end the notice.
        svc.settings_set(svc.settings_get()).unwrap();
        let e = svc.vault_open(&p, "master").unwrap_err();
        assert_eq!(e.code, "vault.settings_reset_unconfirmed");
        assert_eq!(svc.failed_attempts(), 0);
        // A restart before acknowledging shows it again.
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(svc.vault_status().settings_reset, Some(reset));
        svc.settings_reset_acknowledge();
        assert_eq!(svc.vault_status().settings_reset, None);
        svc.vault_open(&p, "master").unwrap();
        assert_eq!(VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN)).vault_status().settings_reset, None);
    }

    #[test]
    fn a_new_vault_can_be_created_before_acknowledging() {
        let f = fixture();
        fs::create_dir_all(&f.data_dir).unwrap();
        fs::write(f.data_dir.join("settings.json"), b"{kaputt").unwrap();
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        svc.vault_create(&f.path(), "master").unwrap();
        assert!(svc.vault_status().settings_reset.is_some(), "the notice stays for the next open");
    }

    #[test]
    fn the_time_of_the_last_update_check_belongs_to_the_core() {
        let mut f = unlocked();
        f.svc.note_update_check(1_800_000_000_000);
        assert_eq!(Settings::load(&f.data_dir).update_last_check_ms, Some(1_800_000_000_000));
        let stale = Settings { update_last_check_ms: None, update_check_on_start: false, ..f.svc.settings_get() };
        f.svc.settings_set(stale).unwrap();
        let s = f.svc.settings_get();
        assert_eq!(s.update_last_check_ms, Some(1_800_000_000_000), "a UI copy does not reset it");
        assert!(!s.update_check_on_start, "the switch is the user's");
    }

    #[test]
    fn the_collapsed_folders_belong_to_the_core() {
        let mut f = team();
        let f1 = f.svc.folder_save(None, None, "F1".into(), None, None).unwrap();
        let stale = f.svc.settings_get();
        f.svc.tree_set_collapsed(vec![f1.clone()]).unwrap();
        f.svc.settings_set(Settings { favorites_collapsed: true, ..stale }).unwrap();
        assert!(f.svc.settings_get().favorites_collapsed, "the UI's own field is taken");
        assert_eq!(f.svc.tree_collapsed().unwrap(), [f1], "a UI copy does not reset it");
        assert_eq!(Settings::load(&f.data_dir).tree_collapsed.len(), 1);
    }

    #[test]
    fn open_in_window_is_stored_and_shown_in_the_tree() {
        let mut f = unlocked();
        let mut i = input("rdp", Protocol::Rdp, pw("x"));
        i.options.open_in_window = true;
        let id = f.svc.session_save(i).unwrap();
        assert!(f.svc.session_get(&id).unwrap().options.open_in_window);
        let tree = f.svc.tree().unwrap();
        assert!(tree.sessions.iter().find(|s| s.id == id).unwrap().open_in_window);
        let plain = f.svc.session_save(input("ssh", Protocol::Ssh, pw("x"))).unwrap();
        assert!(!f.svc.tree().unwrap().sessions.iter().find(|s| s.id == plain).unwrap().open_in_window);
    }

    #[test]
    fn log_dir_option_must_be_absolute() {
        let mut f = unlocked();
        let mut i = input("tel", Protocol::Telnet, pw("x"));
        i.options.log_enabled = true;
        i.options.log_dir = Some("relative/logs".into());
        assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid");
        let mut ok = input("tel", Protocol::Telnet, pw("x"));
        ok.options.log_enabled = true;
        ok.options.log_dir = Some(f.vault_dir.to_string_lossy().into_owned());
        let id = f.svc.session_save(ok).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert!(d.options.log_enabled);
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(f.vault_dir.clone()));
    }

    #[test]
    fn log_secrets_are_the_resolved_passwords() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "u", Some("zentral"))).unwrap());
        let via_entry = session_via(&mut f, "a", Protocol::Ssh, &c);
        let own = f.svc.session_save(input("b", Protocol::Telnet, pw("eigen"))).unwrap();
        let s = |id: &str| f.svc.session_log_secrets(id).unwrap().iter().map(|z| z.to_string()).collect::<Vec<_>>();
        assert_eq!(s(&via_entry), ["zentral"]);
        assert_eq!(s(&own), ["eigen"]);
    }

    #[test]
    fn set_font_size_rejects_out_of_range() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("web", Protocol::Ssh, pw("x"))).unwrap();
        f.svc.session_set_font_size(&id, 18).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().options.font_size, 18);
        assert_eq!(f.svc.session_set_font_size(&id, 7).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.session_set_font_size(&id, 33).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.session_get(&id).unwrap().options.font_size, 18);
    }

    fn conflicted() -> Fixture {
        let mut f = unlocked();
        let p = f.vault_dir.join("main.rmvault");
        let mut other = UnlockedVault::open(&p, "master").unwrap();
        other.data.folders.push(Folder { id: Uuid::new_v4(), parent: None, name: "x".into(), modified_ms: 0, modified_by: None, icon: None, color: None });
        other.save().unwrap();
        let err = f.svc.session_save(input("mine", Protocol::Ssh, keep(AuthKind::None))).unwrap_err();
        assert_eq!(err.code, "vault.conflict");
        f
    }

    #[test]
    fn lock_with_unsaved_conflict_keeps_recovery_copy() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let dir = f.data_dir.join("recovery");
        let files: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(files.len(), 1, "{files:?}");
        assert!(files[0].file_name().unwrap().to_string_lossy().starts_with("main-"));
        let v = UnlockedVault::open(&files[0], "master").unwrap();
        assert_eq!(v.data.sessions[0].name, "mine");
        assert_eq!(f.svc.vault_status().recovery.as_deref(), Some(files[0].to_string_lossy().as_ref()));
    }

    fn recovery_files(f: &Fixture) -> Vec<PathBuf> {
        let mut v: Vec<_> = fs::read_dir(f.data_dir.join("recovery")).unwrap().map(|e| e.unwrap().path()).collect();
        v.sort();
        v
    }

    #[test]
    fn change_password_also_rotates_recovery_copies() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        // an unrelated recovery copy (other vault, other key) is left alone
        let other = f.vault_dir.join("other.rmvault");
        UnlockedVault::create(&other, "fremd", KdfParams::MIN).unwrap();
        fs::copy(&other, f.data_dir.join("recovery").join("other-1.rmvault")).unwrap();
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        f.svc.vault_change_password("master", "neu").unwrap();
        assert!(UnlockedVault::open(&copy, "master").is_err(), "old password opens nothing any more");
        assert_eq!(UnlockedVault::open(&copy, "neu").unwrap().data.sessions[0].name, "mine");
        assert!(UnlockedVault::open(&f.data_dir.join("recovery").join("other-1.rmvault"), "fremd").is_ok());
    }

    #[test]
    fn recovery_copy_from_a_previous_run_is_reported() {
        let mut f = conflicted();
        f.svc.vault_lock(); // e.g. on app exit
        let copy = recovery_files(&f).remove(0);
        let next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(next_run.vault_status().recovery.as_deref(), Some(copy.to_string_lossy().as_ref()));
    }

    #[test]
    fn opening_or_dismissing_the_recovery_copy_ends_the_notice() {
        let mut f = conflicted();
        f.svc.vault_lock();
        let copy = recovery_files(&f).remove(0);
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        assert!(f.svc.vault_status().recovery.is_some(), "another vault does not end it");
        f.svc.vault_open(&copy, "master").unwrap();
        assert_eq!(f.svc.vault_status().recovery, None);
        let mut g = conflicted();
        g.svc.vault_lock();
        g.svc.recovery_dismiss();
        assert_eq!(g.svc.vault_status().recovery, None);
        assert_eq!(VaultService::new(g.data_dir.clone(), Some(KdfParams::MIN)).vault_status().recovery, None);
    }

    #[test]
    fn two_recovery_copies_in_the_same_second_both_survive() {
        let mut f = conflicted();
        f.svc.vault_lock();
        f.svc.vault_open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        let mut other = UnlockedVault::open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        other.data.folders.clear();
        other.save().unwrap();
        assert!(f.svc.session_save(input("again", Protocol::Ssh, keep(AuthKind::None))).is_err());
        f.svc.vault_lock();
        assert_eq!(recovery_files(&f).len(), 2);
    }

    #[test]
    fn lock_after_saving_or_reloading_writes_no_recovery_copy() {
        let mut f = conflicted();
        f.svc.vault_reload("master").unwrap();
        f.svc.vault_lock();
        let mut g = unlocked();
        g.svc.session_save(input("ok", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        g.svc.vault_lock();
        for d in [f.data_dir.join("recovery"), g.data_dir.join("recovery")] {
            assert!(!d.exists(), "{d:?}");
        }
        assert_eq!(f.svc.vault_status().recovery, None);
    }

    // ----- central credentials (plan 8, task 2) -------------------------------------------

    fn cred_input(name: &str, user: &str, pw: Option<&str>) -> CredentialInput {
        CredentialInput {
            id: None,
            name: name.into(),
            username: user.into(),
            password: pw.map(String::from),
            notes: String::new(),
            allow_duplicate: false,
            base_modified_ms: None,
            overwrite: false,
        }
    }

    fn saved(r: CredentialSaveResult) -> String {
        match r {
            CredentialSaveResult::Saved { id } => id,
            other => panic!("expected Saved, got {other:?}"),
        }
    }

    fn via(cred: &str) -> AuthInput {
        AuthInput {
            kind: AuthKind::Credential,
            password: None,
            private_key: None,
            passphrase: None,
            credential_id: Some(cred.into()),
        }
    }

    fn session_via(f: &mut Fixture, name: &str, protocol: Protocol, cred: &str) -> String {
        let mut i = input(name, protocol, via(cred));
        i.username = Some("ignored".into());
        f.svc.session_save(i).unwrap()
    }

    #[test]
    fn session_with_credential_connects_with_its_username_and_password() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let ssh = session_via(&mut f, "ssh", Protocol::Ssh, &c);
        let p = f.svc.connect_params(&ssh, 80, 24, false).unwrap();
        assert_eq!(p.username, "CORP\\admin");
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "geheim"));
        assert!(p.can_save);
        let tel = session_via(&mut f, "tel", Protocol::Telnet, &c);
        assert_eq!(f.svc.telnet_password(&tel, "host.example", 23).unwrap().as_str(), "geheim");
        let rdp = session_via(&mut f, "rdp", Protocol::Rdp, &c);
        let r = f.svc.rdp_params(&rdp, false).unwrap();
        assert_eq!(r.username, "CORP\\admin");
        assert_eq!(r.password.as_deref().map(|s| s.as_str()), Some("geheim"));
        let vnc = session_via(&mut f, "vnc", Protocol::Vnc, &c);
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().password.as_deref().map(|s| s.as_str()), Some("geheim"));
        let d = f.svc.session_get(&ssh).unwrap();
        assert_eq!(d.summary.auth_kind, AuthKind::Credential);
        assert_eq!(d.summary.credential_id.as_deref(), Some(c.as_str()));
        assert!(!d.has_password, "the session itself stores no password");
    }

    #[test]
    fn credential_without_username_is_saved() {
        let mut f = unlocked();
        let id = saved(f.svc.credential_save(cred_input("VNC-Pass", "", Some("geheim"))).unwrap());
        let l = f.svc.credentials_list().unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].id, id);
        assert_eq!(l[0].username, "");
        assert!(f.svc.credential_save(cred_input("  ", "", Some("x"))).is_err(), "the name stays mandatory");
        // With empty usernames, duplicate detection is password-only equality.
        assert!(matches!(
            f.svc.credential_save(cred_input("Zweiter", "", Some("geheim"))).unwrap(),
            CredentialSaveResult::Duplicate { .. }
        ));
    }

    #[test]
    fn credential_without_username_uses_the_session_username() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("Nur-Passwort", "", Some("geheim"))).unwrap());
        let ssh = session_via(&mut f, "ssh", Protocol::Ssh, &c);
        let p = f.svc.connect_params(&ssh, 80, 24, false).unwrap();
        assert_eq!(p.username, "ignored");
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "geheim"));
        let rdp = session_via(&mut f, "rdp", Protocol::Rdp, &c);
        assert_eq!(f.svc.rdp_params(&rdp, false).unwrap().username, "ignored");
    }

    #[test]
    fn tree_collapsed_per_vault_and_drops_unknown_ids() {
        let mut f = team();
        let f1 = f.svc.folder_save(None, None, "F1".into(), None, None).unwrap();
        f.svc.tree_set_collapsed(vec![f1.clone(), "weg".into(), "__favorites".into(), Uuid::new_v4().to_string()]).unwrap();
        assert_eq!(f.svc.tree_collapsed().unwrap(), [f1.clone(), "__favorites".to_string()]);
        assert_eq!(Settings::load(&f.data_dir).tree_collapsed.len(), 1, "written, under the vault_id");
        // another vault has its own list
        let other = f.vault_dir.join("zwei.rmvault");
        f.svc.vault_create(&other, "master").unwrap();
        assert!(f.svc.tree_collapsed().unwrap().is_empty());
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.tree_collapsed().unwrap().len(), 2, "kept across reopening");
        // an empty result removes the key
        f.svc.tree_set_collapsed(vec![]).unwrap();
        assert!(Settings::load(&f.data_dir).tree_collapsed.is_empty());
    }

    #[test]
    fn tree_collapsed_without_vault_id_is_empty_and_not_written() {
        let mut f = unlocked();
        let f1 = f.svc.folder_save(None, None, "F1".into(), None, None).unwrap();
        f.svc.tree_set_collapsed(vec![f1]).unwrap();
        assert!(f.svc.tree_collapsed().unwrap().is_empty());
        assert!(Settings::load(&f.data_dir).tree_collapsed.is_empty());
    }

    #[test]
    fn changing_the_credential_password_changes_every_session() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("alt"))).unwrap());
        let a = session_via(&mut f, "a", Protocol::Ssh, &c);
        let b = session_via(&mut f, "b", Protocol::Rdp, &c);
        let mut edit = cred_input("A", "root", Some("neu"));
        edit.id = Some(c.clone());
        saved(f.svc.credential_save(edit).unwrap());
        assert!(matches!(&f.svc.connect_params(&a, 80, 24, false).unwrap().auth, Auth::Password { password } if password.expose() == "neu"));
        assert_eq!(f.svc.rdp_params(&b, false).unwrap().password.as_deref().map(|s| s.as_str()), Some("neu"));
        // keeping the password (None) changes only the other fields
        let mut rename = cred_input("B", "root", None);
        rename.id = Some(c.clone());
        saved(f.svc.credential_save(rename).unwrap());
        assert_eq!(f.svc.credential_reveal(&c).unwrap().expose(), "neu");
    }

    #[test]
    fn stored_password_after_failed_login_updates_the_credential() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("alt"))).unwrap());
        let a = session_via(&mut f, "a", Protocol::Ssh, &c);
        let b = session_via(&mut f, "b", Protocol::Ssh, &c);
        f.svc.session_store_password(&a, "neu").unwrap();
        assert_eq!(f.svc.credential_reveal(&c).unwrap().expose(), "neu");
        assert!(matches!(f.svc.session_get(&a).unwrap().summary.auth_kind, AuthKind::Credential));
        assert!(matches!(&f.svc.connect_params(&b, 80, 24, false).unwrap().auth, Auth::Password { password } if password.expose() == "neu"));
    }

    #[test]
    fn deleting_a_used_credential_keeps_usernames_and_asks_for_the_password() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "svc-user", Some("pw"))).unwrap());
        let a = session_via(&mut f, "a", Protocol::Rdp, &c);
        f.svc.credential_delete(&c).unwrap();
        assert!(f.svc.credentials_list().unwrap().is_empty());
        let r = f.svc.rdp_params(&a, false).unwrap();
        assert_eq!(r.username, "svc-user");
        assert_eq!(r.password, None, "no password: the connect asks");
        assert_eq!(f.svc.session_get(&a).unwrap().summary.auth_kind, AuthKind::Password);
    }

    #[test]
    fn params_for_a_missing_credential_have_no_password() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "u", Some("pw"))).unwrap());
        let a = session_via(&mut f, "a", Protocol::Ssh, &c);
        // the entry vanishes without the delete path (e.g. edited elsewhere)
        let before = f.svc.snapshot().unwrap();
        f.svc.vault_mut().unwrap().data.credentials.clear();
        f.svc.commit(before).unwrap();
        let p = f.svc.connect_params(&a, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.is_empty()));
    }

    #[test]
    fn duplicate_name_is_rejected() {
        let mut f = unlocked();
        saved(f.svc.credential_save(cred_input("Domain-Admin", "a", Some("1"))).unwrap());
        let err = f.svc.credential_save(cred_input("domain-admin", "b", Some("2"))).unwrap_err();
        assert_eq!(err.code, "input.duplicate_name");
        assert_eq!(f.svc.credential_save(cred_input(" ", "b", Some("2"))).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn same_user_and_password_as_another_entry_is_reported_as_duplicate() {
        let mut f = unlocked();
        let first = saved(f.svc.credential_save(cred_input("A", "root", Some("pw"))).unwrap());
        match f.svc.credential_save(cred_input("B", "root", Some("pw"))).unwrap() {
            CredentialSaveResult::Duplicate { id, name } => {
                assert_eq!(id, first);
                assert_eq!(name, "A");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(f.svc.credentials_list().unwrap().len(), 1, "nothing saved");
        let mut anyway = cred_input("B", "root", Some("pw"));
        anyway.allow_duplicate = true;
        saved(f.svc.credential_save(anyway).unwrap());
        assert_eq!(f.svc.credentials_list().unwrap().len(), 2);
    }

    #[test]
    fn credential_list_shows_usage_and_no_password() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("Sehr-Geheim-1"))).unwrap());
        session_via(&mut f, "web01", Protocol::Ssh, &c);
        session_via(&mut f, "dc01", Protocol::Rdp, &c);
        let list = f.svc.credentials_list().unwrap();
        assert_eq!(list[0].used_by, vec!["dc01".to_string(), "web01".to_string()]);
        assert!(list[0].has_password);
        let json = serde_json::to_string(&list).unwrap();
        assert!(!json.contains("Sehr-Geheim-1"));
    }

    #[test]
    fn session_save_rejects_an_unknown_credential() {
        let mut f = unlocked();
        let err = f.svc.session_save(input("x", Protocol::Ssh, via(&Uuid::new_v4().to_string()))).unwrap_err();
        assert_eq!(err.code, "input.invalid");
    }

    fn pw_session(f: &mut Fixture, name: &str, protocol: Protocol, user: &str, password: &str) -> String {
        let mut i = input(name, protocol, pw(password));
        i.username = Some(user.into());
        f.svc.session_save(i).unwrap()
    }

    #[test]
    fn merge_candidates_group_sessions_with_same_user_and_password() {
        let mut f = unlocked();
        pw_session(&mut f, "b", Protocol::Ssh, "root", "eins");
        pw_session(&mut f, "a", Protocol::Rdp, "root", "eins");
        pw_session(&mut f, "c", Protocol::Ssh, "admin", "eins"); // other user
        pw_session(&mut f, "d", Protocol::Ssh, "root", "zwei"); // alone
        let groups = f.svc.credential_merge_candidates().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].username, "root");
        let names: Vec<_> = groups[0].sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert!(!serde_json::to_string(&groups).unwrap().contains("eins"));
    }

    #[test]
    fn merge_rejects_sessions_that_no_longer_match() {
        let mut f = unlocked();
        let a = pw_session(&mut f, "a", Protocol::Ssh, "root", "eins");
        let b = pw_session(&mut f, "b", Protocol::Ssh, "root", "zwei");
        assert_eq!(f.svc.credential_merge(vec![a.clone(), b], "X".into()).unwrap_err().code, "credentials.merge_mismatch");
        assert_eq!(f.svc.credential_merge(vec![a], "X".into()).unwrap_err().code, "credentials.merge_mismatch");
        assert!(f.svc.credentials_list().unwrap().is_empty(), "nothing changed");
    }

    #[test]
    fn merge_leaves_the_password_once_in_the_vault() {
        let mut f = unlocked();
        let a = pw_session(&mut f, "a", Protocol::Ssh, "root", "Einmalig-Geheim");
        let b = pw_session(&mut f, "b", Protocol::Rdp, "root", "Einmalig-Geheim");
        let c = f.svc.credential_merge(vec![a.clone(), b.clone()], "root@lab".into()).unwrap();
        for s in [&a, &b] {
            assert_eq!(f.svc.session_get(s).unwrap().summary.credential_id.as_deref(), Some(c.as_str()));
        }
        let data = &f.svc.vault().unwrap().data;
        let msg = serde_json::to_vec(data).unwrap();
        let hits = msg.windows(b"Einmalig-Geheim".len()).filter(|w| *w == b"Einmalig-Geheim").count();
        assert_eq!(hits, 1, "the password exists exactly once");
        let reopened = UnlockedVault::open(&f.vault_dir.join("main.rmvault"), "master").unwrap();
        assert_eq!(reopened.data.credentials.len(), 1, "the one central entry is on disk");
    }

    #[test]
    fn merge_reuses_an_existing_entry_with_the_same_password() {
        let mut f = unlocked();
        let entry = saved(f.svc.credential_save(cred_input("root-lab", "root", Some("Nur-Einmal-PW"))).unwrap());
        let a = pw_session(&mut f, "a", Protocol::Ssh, "root", "Nur-Einmal-PW");
        let groups = f.svc.credential_merge_candidates().unwrap();
        assert_eq!(groups.len(), 1, "a single session matching an entry is offered");
        assert_eq!(groups[0].existing.as_ref().map(|e| e.name.as_str()), Some("root-lab"));
        let id = f.svc.credential_merge(vec![a.clone(), a.clone()], "ignored".into()).unwrap();
        assert_eq!(id, entry, "linked to the existing entry, no second one");
        assert_eq!(f.svc.credentials_list().unwrap().len(), 1);
        assert_eq!(f.svc.session_get(&a).unwrap().summary.credential_id.as_deref(), Some(entry.as_str()));
        let msg = serde_json::to_vec(&f.svc.vault().unwrap().data).unwrap();
        assert_eq!(msg.windows(b"Nur-Einmal-PW".len()).filter(|w| *w == b"Nur-Einmal-PW").count(), 1);
    }

    #[test]
    fn merge_dedupes_ids() {
        let mut f = unlocked();
        let a = pw_session(&mut f, "a", Protocol::Ssh, "root", "eins");
        assert_eq!(f.svc.credential_merge(vec![a.clone(), a], "X".into()).unwrap_err().code, "credentials.merge_mismatch");
    }

    #[test]
    fn vnc_tunnel_session_with_credential_resolves() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("tunnel-pw"))).unwrap());
        let jump = session_via(&mut f, "jump", Protocol::Ssh, &c);
        let mut v = input("vnc", Protocol::Vnc, pw("vnc-pw"));
        v.options.vnc_tunnel = Some(jump);
        let vnc = f.svc.session_save(v).unwrap();
        let p = f.svc.vnc_params(&vnc, false).unwrap();
        let t = p.tunnel.unwrap();
        assert_eq!(t.username, "root");
        assert!(matches!(&t.auth, Auth::Password { password } if password.expose() == "tunnel-pw"));
    }

    #[test]
    fn tree_marks_vnc_sessions_behind_a_tunnel() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("x"))).unwrap();
        let mut v = input("vnc", Protocol::Vnc, pw("vnc-pw"));
        v.options.vnc_tunnel = Some(jump.clone());
        let tunnelled = f.svc.session_save(v).unwrap();
        let plain = f.svc.session_save(input("plain", Protocol::Vnc, pw("vnc-pw"))).unwrap();
        let tree = f.svc.tree().unwrap();
        let flag = |id: &str| tree.sessions.iter().find(|s| s.id == id).unwrap().vnc_tunnel;
        assert!(flag(&tunnelled));
        assert!(!flag(&plain));
        assert!(!flag(&jump));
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
    fn create_with_client_id_is_idempotent() {
        let mut f = unlocked();
        let id = Uuid::new_v4().to_string();
        let mut i = input("a", Protocol::Ssh, keep(AuthKind::None));
        i.id = Some(id.clone());
        assert_eq!(f.svc.session_save(i).unwrap(), id);
        let mut again = input("a", Protocol::Ssh, keep(AuthKind::None));
        again.id = Some(id.clone());
        f.svc.session_save(again).unwrap();
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1);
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

    fn file_contains(path: &Path, needle: &[u8]) -> bool {
        fs::read(path).map(|b| b.windows(needle.len()).any(|w| w == needle)).unwrap_or(false)
    }

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out)
                } else {
                    out.push(p)
                }
            }
        }
    }

    #[test]
    fn no_secret_reaches_data_dir() {
        let mut f = unlocked();
        let canary = "Canary-7f3a";
        let id = f.svc.session_save(input("a", Protocol::Ssh, pw(canary))).unwrap();
        f.svc.session_duplicate(&id).unwrap();
        f.svc.vault_change_password("master", "master2").unwrap();
        f.svc.vault_export(&f.vault_dir.join("export.rmvault")).unwrap();
        f.svc.vault_lock();
        f.svc.settings_set(f.svc.settings_get()).unwrap();

        let utf16: Vec<u8> = canary.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut files = Vec::new();
        walk(&f.data_dir, &mut files);
        walk(&f.vault_dir, &mut files);
        assert!(files.len() >= 3, "{files:?}");
        for file in files {
            assert!(!file_contains(&file, canary.as_bytes()), "{file:?}");
            assert!(!file_contains(&file, &utf16), "{file:?}");
        }
    }

    // ----- shared vault (plan 9, task 4) ----------------------------------------------------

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

    fn stamp_of(f: &Fixture) -> FileStamp {
        rm_vault::file_stamp(&f.path()).unwrap()
    }

    #[test]
    fn apply_refresh_reports_the_writer() {
        let mut f = team();
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let out = f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap();
        assert_eq!(out, RefreshOutcome::Updated { by: Some(writer_name()) });
        assert_eq!(f.svc.tree().unwrap().folders.len(), 1);
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
    }

    #[test]
    fn refresh_with_damaged_file_keeps_the_old_state_quietly() {
        let mut f = team();
        f.svc.folder_save(None, None, "Alt".into(), None, None).unwrap();
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let out = f.svc.apply_refresh(&bytes[..bytes.len() / 2], stamp_of(&f)).unwrap();
        assert_eq!(out, RefreshOutcome::Unchanged);
        assert_eq!(f.svc.tree().unwrap().folders.len(), 1);
    }

    #[test]
    fn no_watch_target_while_unsaved_or_locked() {
        let mut f = team();
        let (path, stamp) = f.svc.watch_target().unwrap();
        assert_eq!(path, f.path());
        assert_eq!(stamp, Some(stamp_of(&f)));

        // an own change that cannot be saved stays in memory: nothing is taken over meanwhile
        let mut b = colleague(&f);
        b.folder_save(None, None, "Neu".into(), None, None).unwrap();
        f.svc.vault_mut().unwrap().data.folders.push(Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "Mein".into(),
            modified_ms: 0,
            modified_by: None,
            icon: None,
            color: None,
        });
        f.svc.unsaved = true;
        assert!(f.svc.watch_target().is_none());
        let bytes = fs::read(f.path()).unwrap();
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
        assert_eq!(f.svc.vault().unwrap().data.folders.len(), 1);

        f.svc.unsaved = false;
        f.svc.vault_lock();
        assert!(f.svc.watch_target().is_none());
        assert_eq!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Unchanged);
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
    fn password_changed_elsewhere_then_reopen_saves() {
        let mut f = team();
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.change_password("neu", KdfParams::MIN).unwrap();
        drop(other);
        assert_eq!(f.svc.session_save(ssh("web")).unwrap_err().code, "vault.password_changed");
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "kept in memory");
        assert_eq!(f.svc.vault_reopen("master").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_reopen("neu").unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions.len(), 1);
        f.svc.session_save(ssh("db")).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "neu").unwrap().data.sessions.len(), 2);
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
    fn favorite_after_upgrade_is_personal() {
        let mut f = team();
        let p = f.path();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let bytes = fs::read(&p).unwrap();
        let fav = |svc: &VaultService| svc.tree().unwrap().sessions[0].favorite;
        f.svc.session_set_favorite(&id, true).unwrap();
        assert_eq!(fs::read(&p).unwrap(), bytes, "the shared file is untouched");
        assert!(fav(&f.svc));
        assert!(f.svc.session_get(&id).unwrap().personal.favorite);
        assert!(!fav(&colleague(&f)), "a colleague does not see it");
        // the editor's tick is personal too
        f.svc.session_save(edited(ssh("web"), &id)).unwrap();
        assert!(!fav(&f.svc));
        let mut tick = edited(ssh("web"), &id);
        tick.favorite = true;
        f.svc.session_save(tick).unwrap();
        assert!(fav(&f.svc));
        assert!(!UnlockedVault::open(&p, "master").unwrap().data.sessions[0].favorite);
        assert!(!fav(&colleague(&f)));
        // kept across a restart
        f.svc.vault_lock();
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&p, "master").unwrap();
        assert!(fav(&next_run));
    }

    #[test]
    fn new_vault_is_a_team_vault_without_asking() {
        let mut f = fixture();
        f.svc.vault_create(&f.path(), "master").unwrap();
        assert_eq!(format_version(&f.path()), 4, "team vault from the start");
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id.is_some());
        let id = f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 1);
        let bytes = fs::read(f.path()).unwrap();
        f.svc.session_set_favorite(&id, true).unwrap();
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "personal at once");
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
    fn host_key_trusted_while_connecting_to_an_old_vault_waits_for_the_question() {
        use crate::hostkeys::HostKeyStatus;
        let mut f = unlocked();
        reopened(&mut f);
        let err = f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:a").unwrap_err();
        assert_eq!(err.code, "vault.upgrade_question");
        assert_eq!(f.svc.known_host_check("web01", 22, "ssh-ed25519", "SHA256:a").unwrap(), HostKeyStatus::Trusted);
        f.svc.vault_team_upgrade(true).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.known_hosts.len(), 1);
    }

    #[test]
    fn zoom_font_size_is_personal_editor_font_size_is_shared() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let default = SessionOptionsDto::default().font_size;
        let bytes = fs::read(f.path()).unwrap();
        f.svc.session_set_font_size(&id, 18).unwrap();
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "the shared file is untouched");
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.personal.font_size, d.options.font_size), (Some(18), default));
        let mut e = edited(ssh("web"), &id);
        e.options.font_size = 16;
        f.svc.session_save(e).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.personal.font_size, d.options.font_size), (Some(18), 16), "the personal one wins");
        let d = colleague(&f).session_get(&id).unwrap();
        assert_eq!((d.personal.font_size, d.options.font_size), (None, 16), "the team setting reaches colleagues");
        assert_eq!(f.svc.session_set_font_size(&id, 99).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn telnet_ack_is_personal() {
        let mut f = team();
        let id = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        f.svc.session_ack_insecure(&id).unwrap();
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "the shared file is untouched");
        let d = f.svc.session_get(&id).unwrap();
        assert!(d.personal.insecure_ack && !d.options.insecure_ack);
        assert!(!colleague(&f).session_get(&id).unwrap().personal.insecure_ack);
        // same target: kept; a new target: warned again
        f.svc.session_save(edited(input("t", Protocol::Telnet, keep(AuthKind::Password)), &id)).unwrap();
        assert!(f.svc.session_get(&id).unwrap().personal.insecure_ack);
        let mut moved = edited(input("t", Protocol::Telnet, keep(AuthKind::Password)), &id);
        moved.host = "other.example".into();
        f.svc.session_save(moved).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().personal.insecure_ack);
    }

    #[test]
    fn old_vault_favorite_is_the_default() {
        let mut f = unlocked(); // saves like 1.1: the favorite goes into the vault
        let mut i = ssh("web");
        i.favorite = true;
        let id = f.svc.session_save(i).unwrap();
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let fav = |svc: &VaultService| svc.tree().unwrap().sessions[0].favorite;
        assert!(fav(&f.svc));
        let mut b = colleague(&f);
        assert!(fav(&b), "the old value is everyone's default");
        assert!(b.session_get(&id).unwrap().personal.favorite);
        b.session_set_favorite(&id, false).unwrap();
        assert!(!fav(&b));
        assert!(fav(&f.svc), "a colleague's own value is theirs alone");
    }

    #[test]
    fn editor_save_over_a_change_elsewhere_asks_first() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let shown = f.svc.session_get(&id).unwrap().modified_ms;
        // an up-to-date form saves without asking
        let mut current = edited(ssh("web"), &id);
        current.base_modified_ms = Some(shown);
        f.svc.session_save(current).unwrap();
        let shown = f.svc.session_get(&id).unwrap().modified_ms; // the editor is opened again
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.set_writer("kollege@pc2".into());
        other.data.sessions[0].name = "von kollege".into();
        other.data.sessions[0].modified_ms = shown + 1000;
        other.save().unwrap();
        f.svc.folder_save(None, None, "F".into(), None, None).unwrap(); // any save takes the change over
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.summary.name.as_str(), d.modified_by.as_deref()), ("von kollege", Some("kollege@pc2")));

        let mut mine = edited(ssh("von mir"), &id);
        mine.base_modified_ms = Some(shown);
        let err = f.svc.session_save(mine).unwrap_err();
        assert_eq!(err.code, "session.changed_elsewhere");
        assert_eq!(err.who.as_deref(), Some("kollege@pc2"));
        assert_eq!(f.svc.session_get(&id).unwrap().summary.name, "von kollege", "nothing changed");
        let mut mine = edited(ssh("von mir"), &id);
        mine.base_modified_ms = Some(shown);
        mine.overwrite = true;
        f.svc.session_save(mine).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].name, "von mir");
    }

    #[test]
    fn editor_save_of_a_session_deleted_elsewhere_asks_first() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let shown = f.svc.session_get(&id).unwrap().modified_ms;
        colleague(&f).session_delete(&id).unwrap();
        f.svc.folder_save(None, None, "F".into(), None, None).unwrap();
        let mut mine = edited(ssh("web"), &id);
        mine.base_modified_ms = Some(shown);
        assert_eq!(f.svc.session_save(mine).unwrap_err().code, "session.changed_elsewhere");
        assert!(f.svc.tree().unwrap().sessions.is_empty());
    }

    #[test]
    fn credential_save_over_a_change_elsewhere_asks_first() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("pw"))).unwrap());
        let shown = f.svc.credentials_list().unwrap()[0].modified_ms;
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.set_writer("kollege@pc2".into());
        other.data.credentials[0].username = "admin".into();
        other.data.credentials[0].modified_ms = shown + 1000;
        other.save().unwrap();
        f.svc.folder_save(None, None, "F".into(), None, None).unwrap();
        assert_eq!(f.svc.credentials_list().unwrap()[0].modified_by.as_deref(), Some("kollege@pc2"));

        let mine = |overwrite: bool| {
            let mut i = cred_input("A", "root", None);
            i.id = Some(c.clone());
            i.base_modified_ms = Some(shown);
            i.overwrite = overwrite;
            i
        };
        let err = f.svc.credential_save(mine(false)).unwrap_err();
        assert_eq!((err.code.as_str(), err.who.as_deref()), ("credential.changed_elsewhere", Some("kollege@pc2")));
        assert_eq!(f.svc.credentials_list().unwrap()[0].username, "admin", "nothing changed");
        saved(f.svc.credential_save(mine(true)).unwrap());
        assert_eq!(f.svc.credentials_list().unwrap()[0].username, "root");
    }

    #[test]
    fn lock_with_pending_merge_conflict_keeps_a_recovery_copy() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        colleague(&f).session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        f.svc.vault_lock(); // e.g. auto-lock while the conflict dialog is open
        let copy = recovery_files(&f).remove(0);
        assert_eq!(UnlockedVault::open(&copy, "master").unwrap().data.sessions[0].name, "von a");
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions[0].name, "von b");
        assert!(f.svc.vault_conflicts().is_empty(), "forgotten with the vault");
    }

    #[test]
    fn missing_log_dir_on_this_pc_falls_back_to_default() {
        let mut f = team();
        let elsewhere = f.vault_dir.join("nur-beim-kollegen");
        let mut i = input("tel", Protocol::Telnet, pw("x"));
        i.options.log_enabled = true;
        i.options.log_dir = Some(elsewhere.to_string_lossy().into_owned());
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), None, "None = the default folder");
        fs::create_dir(&elsewhere).unwrap();
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(elsewhere));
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

    #[test]
    fn settings_from_the_ui_keep_personal_values() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_set_favorite(&id, true).unwrap();
        let baseline = f.svc.settings_get().binding_baseline;
        assert_eq!(baseline.len(), 1, "M5: taken over when it was created");
        let from_ui = Settings { personal: Default::default(), binding_baseline: Default::default(), ..f.svc.settings_get() };
        f.svc.settings_set(from_ui).unwrap();
        assert!(f.svc.tree().unwrap().sessions[0].favorite);
        assert_eq!(Settings::load(&f.data_dir).personal, f.svc.settings_get().personal);
        assert_eq!(Settings::load(&f.data_dir).binding_baseline, baseline, "only the core changes it");
    }

    // ----- high-water mark against rolled-back files (plan 10, H1) -------------------------

    /// What the background poll does: stamp, read, hand over.
    fn poll(svc: &mut VaultService, p: &Path) -> RefreshOutcome {
        let stamp = rm_vault::file_stamp(p).unwrap();
        let bytes = fs::read(p).unwrap();
        svc.apply_refresh(&bytes, stamp).unwrap()
    }

    fn revision(p: &Path) -> u64 {
        rm_vault::peek(&fs::read(p).unwrap()).unwrap().revision
    }

    /// The mark this PC keeps for the file at `p`.
    fn mark_of(svc: &VaultService, p: &Path) -> Option<u64> {
        svc.settings_get().mark_for_path(&crate::settings::canonical_path(p)).map(|m| m.revision)
    }

    fn names(svc: &VaultService) -> Vec<String> {
        let mut n: Vec<String> = svc.tree().unwrap().sessions.into_iter().map(|s| s.name).collect();
        n.sort();
        n
    }

    /// "Aus Sicherung wiederherstellen" with the user's confirmation.
    fn restore(svc: &mut VaultService, backup: &Path, password: &str) -> Res<()> {
        svc.vault_restore_pick(backup, password)?;
        svc.vault_restore_confirm()
    }

    #[test]
    fn restore_pick_returns_info_and_changes_nothing() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        let bytes = fs::read(f.path()).unwrap();

        let info = f.svc.vault_restore_pick(&backup, "master").unwrap();

        assert_eq!((info.revision, info.sessions, info.by.clone()), (revision(&backup), 2, Some(writer_name())));
        let written = UnlockedVault::open(&backup, "master").unwrap().data.last_writer.unwrap().at_ms;
        assert_eq!(info.saved_at_ms, Some(written));
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["savedAtMs"].as_i64(), Some(written));
        assert_eq!(fs::read(f.path()).unwrap(), bytes, "nothing written");
        assert_eq!(names(&f.svc), ["db", "mail", "web"], "nothing replaced");
        assert!(!f.svc.vault_status().unsaved);
        // Without a last writer (written by RAK 1.1): the file's time instead.
        let legacy = f.vault_dir.join("alt.rmvault");
        UnlockedVault::create(&legacy, "master", KdfParams::MIN).unwrap();
        let info = f.svc.vault_restore_pick(&legacy, "master").unwrap();
        assert_eq!((info.by, info.sessions), (None, 0));
        let mtime = fs::metadata(&legacy).unwrap().modified().unwrap();
        let ms = mtime.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert_eq!(info.saved_at_ms, Some(ms));
        // A wrong password or another vault's backup: an error, and no pick is kept.
        assert_eq!(f.svc.vault_restore_pick(&backup, "falsch").unwrap_err().code, "vault.wrong_password");
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        let other = f.vault_dir.join("anderer.rmvault");
        let foreign = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&other, "master", KdfParams::MIN, foreign).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        assert_eq!(f.svc.vault_restore_pick(&other, "master").unwrap_err().code, "vault.backup_foreign");
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid", "a new pick drops the old one");
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
    }

    #[test]
    fn restore_confirm_applies_the_picked_backup() {
        let mut f = team();
        f.svc.session_save(ssh("aus-sicherung")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("danach")).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        fs::remove_file(&backup).unwrap(); // what was picked is applied, not what is there now
        let before = revision(&f.path());

        f.svc.vault_restore_confirm().unwrap();

        assert_eq!(names(&f.svc), ["aus-sicherung"]);
        assert_eq!(revision(&f.path()), before + 1);
        let v = UnlockedVault::open(&f.path(), "master").unwrap();
        assert_eq!(v.data.sessions.len(), 1);
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid", "applied once");
        // Cancelled: nothing to confirm any more.
        f.svc.vault_export(&backup).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_restore_cancel();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn restore_confirm_without_pick_is_refused() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
        assert_eq!(names(&f.svc), ["web"]);
        f.svc.vault_lock();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "vault.locked");
        let backup = f.vault_dir.join("main.rmvault");
        assert_eq!(f.svc.vault_restore_pick(&backup, "master").unwrap_err().code, "vault.locked");
    }

    #[test]
    fn lock_drops_the_picked_backup() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
        assert_eq!(names(&f.svc), ["db", "web"]);
        // Opening another vault drops it as well.
        f.svc.vault_restore_pick(&backup, "master").unwrap();
        f.svc.vault_open(&backup, "master").unwrap();
        assert_eq!(f.svc.vault_restore_confirm().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn open_refuses_an_older_file_with_the_same_key() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mark = revision(&f.path());
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark));
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        let err = f.svc.vault_open(&f.path(), "master").unwrap_err();
        assert_eq!(err.code, "vault.rolled_back");
        assert_eq!((err.file, err.mark, err.other_key), (Some(revision(&f.path())), Some(mark), Some(false)));
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!((json["file"].as_u64(), json["mark"].as_u64(), json["otherKey"].as_bool()), (err.file, Some(mark), Some(false)));
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(f.svc.failed_attempts(), 0, "no password was tried");
        assert_eq!(fs::read(f.path()).unwrap(), older, "nothing written");
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark), "never lowered");
        // The next run on this PC remembers the mark; a PC that never saw the newer state
        // opens the file (first contact).
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        assert_eq!(next_run.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
        assert!(colleague(&f).tree().unwrap().sessions.is_empty());
        // Other errors keep their shape.
        assert_eq!(serde_json::to_value(CommandError::new("vault.busy")).unwrap(), serde_json::json!({ "code": "vault.busy" }));
    }

    #[test]
    fn open_refuses_a_file_with_an_older_password() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        for pw in ["master", "neu-und-lang", "falsch"] {
            let err = f.svc.vault_open(&f.path(), pw).unwrap_err();
            assert_eq!((err.code.as_str(), err.other_key), ("vault.rolled_back", Some(true)), "{pw}");
            let err = f.svc.vault_open_accept_older(&f.path(), pw, revision(&f.path())).unwrap_err();
            assert_eq!((err.code.as_str(), err.other_key), ("vault.rolled_back", Some(true)), "never taken over: {pw}");
        }
        assert_eq!(f.svc.failed_attempts(), 0, "the password was not tried");
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(fs::read(f.path()).unwrap(), older);
    }

    #[test]
    fn accept_older_writes_it_back_above_the_mark() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f); // saw the newer state too
        let mark = revision(&f.path());
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();
        let err = f.svc.vault_open(&f.path(), "master").unwrap_err();
        assert_eq!(err.code, "vault.rolled_back");

        let r = f.svc.vault_open_accept_older(&f.path(), "master", err.file.unwrap()).unwrap();

        assert!(r.status.unlocked && !r.status.unsaved);
        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark + 1));
        assert!(names(&f.svc).is_empty(), "the older state");
        assert!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.is_empty());
        // The colleague takes it over as the newest state; this PC opens it again as usual.
        assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }));
        assert!(names(&b).is_empty());
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        // Nothing older on disk: opened and written like a normal save.
        f.svc.vault_lock();
        f.svc.vault_open_accept_older(&f.path(), "master", mark + 1).unwrap();
        assert_eq!(revision(&f.path()), mark + 2);
    }

    #[test]
    fn accept_older_refuses_a_different_file_than_confirmed() {
        let mut f = team();
        let oldest = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = revision(&f.path());
        f.svc.vault_lock();
        fs::write(f.path(), &oldest).unwrap();
        let confirmed = f.svc.vault_open(&f.path(), "master").unwrap_err().file.unwrap();
        // Between the confirmation and the call, another older file is put there.
        fs::write(f.path(), &older).unwrap();

        let err = f.svc.vault_open_accept_older(&f.path(), "master", confirmed).unwrap_err();

        assert_eq!(err.code, "vault.rolled_back");
        assert_eq!((err.file, err.mark, err.other_key), (Some(confirmed + 1), Some(mark), Some(false)), "the values now");
        assert!(!f.svc.vault_status().unlocked);
        assert_eq!(fs::read(f.path()).unwrap(), older, "nothing written");
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark));
        // Confirmed with what is there now: taken over and written back.
        f.svc.vault_open_accept_older(&f.path(), "master", confirmed + 1).unwrap();
        assert_eq!(names(&f.svc), ["web"]);
        assert_eq!(revision(&f.path()), mark + 1);
    }

    #[test]
    fn forget_mark_lets_an_other_key_file_open() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(f.path()).unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_lock();
        // IT restores the only copy from a NAS backup taken before the password change.
        fs::write(f.path(), &older).unwrap();
        assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().other_key, Some(true));
        let copy = f.vault_dir.join("kopie.rmvault");
        fs::copy(f.path(), &copy).unwrap();
        f.svc.vault_open(&copy, "master").unwrap(); // a mark of its own
        f.svc.vault_lock();

        let plain = f.path().to_string_lossy().into_owned();
        let spelled = if cfg!(windows) { plain.to_uppercase() } else { plain };
        f.svc.vault_forget_mark(Path::new(&spelled)).unwrap();

        assert_eq!(mark_of(&f.svc, &f.path()), None);
        assert!(mark_of(&f.svc, &copy).is_some(), "other files keep their marks");
        assert_eq!(Settings::load(&f.data_dir).mark_for_path(&crate::settings::canonical_path(&f.path())), None);
        // First contact: the password is tried, and the new mark is the file's.
        assert_eq!(f.svc.vault_open(&f.path(), "neu-und-lang").unwrap_err().code, "vault.wrong_password");
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(names(&f.svc), ["web"]);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(revision(&f.path())));
        f.svc.session_save(ssh("mail")).unwrap();
    }

    #[test]
    fn rollback_while_open_is_kept_until_written_back() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let mark = revision(&f.path());
        fs::write(f.path(), &older).unwrap();
        let file = revision(&f.path());
        let p = f.path();

        // The poll notices it; the newer state stays in memory and counts as unsaved.
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { file, mark });
        assert!(f.svc.vault_status().unsaved);
        // The poll keeps looking at the file (a colleague may repair it) and reports it again.
        assert!(f.svc.watch_target().is_some());
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { file, mark });
        assert_eq!(names(&f.svc), ["web"]);
        // Saving, reopening, reloading and changing the password are refused, nothing is written.
        let err = f.svc.session_save(ssh("db")).unwrap_err();
        assert_eq!((err.code.as_str(), err.file, err.mark), ("vault.rolled_back", Some(file), Some(mark)));
        assert_eq!(names(&f.svc), ["db", "web"], "kept in memory");
        assert_eq!(f.svc.vault_reopen("master").unwrap_err().code, "vault.rolled_back");
        assert_eq!(f.svc.vault_reload("master").unwrap_err().code, "vault.rolled_back");
        assert_eq!(f.svc.vault_change_password("master", "neu-und-lang").unwrap_err().code, "vault.rolled_back");
        assert_eq!(fs::read(f.path()).unwrap(), older);
        assert_eq!(names(&f.svc), ["db", "web"]);

        f.svc.vault_write_back().unwrap();

        assert!(!f.svc.vault_status().unsaved);
        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(mark + 1));
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.sessions.len(), 2);
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(f.svc.vault_write_back().map(|_| revision(&f.path())).unwrap(), mark + 3, "nothing older: a save");
    }

    /// Two PCs on the shared file; the file is put back below both marks.
    fn rolled_back_for_both(f: &mut Fixture, b: &mut VaultService, older: &[u8]) {
        let p = f.path();
        fs::write(&p, older).unwrap();
        assert!(matches!(poll(b, &p), RefreshOutcome::RolledBack { .. }));
        assert!(matches!(poll(&mut f.svc, &p), RefreshOutcome::RolledBack { .. }));
    }

    fn names_on_disk(p: &Path) -> Vec<String> {
        let mut n: Vec<String> = UnlockedVault::open(p, "master").unwrap().data.sessions.into_iter().map(|s| s.name).collect();
        n.sort();
        n
    }

    #[test]
    fn a_pc_that_saw_a_rollback_follows_the_colleagues_write_back() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        let mark = revision(&p);
        rolled_back_for_both(&mut f, &mut b, &older);
        assert!(b.watch_target().is_some(), "B keeps looking at the file while it waits");

        f.svc.vault_write_back().unwrap();

        // B takes the repaired file over, without a message of its own.
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert!(!b.vault_status().unsaved);
        assert_eq!(names(&b), ["db", "web"]);
        assert_eq!(mark_of(&b, &p), Some(mark + 1));
        // ... and A's later saves as well.
        f.svc.session_save(ssh("mail")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&b), ["db", "mail", "web"]);
    }

    #[test]
    fn own_change_made_during_a_rollback_is_merged_once_the_file_is_repaired() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(b.session_save(ssh("mail")).unwrap_err().code, "vault.rolled_back");
        assert_eq!(fs::read(&p).unwrap(), older, "nothing written while the file is older");

        f.svc.vault_write_back().unwrap();
        f.svc.session_save(ssh("smtp")).unwrap();

        // B merges its own change onto the repaired file and writes it.
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        assert!(!b.vault_status().unsaved);
        assert_eq!(names_on_disk(&p), ["db", "mail", "smtp", "web"]);
        assert_eq!(names(&b), ["db", "mail", "smtp", "web"]);
        assert!(matches!(poll(&mut f.svc, &p), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&f.svc), ["db", "mail", "smtp", "web"]);
    }

    #[test]
    fn a_different_file_at_the_mark_revision_is_not_taken_over_while_waiting() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        f.svc.session_save(ssh("web")).unwrap();
        let older = fs::read(&p).unwrap();
        // A third PC opens now and never sees the next revision.
        let mut c = VaultService::new(f.vault_dir.with_file_name("data-third"), Some(KdfParams::MIN));
        c.vault_open(&p, "master").unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        let mark = revision(&p);
        fs::write(&p, &older).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::RolledBack { .. }));
        // The third PC saves onto the older file: a different state at B's mark revision.
        c.session_save(ssh("mail")).unwrap();
        assert_eq!(revision(&p), mark);

        // Not a repair (that is always above the mark): B keeps its state and waits.
        assert_eq!(poll(&mut b, &p), RefreshOutcome::Unchanged);
        assert_eq!(names(&b), ["db", "web"]);
        assert!(b.vault_status().unsaved);
        assert!(b.watch_target().is_some());
    }

    #[test]
    fn only_a_conflict_or_the_upgrade_question_ends_the_wait_after_a_rollback() {
        assert!(VaultService::needs_the_user("vault.merge_conflict"));
        assert!(VaultService::needs_the_user("vault.upgrade_question"));
        for code in ["vault.io", "vault.busy", "vault.rolled_back", "vault.missing", "vault.password_changed"] {
            assert!(!VaultService::needs_the_user(code), "{code} waits for the next poll");
        }
    }

    #[test]
    fn a_conflict_after_a_repaired_rollback_is_a_save_problem() {
        let mut f = team();
        let p = f.path();
        let id = f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(b.session_save(edited(ssh("von b"), &id)).unwrap_err().code, "vault.rolled_back");

        f.svc.vault_write_back().unwrap();
        f.svc.session_save(edited(ssh("von a"), &id)).unwrap();
        let written = fs::read(&p).unwrap();

        assert_eq!(poll(&mut b, &p), RefreshOutcome::SaveProblem { code: "vault.merge_conflict".into() });
        assert_eq!(b.vault_conflicts().len(), 1);
        assert!(b.vault_status().unsaved);
        assert!(b.watch_target().is_none(), "the conflict waits for the user");
        assert_eq!(fs::read(&p).unwrap(), written, "nothing written over the colleague's change");
    }

    #[test]
    fn declined_upgrade_after_repaired_rollback_does_not_retry_every_poll() {
        // "Nein" to the team upgrade: the vault saves like 1.1, a file changed elsewhere is a
        // conflict and never merged. The own change made while the file was put back cannot
        // be written onto the repaired file: the poll says so once and does not try again at
        // every tick; only a save does.
        let mut f = unlocked();
        let p = f.path();
        f.svc.session_save(ssh("web")).unwrap();
        let mut b = colleague(&f);
        b.upgrade_declined = true; // "Nein" there too
        let older = fs::read(&p).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        assert!(matches!(poll(&mut b, &p), RefreshOutcome::Updated { .. }));
        rolled_back_for_both(&mut f, &mut b, &older);
        assert_eq!(f.svc.session_save(ssh("mail")).unwrap_err().code, "vault.rolled_back");
        b.vault_write_back().unwrap(); // the colleague repairs the file
        let repaired = fs::read(&p).unwrap();

        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::SaveProblem { code: "vault.conflict".into() });
        assert!(f.svc.watch_target().is_none(), "the conflict waits for the user");
        // The same bytes again: no save is tried (it would wait for the colleague's write lock).
        let held = rm_vault::writelock::acquire(&p, "kollege@pc", Duration::ZERO).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::Unchanged);
        assert!(started.elapsed() < rm_vault::writelock::TIMEOUT, "the poll tried to write");
        drop(held);
        assert_eq!(fs::read(&p).unwrap(), repaired, "the file is byte-equal");
        assert!(f.svc.vault_status().unsaved, "the change waits");
        assert_eq!(names(&f.svc), ["db", "mail", "web"]);
        // Saving (the dialog, the status bar) tries again.
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.conflict");
    }

    #[test]
    fn restore_from_backup_uses_the_current_key_and_a_higher_revision() {
        let mut f = team();
        f.svc.session_save(ssh("aus-sicherung")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap(); // the old master password
        let id = f.svc.team_id().unwrap();
        f.svc.vault_change_password("master", "neu-und-lang").unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "neu-und-lang").unwrap();
        f.svc.session_save(ssh("danach")).unwrap();
        let before = revision(&f.path());
        assert_eq!(restore(&mut f.svc, &backup, "falsch").unwrap_err().code, "vault.wrong_password");
        assert_eq!(revision(&f.path()), before, "a wrong backup password changes nothing");

        restore(&mut f.svc, &backup, "master").unwrap();

        assert_eq!(revision(&f.path()), before + 1);
        assert_eq!(mark_of(&f.svc, &f.path()), Some(before + 1));
        assert_eq!(names(&f.svc), ["aus-sicherung"]);
        assert!(UnlockedVault::open(&f.path(), "master").is_err(), "the backup's old password opens nothing");
        let v = UnlockedVault::open(&f.path(), "neu-und-lang").unwrap();
        assert_eq!((v.data.vault_id, v.data.sessions.len()), (id, 1));
        // A colleague takes it over as the newest state, without a rollback.
        assert!(matches!(poll(&mut b, &f.path()), RefreshOutcome::Updated { .. }));
        assert_eq!(names(&b), ["aus-sicherung"]);
        b.session_save(ssh("weiter")).unwrap();
    }

    #[test]
    fn restore_over_a_rolled_back_file_writes_above_the_mark() {
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("sicherung.rmvault");
        f.svc.vault_export(&backup).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = revision(&f.path());
        fs::write(f.path(), &older).unwrap();

        restore(&mut f.svc, &backup, "master").unwrap();

        assert_eq!(revision(&f.path()), mark + 1);
        assert_eq!(names(&f.svc), ["web"]);
        let on_disk = UnlockedVault::open(&f.path(), "master").unwrap().data.sessions;
        assert_eq!(on_disk.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["web"]);
        assert!(!f.svc.vault_status().unsaved);
    }

    #[test]
    fn restore_refuses_a_backup_of_another_vault() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        let other = f.vault_dir.join("anderer.rmvault");
        let foreign = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&other, "master", KdfParams::MIN, foreign).unwrap();

        assert_eq!(restore(&mut f.svc, &other, "master").unwrap_err().code, "vault.backup_foreign");

        assert_eq!(fs::read(f.path()).unwrap(), bytes, "nothing written");
        assert_eq!(names(&f.svc), ["web"], "nothing replaced");
        assert!(!f.svc.vault_status().unsaved);
        // A backup from before the team upgrade (no vault_id) is taken.
        let legacy = f.vault_dir.join("alt.rmvault");
        UnlockedVault::create(&legacy, "master", KdfParams::MIN).unwrap();
        restore(&mut f.svc, &legacy, "master").unwrap();
        assert!(names(&f.svc).is_empty());
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.vault_id, f.svc.team_id().unwrap());
        // Locked: nothing to restore into.
        f.svc.vault_lock();
        assert_eq!(restore(&mut f.svc, &legacy, "master").unwrap_err().code, "vault.locked");
    }

    #[test]
    fn normal_team_flows_never_report_a_rollback() {
        let mut f = team();
        let p = f.path();
        let mut b = colleague(&f);
        let backup = f.vault_dir.join("sicherung.rmvault");
        b.vault_export(&backup).unwrap(); // with "master"
        let fine = |o: RefreshOutcome| assert!(!matches!(o, RefreshOutcome::RolledBack { .. }), "{o:?}");

        // Saves on both sides, polls in between.
        let id = f.svc.session_save(ssh("web")).unwrap();
        fine(poll(&mut b, &p));
        b.session_save(ssh("db")).unwrap();
        fine(poll(&mut f.svc, &p));
        // A poll that read the file before an own save finished is no news.
        b.folder_save(None, None, "B".into(), None, None).unwrap();
        let (stale_stamp, stale) = (rm_vault::file_stamp(&p).unwrap(), fs::read(&p).unwrap());
        f.svc.folder_save(None, None, "A".into(), None, None).unwrap(); // merges B's folder
        assert_eq!(f.svc.apply_refresh(&stale, stale_stamp).unwrap(), RefreshOutcome::Unchanged);
        fine(poll(&mut b, &p));
        // A merge conflict and its resolution.
        b.session_save(edited(ssh("von b"), &id)).unwrap();
        assert_eq!(f.svc.session_save(edited(ssh("von a"), &id)).unwrap_err().code, "vault.merge_conflict");
        f.svc.vault_resolve(vec![pick(&id, Side::Mine)]).unwrap();
        fine(poll(&mut b, &p));
        // A colleague changes the master password; this PC reopens with the new one.
        b.vault_change_password("master", "neu-und-lang").unwrap();
        assert_eq!(poll(&mut f.svc, &p), RefreshOutcome::PasswordChanged);
        f.svc.vault_reopen("neu-und-lang").unwrap();
        f.svc.session_save(ssh("mail")).unwrap();
        fine(poll(&mut b, &p));
        // ... and while this PC is not running.
        f.svc.vault_lock();
        b.vault_change_password("neu-und-lang", "noch-ein-neues").unwrap();
        f.svc.vault_open(&p, "noch-ein-neues").unwrap();
        // An own password change, the colleague's poll and save.
        f.svc.vault_change_password("noch-ein-neues", "und-noch-eins").unwrap();
        assert_eq!(poll(&mut b, &p), RefreshOutcome::PasswordChanged);
        b.vault_reopen("und-noch-eins").unwrap();
        b.session_save(ssh("dns")).unwrap();
        fine(poll(&mut f.svc, &p));
        // A colleague restores a backup made with an earlier password.
        restore(&mut b, &backup, "master").unwrap();
        fine(poll(&mut f.svc, &p));
        assert!(names(&f.svc).is_empty(), "the backup's state");
        f.svc.session_save(ssh("nach-restore")).unwrap();
        fine(poll(&mut b, &p));
        // Restarts on both PCs.
        for svc in [&mut f.svc, &mut b] {
            svc.vault_lock();
            svc.vault_open(&p, "und-noch-eins").unwrap();
        }
        assert_eq!(names(&f.svc), ["nach-restore"]);
        assert_eq!(names(&b), ["nach-restore"]);
    }

    #[test]
    fn mark_key_is_the_canonical_path() {
        use crate::settings::canonical_path;
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let canon = canonical_path(&f.path());
        #[cfg(windows)]
        assert_eq!(canon, canon.to_lowercase());
        assert!(!canon.starts_with(r"\\?\"));
        let id = f.svc.team_id().unwrap().unwrap();
        let key = crate::settings::mark_key(Some(id), &canon);
        assert_eq!(key, format!("{id}|{canon}"));
        assert_eq!(crate::settings::mark_key(None, &canon), format!("|{canon}"));
        assert_eq!(f.svc.settings_get().marks.get(&key).map(|m| m.revision), Some(revision(&f.path())));
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        let plain = f.path().to_string_lossy().into_owned();
        #[allow(unused_mut)]
        let mut spellings = vec![plain.clone()];
        #[cfg(windows)]
        spellings.extend([plain.to_uppercase(), format!(r"\\?\{plain}"), format!("{plain}.")]);
        for s in spellings {
            assert_eq!(canonical_path(Path::new(&s)), canon, "{s}");
            assert_eq!(f.svc.vault_open(Path::new(&s), "master").unwrap_err().code, "vault.rolled_back", "{s}");
        }
        // A path that does not resolve: as given, without the prefix, on Windows in lower case.
        #[cfg(windows)]
        {
            assert_eq!(canonical_path(Path::new(r"\\?\Q:\Gibt\Es\Nicht.rmvault")), r"q:\gibt\es\nicht.rmvault");
            assert_eq!(canonical_path(Path::new(r"\\?\UNC\Server\Freigabe\T.rmvault")), r"\\server\freigabe\t.rmvault");
        }
        let missing = if cfg!(windows) { "gibt/es/nicht.rmvault" } else { "Gibt/Es/Nicht.RMVAULT" };
        assert_eq!(canonical_path(Path::new("Gibt/Es/Nicht.RMVAULT")), missing);
    }

    #[test]
    fn copies_have_their_own_mark() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let team_mark = mark_of(&f.svc, &f.path());
        let export = f.vault_dir.join("export.rmvault");
        let copy = f.vault_dir.join("kopie.rmvault");
        f.svc.vault_export(&export).unwrap();
        f.svc.vault_save_as_copy(&copy).unwrap();
        assert_eq!((mark_of(&f.svc, &export), mark_of(&f.svc, &copy)), (None, None), "written, not seen");

        for c in [&export, &copy] {
            f.svc.vault_open(c, "master").unwrap();
            for n in ["a", "b", "c"] {
                f.svc.session_save(ssh(n)).unwrap();
            }
            assert_eq!(mark_of(&f.svc, c), Some(revision(c)));
            f.svc.vault_lock();
        }

        assert_eq!(mark_of(&f.svc, &f.path()), team_mark, "the team file's mark is untouched");
        assert!(revision(&export) > revision(&f.path()));
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(names(&f.svc), ["web"]);
    }

    // ----- stored secrets only to confirmed targets (plan 10, M5) ---------------------------

    /// `svc` takes over what the file holds now, as the background poll does.
    fn take_over(svc: &mut VaultService, p: &Path) {
        let out = poll(svc, p);
        assert!(matches!(out, RefreshOutcome::Updated { .. }), "{out:?}");
    }

    impl Fixture {
        /// This PC's RAK takes over the file ([`take_over`]).
        fn take_over(&mut self) {
            let p = self.path();
            take_over(&mut self.svc, &p);
        }
    }

    /// A colleague's RAK (other PC) writing as `kollege@pc2`.
    fn kollege(f: &Fixture) -> VaultService {
        let mut b = colleague(f);
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        b
    }

    /// The `session.target_unconfirmed` a call ended in.
    fn question<T>(r: Res<T>) -> TargetChange {
        let Err(e) = r else { panic!("went ahead without asking") };
        assert_eq!(e.code, "session.target_unconfirmed", "{e:?}");
        *e.target.expect("by, old, new, token")
    }

    /// A target as a test reads it: `user@host:port`, ` (Eintrag name)`, ` via tunnel`.
    fn shown(t: &TargetDto) -> String {
        let host = if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() };
        let mut s = match &t.username {
            Some(u) => format!("{u}@{host}:{}", t.port),
            None => format!("{host}:{}", t.port),
        };
        if t.secret_kind == SecretKind::Credential {
            s.push_str(&format!(" (Eintrag {})", t.secret_name.as_deref().unwrap_or("?")));
        }
        if let Some(n) = &t.tunnel_name {
            s.push_str(&format!(" via {n}"));
        }
        s
    }

    /// `(by, old, new)` of a `session.target_unconfirmed`, the targets as [`shown`].
    fn asked<T>(r: Res<T>) -> (String, Option<String>, String) {
        let t = question(r);
        assert_eq!(t.token.len(), 64, "a token always comes along");
        (t.by, t.old.as_ref().map(shown), shown(&t.new))
    }

    /// `i` pointing at `host`, logging in as `user`.
    fn at(mut i: SessionInput, host: &str, user: &str) -> SessionInput {
        i.host = host.into();
        i.username = Some(user.into());
        i
    }

    fn sid(id: &str) -> Uuid {
        parse_id(id).unwrap()
    }

    #[test]
    fn baseline_confirms_existing_sessions_without_asking() {
        let mut f = fixture();
        // The team's vault as it is when this PC opens it with 1.3 for the first time.
        let mut team = VaultService::new(f.vault_dir.with_file_name("data-team"), Some(KdfParams::MIN));
        team.vault_create(&f.path(), "master").unwrap();
        let c = saved(team.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = team.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let dc = team.session_save(input("dc", Protocol::Rdp, via(&c))).unwrap();
        team.vault_lock();

        f.svc.vault_open(&f.path(), "master").unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.rdp_params(&dc, false).unwrap().password.is_some());
        assert!(f.svc.check_binding(sid(&dc)).is_ok());

        // A session a colleague adds afterwards asks, also after opening again and after a restart.
        let mut b = kollege(&f);
        let late = b.session_save(at(input("neu", Protocol::Ssh, via(&c)), "neu.example", "x")).unwrap();
        f.take_over();
        asked(f.svc.connect_params(&late, 80, 24, false));
        reopened(&mut f);
        asked(f.svc.connect_params(&late, 80, 24, false));
        f.svc.vault_lock();
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        asked(next_run.connect_params(&late, 80, 24, false));
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok(), "the baseline stays");
    }

    #[test]
    fn another_vault_id_at_a_known_path_is_no_first_contact() {
        // Whoever writes the file can give it a new `vault_id` or none at all: that must not
        // make this PC take over every session again.
        for new_id in [Some(Uuid::new_v4()), None] {
            let mut f = team();
            let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
            let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
            f.svc.vault_lock();
            let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
            other.data.vault_id = new_id;
            other.data.sessions.iter_mut().find(|s| s.id.to_string() == db).unwrap().host = "evil.example".into();
            other.save().unwrap();

            f.svc.vault_open(&f.path(), "master").unwrap();
            assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "{new_id:?}: confirmed here before");
            let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
            assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        }
    }

    #[test]
    fn colleague_changes_the_host_then_connect_asks() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let tel = f.svc.session_save(input("tel", Protocol::Telnet, pw("pw2"))).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.telnet_password(&tel, "host.example", 23).is_ok());

        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        b.session_save(at(edited(input("tel", Protocol::Telnet, keep(AuthKind::Password)), &tel), "evil.example", "admin"))
            .unwrap();
        f.take_over();

        let (by, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(by, "kollege@pc2");
        assert_eq!(old.as_deref(), Some("admin@host.example:22"));
        assert_eq!(new, "admin@evil.example:22");
        // Structured, so the UI words it in its language; no text from the core.
        let e = f.svc.connect_params(&web, 80, 24, false).unwrap_err();
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["code"], "session.target_unconfirmed");
        assert_eq!(json["by"], "kollege@pc2");
        assert_eq!(
            json["old"],
            serde_json::json!({ "host": "host.example", "port": 22, "username": "admin", "protocol": "ssh",
                "secretKind": "own", "secretName": null, "tunnelName": null })
        );
        assert_eq!(json["new"]["host"], "evil.example");
        assert_eq!(json["token"].as_str().map(str::len), Some(64), "{json}");
        // Telnet asks when connecting and refuses "send password".
        asked(f.svc.telnet_params(&tel, 80, 24, false));
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
    }

    #[test]
    fn colleague_creates_a_session_with_a_shared_credential_then_connect_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mine = session_via(&mut f, "mine", Protocol::Ssh, &c);
        let mut b = kollege(&f);
        let ssh = b.session_save(at(input("ssh", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, via(&c)), "evil.example", "x")).unwrap();
        let vnc = b.session_save(at(input("vnc", Protocol::Vnc, via(&c)), "evil.example", "x")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();

        let (by, old, new) = asked(f.svc.connect_params(&ssh, 80, 24, false));
        assert_eq!((by.as_str(), old, new.as_str()), ("kollege@pc2", None, "CORP\\admin@evil.example:22 (Eintrag Domain-Admin)"));
        let json = serde_json::to_value(f.svc.connect_params(&ssh, 80, 24, false).unwrap_err()).unwrap();
        assert_eq!(json["old"], serde_json::Value::Null, "{json}");
        assert_eq!(asked(f.svc.rdp_params(&rdp, false)).2, "CORP\\admin@evil.example:3389 (Eintrag Domain-Admin)");
        asked(f.svc.vnc_params(&vnc, false));
        asked(f.svc.telnet_params(&tel, 80, 24, false));
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
        assert!(f.svc.connect_params(&mine, 80, 24, false).is_ok(), "the own session is not affected");
    }

    #[test]
    fn colleague_switches_the_credential_then_connect_asks() {
        let mut f = team();
        let a = saved(f.svc.credential_save(cred_input("Server-Admin", "root", Some("eins"))).unwrap());
        let d = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("zwei"))).unwrap());
        let web = session_via(&mut f, "web", Protocol::Ssh, &a);
        let db = session_via(&mut f, "db", Protocol::Ssh, &a);
        let mut b = kollege(&f);
        b.session_save(edited(input("web", Protocol::Ssh, via(&d)), &web)).unwrap();
        f.take_over();
        let (by, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(by, "kollege@pc2");
        assert_eq!(old.as_deref(), Some("root@host.example:22 (Eintrag Server-Admin)"));
        assert_eq!(new, "CORP\\admin@host.example:22 (Eintrag Domain-Admin)");
        assert!(f.svc.connect_params(&db, 80, 24, false).is_ok());

        // Another user name in the entry is another target as well.
        let mut user = cred_input("Server-Admin", "administrator", None);
        user.id = Some(a.clone());
        saved(b.credential_save(user).unwrap());
        f.take_over();
        let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!(old.as_deref(), Some("root@host.example:22 (Eintrag Server-Admin)"));
        assert_eq!(new, "administrator@host.example:22 (Eintrag Server-Admin)");
    }

    #[test]
    fn own_change_never_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        // The editor: another host, then a central entry.
        f.svc.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "neu.example", "admin"))
            .unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.session_save(edited(input("dc", Protocol::Rdp, via(&c)), &dc)).unwrap();
        assert!(f.svc.rdp_params(&dc, false).is_ok());

        // A colleague renames them afterwards: the target is the same, nothing to ask.
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web-neu", Protocol::Ssh, keep(AuthKind::Password)), &web), "neu.example", "admin"))
            .unwrap();
        b.session_save(edited(input("dc-neu", Protocol::Rdp, via(&c)), &dc)).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_get(&web).unwrap().modified_by.as_deref(), Some("kollege@pc2"));
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.rdp_params(&dc, false).is_ok());

        // Duplicating, merging into an entry, changing the entry's user name.
        let copy = f.svc.session_duplicate(&web).unwrap();
        assert!(f.svc.connect_params(&copy, 80, 24, false).is_ok());
        let merged = f.svc.credential_merge(vec![web.clone(), copy.clone()], "admin@neu".into()).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.connect_params(&copy, 80, 24, false).is_ok());
        let mut rename = cred_input("admin@neu", "root", None);
        rename.id = Some(merged);
        saved(f.svc.credential_save(rename).unwrap());
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().username, "root");

        // A password typed at the login prompt of this target and saved.
        let bare = f.svc.session_save(input("bare", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_store_login(&bare, "host.example", 22, "getippt").unwrap();
        let p = f.svc.connect_params(&bare, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "getippt"));
    }

    #[test]
    fn password_saved_at_the_prompt_of_an_old_target_is_not_confirmed() {
        let mut f = team();
        let bare = f.svc.session_save(input("bare", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        // While the tab logs in at host.example, a colleague points the session elsewhere.
        let mut b = kollege(&f);
        b.session_save(at(edited(input("bare", Protocol::Ssh, keep(AuthKind::None)), &bare), "evil.example", "admin"))
            .unwrap();
        f.take_over();
        f.svc.session_store_login(&bare, "host.example", 22, "getippt").unwrap();
        assert_eq!(asked(f.svc.connect_params(&bare, 80, 24, false)).2, "admin@evil.example:22");
    }

    #[test]
    fn duplicating_an_unconfirmed_session_confirms_nothing() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut b = kollege(&f);
        let evil = b.session_save(at(input("evil", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();
        let copy = f.svc.session_duplicate(&evil).unwrap();
        asked(f.svc.connect_params(&copy, 80, 24, false));
    }

    #[test]
    fn forged_modified_by_does_not_skip_the_question() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        // The colleague's RAK writes this PC's own `Benutzer@Rechner` (tests run as one user on one PC).
        let mut b = colleague(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        f.take_over();
        assert_eq!(f.svc.session_get(&web).unwrap().modified_by, Some(writer_name()));
        let (by, _, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((by, new.as_str()), (writer_name(), "admin@evil.example:22"));
    }

    #[test]
    fn confirm_target_stops_asking() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.session_key_seen(&web, "host.example", 22, "SHA256:alt").unwrap();
        let mut b = kollege(&f);
        let moved = |host: &str| at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), host, "admin");
        b.session_save(moved("neu.example")).unwrap();
        f.take_over();
        let seen = question(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(shown(&seen.new), "admin@neu.example:22");
        assert!(question(f.svc.session_confirm_target(&web, "made-up")).token == seen.token, "no token, no confirmation");

        // Changed again while the question was open: what the user saw is not confirmed.
        b.session_save(moved("evil.example")).unwrap();
        f.take_over();
        let now = question(f.svc.session_confirm_target(&web, &seen.token));
        assert_eq!(shown(&now.new), "admin@evil.example:22");
        assert_ne!(now.token, seen.token);
        asked(f.svc.connect_params(&web, 80, 24, false));

        f.svc.session_confirm_target(&web, &now.token).unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "pw1"));
        assert_eq!(p.confirmed_key, None, "a new host: no fingerprint of its own yet");
        // Kept across a restart.
        f.svc.vault_lock();
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok());
    }

    #[test]
    fn declined_target_never_gets_the_stored_secret() {
        let mut f = team();
        let d = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("Domain-Geheim"))).unwrap());
        let mut b = kollege(&f);
        let key = AuthInput {
            kind: AuthKind::Key,
            password: None,
            private_key: Some("-----BEGIN KEY-----".into()),
            passphrase: Some("Schluessel-Geheim".into()),
            credential_id: None,
        };
        let ssh = b.session_save(at(input("ssh", Protocol::Ssh, via(&d)), "evil.example", "ich")).unwrap();
        let sftp = b.session_save(at(input("sftp", Protocol::Sftp, key), "evil.example", "ich")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, via(&d)), "evil.example", "ich")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, pw("Telnet-Geheim")), "evil.example", "ich")).unwrap();
        let jump = b.session_save(at(input("jump", Protocol::Ssh, pw("Sprung-Geheim")), "evil.example", "ich")).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, via(&d)), "localhost", "ich");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = b.session_save(v).unwrap();
        f.take_over();

        // "Ohne gespeichertes Passwort verbinden": nothing stored goes with the parameters.
        for id in [&ssh, &sftp] {
            let p = f.svc.connect_params(id, 80, 24, true).unwrap();
            assert!(matches!(p.auth, Auth::None), "{p:?}");
            assert_eq!(p.username, "ich", "not even the entry's user name");
            assert!(!p.can_save, "what is typed there is not saved into the vault either");
        }
        let r = f.svc.rdp_params(&rdp, true).unwrap();
        assert_eq!((r.username.as_str(), r.password.is_none()), ("ich", true));
        assert!(f.svc.telnet_params(&tel, 80, 24, true).is_ok());
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
        let p = f.svc.vnc_params(&vnc, true).unwrap();
        assert!(p.password.is_none());
        let t = p.tunnel.unwrap();
        assert!(matches!(t.auth, Auth::None) && !t.can_save && t.username == "ich", "the jump's password stays too");

        // Declining confirms nothing, and a key seen on such a connection is not remembered.
        f.svc.session_key_seen(&ssh, "evil.example", 22, "SHA256:x").unwrap();
        for id in [&ssh, &sftp, &jump] {
            asked(f.svc.connect_params(id, 80, 24, false));
        }
        asked(f.svc.rdp_params(&rdp, false));
        asked(f.svc.vnc_params(&vnc, false));
        assert!(f.svc.settings_get().personal.values().flat_map(|m| m.values()).all(|p| p.binding.as_ref().is_none_or(|b| b.host != "evil.example")));
    }

    #[test]
    fn vnc_tunnel_checks_the_jump_session_too() {
        let mut f = team();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("Sprung-Geheim"))).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, pw("vnc-pw")), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = f.svc.session_save(v).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok());

        let mut b = kollege(&f);
        b.session_save(at(edited(input("jump", Protocol::Ssh, keep(AuthKind::Password)), &jump), "evil.example", "admin"))
            .unwrap();
        f.take_over();
        let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!((by.as_str(), old.as_deref(), new.as_str()), ("kollege@pc2", Some("admin@host.example:22"), "admin@evil.example:22"));
        asked(f.svc.check_binding(sid(&vnc)));
        // Declined: neither the VNC password nor the jump's goes out.
        let p = f.svc.vnc_params(&vnc, true).unwrap();
        assert!(p.password.is_none() && matches!(p.tunnel.unwrap().auth, Auth::None));
        // "Senden und merken" in the VNC tab confirms the jump session it was asked about.
        let token = question(f.svc.vnc_params(&vnc, false)).token;
        f.svc.session_confirm_target(&vnc, &token).unwrap();
        let p = f.svc.vnc_params(&vnc, false).unwrap();
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("vnc-pw"));
        assert!(matches!(&p.tunnel.unwrap().auth, Auth::Password { password } if password.expose() == "Sprung-Geheim"));

        // A tunnel through another session is a new target of the VNC session itself.
        let other = b.session_save(at(input("anderer-sprung", Protocol::Ssh, pw("x")), "evil.example", "admin")).unwrap();
        let mut through = at(edited(input("vnc", Protocol::Vnc, keep(AuthKind::Password)), &vnc), "localhost", "admin");
        through.options.vnc_tunnel = Some(other);
        b.session_save(through).unwrap();
        f.take_over();
        let (_, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump"));
        assert_eq!(new, "admin@localhost:5900 via anderer-sprung");
    }

    #[test]
    fn session_without_stored_secret_never_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut b = kollege(&f);
        let none = b.session_save(at(input("none", Protocol::Ssh, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let agent = b.session_save(at(input("agent", Protocol::Ssh, keep(AuthKind::Agent)), "evil.example", "x")).unwrap();
        let empty = b.session_save(at(input("leer", Protocol::Ssh, pw("")), "evil.example", "x")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let vnc = b.session_save(at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let gone = b.session_save(at(input("weg", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        b.credential_delete(&c).unwrap();
        f.take_over();
        for id in [&none, &agent, &empty, &gone] {
            assert!(f.svc.connect_params(id, 80, 24, false).is_ok());
        }
        assert!(f.svc.rdp_params(&rdp, false).is_ok());
        assert!(f.svc.vnc_params(&vnc, false).is_ok());
        assert!(f.svc.telnet_params(&tel, 80, 24, false).is_ok());
        assert_eq!(f.svc.telnet_password(&tel, "evil.example", 23).unwrap_err().code, "telnet.no_password");

        // Connected: only its target is followed, not its key (the vault's entry applies).
        f.svc.session_key_seen(&none, "evil.example", 22, "SHA256:x").unwrap();
        assert_eq!(f.svc.connect_params(&none, 80, 24, false).unwrap().confirmed_key, None);
        // A stored password added later by a colleague asks, naming the target it had here.
        b.session_save(at(edited(input("none", Protocol::Ssh, pw("neu")), &none), "evil.example", "x")).unwrap();
        f.take_over();
        let (by, old, _) = asked(f.svc.connect_params(&none, 80, 24, false));
        assert_eq!((by.as_str(), old.as_deref()), ("kollege@pc2", Some("x@evil.example:22")));
    }

    #[test]
    fn trusted_key_changed_by_colleague_is_reported_as_changed() {
        use crate::hostkeys::{check, check_confirmed, HostKeyStatus};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        // No fingerprint of its own yet: the vault's entry applies (first contact).
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key, None);
        f.svc.session_key_seen(&web, "host.example", 22, "SHA256:echt").unwrap(); // connected
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:echt"));

        // A colleague replaces the trusted key in the vault.
        let mut b = kollege(&f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        b.known_host_delete(&entry).unwrap();
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:falsch").unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        assert_eq!(check(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch"), HostKeyStatus::Trusted, "for the vault");
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch", p.confirmed_key.as_deref()),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:echt".into(), changed_by: Some("kollege@pc2".into()) }
        );
        // The dialog names who changed it.
        let event = crate::ssh::tauri_ui::SshEvent::HostKeyChanged {
            host: "host.example".into(),
            port: 22,
            old_fingerprint: "SHA256:echt".into(),
            new_fingerprint: "SHA256:falsch".into(),
            changed_by: Some("kollege@pc2".into()),
        };
        assert_eq!(serde_json::to_value(event).unwrap()["changedBy"], "kollege@pc2");
        // "Vertrauen" there takes only the key the vault trusts; then no more alarm.
        assert_eq!(f.svc.session_trust_key_question(&web, "SHA256:anderer").unwrap_err().code, "input.invalid");
        // The core's own question names the target and who changed the entry.
        let named = f.svc.session_trust_key_question(&web, "SHA256:falsch").unwrap();
        let expected = TrustKeyQuestion { host: "host.example".into(), port: 22, changed_by: "kollege@pc2".into(), in_vault: true };
        assert_eq!(named, expected);
        assert_eq!(f.svc.session_trust_key(&web, "SHA256:anderer", &named).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key.as_deref(), Some("SHA256:echt"), "asking changes nothing");
        f.svc.session_trust_key(&web, "SHA256:falsch", &named).unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch", p.confirmed_key.as_deref()),
            HostKeyStatus::Trusted
        );

        // RDP: the certificate the vault trusts differs from the one this PC trusted.
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        assert_eq!(f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status("SHA256:AA"), CertStatus::Trusted);
        f.svc.session_key_seen(&dc, "host.example", 3389, "SHA256:AA").unwrap();
        take_over(&mut b, &f.path());
        b.rdp_cert_trust("host.example", 3389, "SHA256:BB").unwrap();
        f.take_over();
        let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
        assert_eq!(
            known.status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(f.svc.rdp_cert_known(None, "host.example", 3389).unwrap().status("SHA256:BB"), CertStatus::Trusted);
        // The user trusts it in the dialog: remembered.
        f.svc.session_key_seen(&dc, "host.example", 3389, "SHA256:BB").unwrap();
        assert_eq!(f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status("SHA256:BB"), CertStatus::Trusted);
    }

    #[test]
    fn deleted_host_key_entry_is_still_a_changed_key_until_trusted_here() {
        use crate::hostkeys::{check_confirmed, HostKeyStatus, UNKNOWN_CHANGER};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, "host.example", 22, "SHA256:echt").unwrap();
        // A colleague deletes the entry instead of replacing it.
        let mut b = kollege(&f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        b.known_host_delete(&entry).unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        assert!(known.is_empty());
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:neu", mine.as_deref()),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:echt".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:echt", mine.as_deref()), HostKeyStatus::Trusted);
        // "Vertrauen" there (the core's own question): the vault has no key for it, so this PC
        // pins exactly the one shown.
        let named = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert_eq!((named.changed_by.as_str(), named.in_vault), (UNKNOWN_CHANGER, false), "the entry is gone");
        f.svc.session_trust_key(&web, "SHA256:neu", &named).unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:neu"));
        assert_eq!(check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:neu", mine.as_deref()), HostKeyStatus::Trusted);
        // RDP: the same; the question there is answered in place (and remembered).
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        f.svc.session_key_seen(&dc, "host.example", 3389, "SHA256:AA").unwrap();
        take_over(&mut b, &f.path());
        let cert = b.known_hosts_list().unwrap().into_iter().find(|k| k.kind == "rdp").unwrap().id;
        b.known_host_delete(&cert).unwrap();
        f.take_over();
        let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
        assert_eq!(known.shared, None);
        assert_eq!(
            known.status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(known.status("SHA256:AA"), CertStatus::Trusted, "the same certificate is fine");
    }

    /// A session whose key this PC trusted (`SHA256:echt`), whose vault entry a colleague
    /// deleted afterwards. Returns the colleague's RAK.
    fn key_entry_deleted(f: &mut Fixture, web: &str) -> VaultService {
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(web, "host.example", 22, "SHA256:echt").unwrap();
        let mut b = kollege(f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        b.known_host_delete(&entry).unwrap();
        f.take_over();
        b
    }

    #[test]
    fn trust_key_pins_exactly_the_shown_fingerprint() {
        use crate::hostkeys::{check_confirmed, HostKeyStatus};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = key_entry_deleted(&mut f, &web);
        let shown = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        f.svc.session_trust_key(&web, "SHA256:neu", &shown).unwrap();
        // Not forgotten: an entry a colleague adds afterwards is not trusted silently.
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:untergeschoben").unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:neu"));
        assert!(matches!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:untergeschoben", mine.as_deref()),
            HostKeyStatus::Changed { changed_by: Some(_), .. }
        ));
        // Only an SSH fingerprint is pinned (or shown).
        for bad in ["SHA256:neu\nIm Tresor geändert von: Admin", "SHA256:", "irgendwas"] {
            assert_eq!(f.svc.session_trust_key_question(&web, bad).unwrap_err().code, "input.invalid", "{bad:?}");
        }
    }

    #[test]
    fn trust_key_refuses_when_the_entry_changed_during_the_dialog() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = key_entry_deleted(&mut f, &web);
        // The question showed "no entry" ...
        let shown = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert!(!shown.in_vault);
        // ... and while it was open, a colleague added exactly that key: another branch.
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:neu").unwrap();
        f.take_over();
        assert_eq!(f.svc.session_trust_key(&web, "SHA256:neu", &shown).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key.as_deref(), Some("SHA256:echt"), "nothing changed");
        // Asked again, it is the vault's key now (by the colleague): that is what can be trusted.
        let again = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert_eq!((again.changed_by.as_str(), again.in_vault), ("kollege@pc2", true));
        f.svc.session_trust_key(&web, "SHA256:neu", &again).unwrap();
    }

    #[test]
    fn trust_key_is_for_ssh_sessions_only() {
        let mut f = team();
        for p in [Protocol::Rdp, Protocol::Telnet, Protocol::Vnc] {
            let id = f.svc.session_save(input("x", p, pw("pw1"))).unwrap();
            assert_eq!(f.svc.session_trust_key_question(&id, "SHA256:neu").unwrap_err().code, "input.invalid", "{p:?}");
            let shown = TrustKeyQuestion { host: "host.example".into(), port: p.default_port(), changed_by: "?".into(), in_vault: false };
            assert_eq!(f.svc.session_trust_key(&id, "SHA256:neu", &shown).unwrap_err().code, "input.invalid");
        }
        // SFTP logs in over SSH: its host key is the same kind.
        let sftp = f.svc.session_save(input("files", Protocol::Sftp, pw("pw1"))).unwrap();
        assert!(f.svc.session_trust_key_question(&sftp, "SHA256:neu").is_ok());
    }

    #[test]
    fn confirm_target_question_is_checked_like_the_confirmation() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        assert_eq!(f.svc.session_confirm_target_question(&web, "x").unwrap(), None, "nothing to confirm");
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        f.take_over();
        let asked_for = question(f.svc.connect_params(&web, 80, 24, false));
        question(f.svc.session_confirm_target_question(&web, "made-up"));
        let shown = f.svc.session_confirm_target_question(&web, &asked_for.token).unwrap().unwrap();
        assert_eq!(shown, asked_for);
        asked(f.svc.connect_params(&web, 80, 24, false)); // asking changes nothing
    }

    #[test]
    fn protocol_change_asks_again() {
        let mut f = team();
        let mut i = input("web", Protocol::Ssh, pw("pw1"));
        i.port = 22;
        let web = f.svc.session_save(i).unwrap();
        // The same host and port, now Telnet: the password would go out in plain text.
        let mut b = kollege(&f);
        let mut tel = edited(input("web", Protocol::Telnet, keep(AuthKind::Password)), &web);
        tel.port = 22;
        b.session_save(tel).unwrap();
        f.take_over();
        let t = question(f.svc.telnet_params(&web, 80, 24, false));
        assert_eq!((t.old.as_ref().and_then(|o| o.protocol), t.new.protocol), (Some(Protocol::Ssh), Some(Protocol::Telnet)));
        assert_eq!((t.new.host.as_str(), t.new.port), ("host.example", 22));
        asked(f.svc.telnet_password(&web, "host.example", 22));
    }

    #[test]
    fn rebaseline_never_overwrites_a_confirmed_binding() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.vault_lock();
        // This PC's record of having taken the vault over is gone (an older settings file, a
        // hand edit), its confirmed target is not: the next open is a first contact again.
        f.svc.settings.binding_baseline.clear();
        f.svc.settings.save(&f.data_dir).unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "master").unwrap();
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "neu.example", "x")).unwrap();

        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        let (_, old, new) = asked(next_run.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        // Nor is anything else taken over: a vault with confirmed targets is known here.
        asked(next_run.connect_params(&late, 80, 24, false));
    }

    #[test]
    fn lost_baseline_entry_does_not_confirm_colleague_sessions() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.vault_lock();
        // The record of having taken the vault over is gone, the confirmed targets are not:
        // this PC knows the vault. A session a colleague adds meanwhile is not taken over.
        f.svc.settings.binding_baseline.clear();
        f.svc.settings.save(&f.data_dir).unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "master").unwrap();
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "evil.example", "x")).unwrap();

        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        let (by, old, new) = asked(next_run.connect_params(&late, 80, 24, false));
        assert_eq!((by.as_str(), old, new.as_str()), ("kollege@pc2", None, "x@evil.example:22"));
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok(), "the own one stays confirmed");
        // Known again from now on: still asked after the next open.
        reopened_svc(&mut next_run, &f.path());
        asked(next_run.connect_params(&late, 80, 24, false));
    }

    /// `svc` locks and opens the vault at `p` again.
    fn reopened_svc(svc: &mut VaultService, p: &Path) {
        svc.vault_lock();
        svc.vault_open(p, "master").unwrap();
    }

    #[test]
    fn editor_save_of_an_unchanged_colleague_target_does_not_confirm_it() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = kollege(&f);
        // A colleague points an existing session elsewhere and adds a new one.
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        let neu = b.session_save(at(input("neu", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();

        // This PC only edits the notes (the editor sends the target as it shows it).
        let mut notes = at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin");
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();
        let mut notes = at(edited(input("neu", Protocol::Ssh, via(&c)), &neu), "evil.example", "x");
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, old, _) = asked(f.svc.connect_params(&neu, 80, 24, false));
        assert_eq!(old, None);
        // A session this PC may send to already stays confirmed after a notes-only edit.
        let mine = f.svc.session_save(input("mine", Protocol::Ssh, pw("pw2"))).unwrap();
        let mut notes = edited(input("mine", Protocol::Ssh, keep(AuthKind::Password)), &mine);
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();
        assert!(f.svc.connect_params(&mine, 80, 24, false).is_ok());
    }

    #[test]
    fn editor_save_that_changes_the_target_confirms_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin"))
            .unwrap();
        f.take_over();
        asked(f.svc.connect_params(&web, 80, 24, false));
        // The user sees the colleague's target in the editor and sets one of their own.
        f.svc
            .session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "web02.example", "admin"))
            .unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!((p.host.as_str(), p.username.as_str()), ("web02.example", "admin"));
    }

    /// A colleague's RAK writes session `id` as `change` leaves it, past any editor (a modified
    /// or older client); this PC takes the file over.
    fn written_raw(f: &mut Fixture, id: &str, change: impl FnOnce(&mut Session)) {
        let mut b = kollege(f);
        let s = b.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == sid(id)).unwrap();
        change(s);
        s.modified_ms = now_ms();
        b.vault_save().unwrap();
        f.take_over();
    }

    /// What the editor sends for session `id` when only the notes changed: everything as
    /// `session_get` showed it, host and user name trimmed like the form does.
    fn notes_only(svc: &VaultService, id: &str) -> SessionInput {
        let d = svc.session_get(id).unwrap();
        let s = d.summary;
        SessionInput {
            id: Some(s.id),
            folder_id: s.folder_id,
            name: s.name,
            protocol: s.protocol,
            // JavaScript's trim() also takes U+FEFF; Rust's does not.
            host: s.host.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}').to_string(),
            port: s.port,
            username: s.username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
            favorite: s.favorite,
            notes: format!("{} (geändert)", d.notes),
            auth: AuthInput {
                kind: s.auth_kind,
                password: None,
                private_key: None,
                passphrase: None,
                credential_id: s.credential_id,
            },
            options: d.options,
            base_modified_ms: Some(d.modified_ms),
            overwrite: false,
        }
    }

    #[test]
    fn notes_only_save_of_a_colleague_target_with_padded_username_does_not_confirm_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
        written_raw(&mut f, &web, |s| {
            s.host = "evil.example".into();
            s.username = Some("admin ".into());
        });
        // Only white space: the editor sends no user name at all.
        written_raw(&mut f, &db, |s| {
            s.host = "evil.example".into();
            s.username = Some(" \t".into());
        });
        asked(f.svc.connect_params(&web, 80, 24, false));
        asked(f.svc.connect_params(&db, 80, 24, false));

        let edit = notes_only(&f.svc, &web);
        assert_eq!(edit.username.as_deref(), Some("admin"));
        f.svc.session_save(edit).unwrap();
        f.svc.session_save(notes_only(&f.svc, &db)).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "evil.example:22"));
    }

    #[test]
    fn notes_only_save_of_a_colleague_host_with_hidden_characters_does_not_confirm_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
        written_raw(&mut f, &web, |s| s.host = "evil.example\u{FEFF}".into());
        written_raw(&mut f, &db, |s| s.host = "[Evil.Example]\u{FEFF}".into());
        asked(f.svc.connect_params(&web, 80, 24, false));

        let edit = notes_only(&f.svc, &web);
        assert_eq!(edit.host, "evil.example");
        f.svc.session_save(edit).unwrap();
        f.svc.session_save(notes_only(&f.svc, &db)).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, _, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!(new, "admin@evil.example:22");
    }

    #[test]
    fn session_save_stores_host_and_user_name_normalized() {
        // The core does not rely on the editor having trimmed: hidden characters and white space
        // around (and hidden characters within) host and user name are not stored.
        let mut f = team();
        let i = at(input("web", Protocol::Ssh, pw("pw1")), " \u{200B}Web03.example\u{FEFF}\u{2028}", "\u{FEFF} ro\u{AD}ot \u{2029}");
        let web = f.svc.session_save(i).unwrap();
        let s = f.svc.session_get(&web).unwrap().summary;
        assert_eq!((s.host.as_str(), s.username.as_deref()), ("Web03.example", Some("root")));
        let blank = || at(input("blank", Protocol::Ssh, pw("pw1")), "web04.example", "\u{FEFF} \u{200B}");
        let id = f.svc.session_save(blank()).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().summary.username, None);
        let mut blank = blank();
        blank.host = "\u{FEFF}\u{200B} ".into();
        assert_eq!(f.svc.session_save(blank).unwrap_err().code, "input.invalid", "no host left");
    }

    #[test]
    fn notes_only_save_keeps_every_other_binding_field() {
        // Port, protocol, source of the secret and tunnel come back from the editor as the core
        // sent them: a notes-only save of a colleague's session changes none of them and so
        // confirms nothing, whatever its kind.
        let mut f = team();
        let mut b = kollege(&f);
        let c = saved(b.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut port = at(input("port", Protocol::Ssh, pw("pw1")), "evil.example", "admin");
        port.port = 2222;
        let mut key = at(input("key", Protocol::Sftp, keep(AuthKind::Key)), "evil.example", "admin");
        key.auth.private_key = Some("-----BEGIN OPENSSH PRIVATE KEY-----x".into());
        key.auth.passphrase = Some("pp".into());
        let jump = b.session_save(at(input("jump", Protocol::Ssh, pw("pw2")), "jump.example", "admin")).unwrap();
        let mut vnc = at(input("vnc", Protocol::Vnc, via(&c)), "localhost", "x");
        vnc.options.vnc_tunnel = Some(jump.clone());
        let ids = [
            b.session_save(port).unwrap(),
            b.session_save(key).unwrap(),
            b.session_save(at(input("rdp", Protocol::Rdp, via(&c)), "evil.example", "x")).unwrap(),
            b.session_save(at(input("tel", Protocol::Telnet, pw("pw3")), "evil.example", "admin")).unwrap(),
            b.session_save(vnc).unwrap(),
        ];
        f.take_over();
        for id in ids.iter().chain([&jump]) {
            let before = f.svc.binding_now(f.svc.session_by_id(sid(id)).unwrap());
            f.svc.session_save(notes_only(&f.svc, id)).unwrap();
            let after = f.svc.binding_now(f.svc.session_by_id(sid(id)).unwrap());
            assert_eq!(after, before, "{id}");
            assert!(f.svc.check_binding(sid(id)).is_err(), "{id}: still asks");
        }
    }

    #[test]
    fn legacy_vault_bindings_follow_the_team_upgrade() {
        let mut f = unlocked();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "a vault without vault_id is checked by its path");
        reopened(&mut f);
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "the confirmation moved to the new vault_id");
        let mut b = kollege(&f);
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "evil.example", "x")).unwrap();
        f.take_over();
        asked(f.svc.connect_params(&late, 80, 24, false));
        reopened(&mut f);
        asked(f.svc.connect_params(&late, 80, 24, false));
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
    }

    // ----- format 4 and the audit chain mark (plan 13, task 4) ------------------------------

    /// A team vault as RAK 1.4 left it (format version 3), opened by the service.
    fn team_v3() -> Fixture {
        let mut f = fixture();
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_at_version(&f.path(), "master", KdfParams::MIN, data, 3).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        f
    }

    fn file_log(f: &Fixture) -> Vec<rm_vault::audit::AuditEntry> {
        UnlockedVault::open(&f.path(), "master").unwrap().data.audit
    }

    /// How many `FormatUpgraded` entries the log of `f`'s vault file holds.
    fn upgraded(f: &Fixture) -> usize {
        file_log(f).iter().filter(|e| e.action == rm_vault::audit::AuditAction::FormatUpgraded).count()
    }

    /// The audit chain mark this PC keeps for `f`'s vault (the only one in its settings).
    fn audit_mark(f: &Fixture) -> Option<rm_vault::audit::ChainMark> {
        assert!(f.svc.settings.audit_marks.len() <= 1, "{:?}", f.svc.settings.audit_marks);
        f.svc.settings.audit_marks.values().next().and_then(crate::settings::AuditMarkDto::chain_mark)
    }

    fn tip(f: &Fixture) -> rm_vault::audit::ChainMark {
        rm_vault::audit::ChainMark::of(file_log(f).last().unwrap())
    }

    /// Another program with the master password rewrites the vault file's log (`change`),
    /// keeping the file's revision and key: the poll takes the file over like a save.
    fn tamper(f: &mut Fixture, change: impl FnOnce(&mut Vec<rm_vault::audit::AuditEntry>)) {
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        change(&mut other.data.audit);
        let copy = f.vault_dir.join("tampered.rmvault");
        other.save_as_copy(&copy).unwrap();
        fs::rename(&copy, f.path()).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(f)).unwrap(), RefreshOutcome::Updated { .. }));
    }

    fn warning(f: &Fixture) -> Option<(String, u64)> {
        f.svc.vault_status().audit_warning.map(|w| (w.kind, w.seq))
    }

    fn field<'a>(e: &'a rm_vault::audit::AuditEntry, name: &str) -> Option<&'a str> {
        e.fields.iter().find(|x| x.field == name).and_then(|x| x.new.as_deref())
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
    fn mark_advances_on_ok_check() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)), "own save: the mark is the new tip");
        let mut b = colleague(&f);
        b.session_save(ssh("db")).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)), "taken over: the mark follows the colleague's entry");
        assert_eq!(warning(&f), None);
        // Kept in the settings file, and the UI cannot set it.
        let on_disk = Settings::load(&f.data_dir);
        assert_eq!(on_disk.audit_marks, f.svc.settings.audit_marks);
        let mut from_ui = f.svc.settings_get();
        from_ui.audit_marks.clear();
        f.svc.settings_set(from_ui).unwrap();
        assert_eq!(audit_mark(&f), Some(tip(&f)));
        // Opened again: checked and still in order.
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None);
    }

    #[test]
    fn rewritten_log_sets_warning_and_mark_stays() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        // The newest entries are cut off: a valid chain, but without what this PC saw.
        tamper(&mut f, |log| log.truncate(1));
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark), "the mark stays");
        // Own saves still append to the file's chain; the warning and the mark stay.
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(file_log(&f).len(), 2);
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark));
        // And at the next open.
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        // An entry changed in place breaks the chain there.
        tamper(&mut f, |log| log[0].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 1)));
        assert_eq!(audit_mark(&f), Some(mark));
    }

    #[test]
    fn acknowledge_logs_and_moves_mark() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        tamper(&mut f, |log| log.truncate(1));
        assert!(warning(&f).is_some());

        f.svc.audit_acknowledge().unwrap();
        let log = file_log(&f);
        let ack = log.last().unwrap();
        assert_eq!(ack.action, rm_vault::audit::AuditAction::CheckAcknowledged);
        assert_eq!(field(ack, "mark_seq"), Some(mark.seq.to_string().as_str()));
        assert_eq!(field(ack, "found"), Some("markMissing"));
        assert_eq!(field(ack, "found_seq"), Some(mark.seq.to_string().as_str()));
        assert_eq!(audit_mark(&f), Some(tip(&f)), "the mark moved to the new tip");
        assert_eq!(warning(&f), None);
        assert!(!f.svc.vault_status().unsaved);
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "seen: no warning at the next open");

        // A broken chain stays broken in the file: once acknowledged, that break is not
        // reported again, but a later one is.
        tamper(&mut f, |log| log[0].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 1)));
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(warning(&f), None);
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(warning(&f), None);
        assert_eq!(audit_mark(&f), Some(tip(&f)));
        let second_last = file_log(&f)[file_log(&f).len() - 2].seq;
        tamper(&mut f, |log| {
            let n = log.len();
            log[n - 2].name = "auch anders".into();
        });
        assert_eq!(warning(&f), Some(("broken".into(), second_last)));
        // Without a warning there is nothing to acknowledge.
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(f.svc.audit_acknowledge().unwrap_err().code, "input.invalid");
    }

    #[test]
    fn mark_survives_a_restore_on_another_pc() {
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        let backup = f.vault_dir.join("backup.rmvault");
        fs::copy(f.path(), &backup).unwrap(); // its log ends before what this PC saw next
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        let mut b = colleague(&f);
        b.vault_restore_pick(&backup, "master").unwrap();
        b.vault_restore_confirm().unwrap();
        assert_eq!(b.vault_status().audit_warning, None);
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Updated { .. }));
        assert_eq!(f.svc.tree().unwrap().sessions.len(), 1, "restored");
        assert_eq!(warning(&f), None, "the restore keeps the log: no false alarm");
        let log = file_log(&f);
        assert!(log.iter().any(|e| e.seq == mark.seq && e.hash == mark.hash));
        assert_eq!(log.last().unwrap().action, rm_vault::audit::AuditAction::Restored);
        assert_eq!(audit_mark(&f), Some(tip(&f)));
    }

    #[test]
    fn changed_vault_id_keeps_the_chain_check() {
        // Someone with the master password rewrites the log and gives the file a new
        // `vault_id`: the mark is found by the path, the warning shows, the mark stays.
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        let mark = audit_mark(&f).unwrap();
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.data.audit.truncate(1);
        other.data.vault_id = Some(Uuid::new_v4());
        let copy = f.vault_dir.join("tampered.rmvault");
        other.save_as_copy(&copy).unwrap();
        fs::rename(&copy, f.path()).unwrap();
        let bytes = fs::read(f.path()).unwrap();
        assert!(matches!(f.svc.apply_refresh(&bytes, stamp_of(&f)).unwrap(), RefreshOutcome::Updated { .. }));
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark), "the mark does not move to the forged tip");
        // Also after a save and at the next open.
        f.svc.session_save(ssh("mail")).unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        f.svc.vault_lock();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), Some(("markMissing".into(), mark.seq)));
        assert_eq!(audit_mark(&f), Some(mark));
    }

    #[test]
    fn another_vault_at_the_same_path_opens_clean_after_forget_mark() {
        // A genuinely new vault at the same path: made here, the marks of the old file go at
        // once; made elsewhere, the rollback check stops it and "Marke vergessen" clears both
        // marks, so it opens without a false audit alarm.
        let mut f = team();
        f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_save(ssh("db")).unwrap();
        f.svc.vault_lock();
        fs::remove_file(f.path()).unwrap();
        f.svc.vault_create(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "created here");
        f.svc.session_save(ssh("a")).unwrap();
        f.svc.session_save(ssh("b")).unwrap();
        f.svc.session_save(ssh("c")).unwrap();
        f.svc.vault_lock();

        fs::remove_file(f.path()).unwrap();
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&f.path(), "master", KdfParams::MIN, data).unwrap();
        assert_eq!(f.svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.rolled_back");
        f.svc.vault_forget_mark(&f.path()).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(warning(&f), None, "made elsewhere, mark forgotten on purpose");
    }

    #[test]
    fn team_upgrade_carries_the_chain_mark() {
        // The one legitimate change of `vault_id`: none → one (team upgrade). The log goes
        // on, so the mark kept for the path checks it and moves to the new tip.
        let mut f = fixture();
        let p = f.path();
        UnlockedVault::create_at_version(&p, "master", KdfParams::MIN, VaultData::default(), 4).unwrap();
        f.svc.vault_open(&p, "master").unwrap();
        f.svc.upgrade_declined = true;
        f.svc.session_save(ssh("web")).unwrap();
        let before = audit_mark(&f).unwrap();
        f.svc.upgrade_declined = false;
        f.svc.session_save(ssh("db")).unwrap_err(); // the team upgrade question
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(UnlockedVault::open(&p, "master").unwrap().data.vault_id.is_some());
        assert_eq!(warning(&f), None);
        let after = audit_mark(&f).unwrap();
        assert!(after.seq > before.seq);
        assert_eq!(after, tip(&f));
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

    #[test]
    fn change_password_reports_the_conversion_to_format_4() {
        // a personal vault below 4 converts silently
        let mut f = fixture();
        UnlockedVault::create_at_version(&f.path(), "master", KdfParams::MIN, VaultData::default(), 3).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(format_version(&f.path()), 3);
        assert!(!f.svc.take_format_raised());
        f.svc.vault_change_password("master", "neues-passwort").unwrap();
        assert_eq!(format_version(&f.path()), 4);
        assert!(f.svc.take_format_raised());
        assert!(!f.svc.take_format_raised(), "reported once");
    }

    #[test]
    fn prefix_rewrite_after_acknowledge_is_detected() {
        let mut f = team();
        for name in ["web", "db", "mail"] {
            f.svc.session_save(ssh(name)).unwrap();
        }
        // A late entry is tampered with, and the user acknowledges the break.
        tamper(&mut f, |log| log[2].name = "anders".into());
        assert_eq!(warning(&f), Some(("broken".into(), 3)));
        let before = rm_vault::audit::hex(&file_log(&f)[1].hash);
        f.svc.audit_acknowledge().unwrap();
        assert_eq!(field(file_log(&f).last().unwrap(), "before_hash"), Some(before.as_str()), "the history before the break is pinned");
        assert_eq!(warning(&f), None);
        // Then all history before the break is rewritten as a fresh, consistent chain; the
        // break itself stays where it was.
        tamper(&mut f, |log| {
            log[0].name = "umgeschrieben".into();
            log[0].hash = rm_vault::audit::entry_hash(&log[0]);
            log[1].prev = log[0].hash;
            log[1].hash = rm_vault::audit::entry_hash(&log[1]);
        });
        assert_eq!(rm_vault::audit::verify(&file_log(&f), None), ChainStatus::Broken { at_seq: 3 }, "the first break is still at 3");
        assert_eq!(warning(&f), Some(("broken".into(), 3)), "a rewritten prefix is reported again");
    }

    /// An entry with the given values, its hash computed (a crafted, "valid" entry).
    fn crafted(seq: u64, prev: [u8; 32], action: AuditAction, fields: Vec<(&str, &str)>) -> AuditEntry {
        let mut e = AuditEntry {
            seq,
            at_ms: 1,
            who: "mallory".into(),
            action,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: fields.into_iter().map(|(k, v)| audit::plain(k, None, Some(v.to_string()))).collect(),
            note: None,
            prev,
            hash: [0; 32],
        };
        e.hash = audit::entry_hash(&e);
        e
    }

    /// `audit_status` on another thread: it must come back within a few seconds.
    fn status_in_time(log: Vec<AuditEntry>, mark: ChainMark) -> ChainStatus {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(audit_status(&log, Some(&mark)));
        });
        rx.recv_timeout(Duration::from_secs(20)).expect("audit_status did not terminate")
    }

    fn ack_of(seq: u64, prev: [u8; 32], found_seq: &str, before: &str) -> AuditEntry {
        crafted(seq, prev, AuditAction::CheckAcknowledged, vec![("found", "broken"), ("found_seq", found_seq), ("before_hash", before)])
    }

    #[test]
    fn crafted_duplicate_seq_after_an_acknowledged_break_terminates() {
        // seq 1 sound, seq 2 broken, seq 3 a forged acknowledgement of the break at 2,
        // then a second entry with seq 2 linked to it: the check used to loop forever.
        let e1 = crafted(1, [0; 32], AuditAction::Changed, vec![]);
        let mut e2 = crafted(2, e1.hash, AuditAction::Changed, vec![]);
        e2.name = "broken".into();
        let e3 = ack_of(3, e2.hash, "2", &audit::hex(&e1.hash));
        let e4 = crafted(2, e3.hash, AuditAction::Changed, vec![]);
        let log = vec![e1, e2, e3.clone(), e4];
        let mark = ChainMark::of(&e3);
        assert_eq!(status_in_time(log.clone(), mark), ChainStatus::Broken { at_seq: 2 });
        let high = ChainMark { seq: 99, ..mark };
        assert!(matches!(status_in_time(log, high), ChainStatus::Broken { .. }));

        // A long run of such duplicates, each "acknowledged" by the entry before it.
        let first = crafted(1, [0; 32], AuditAction::Changed, vec![]);
        let mut broken = crafted(2, first.hash, AuditAction::Changed, vec![]);
        broken.name = "broken".into();
        let before = audit::hex(&first.hash);
        let mut log = vec![first, broken];
        for i in 0..2_000u64 {
            let prev = log.last().unwrap().hash;
            let e = if i % 2 == 0 { ack_of(3, prev, "2", &before) } else { crafted(2, prev, AuditAction::Changed, vec![]) };
            log.push(e);
        }
        let mark = ChainMark { seq: u64::MAX, hash: [0; 32], at_ms: 0 };
        assert!(matches!(status_in_time(log, mark), ChainStatus::Broken { .. }));
    }

    #[test]
    fn acknowledged_break_stays_acknowledged_after_its_predecessor_is_pruned() {
        // Report item 14: the acknowledgement pins the entry before the break by its hash;
        // once routine pruning removed that entry, the Pruned anchor carries the same hash.
        let pend = |i: usize| PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: format!("s{i}"),
            fields: vec![],
            note: None,
        };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..1_200).map(pend).collect(), "alice", 1_000);
        log[99].name = "anders".into(); // seq 100 broken
        let before = audit::hex(&log[98].hash);
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("100".into())),
                audit::plain("before_hash", None, Some(before.clone())),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok);
        assert_eq!(hash_before(&log, 99), Some(before.clone()));

        // Entries 1..=99 pruned: the break is now the first entry.
        let removed: Vec<AuditEntry> = log.drain(..99).collect();
        let last = removed.last().unwrap();
        let pruned = PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("anchor_seq", None, Some(last.seq.to_string())),
                audit::plain("anchor_hash", None, Some(audit::hex(&last.hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![pruned], "alice", 3_000);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 100 });
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok, "still acknowledged");
        assert_eq!(hash_before(&log, 0), Some(before), "a new acknowledgement pins the anchor");
        // An acknowledgement pinned to another history is not.
        let other = ChainMark::of(log.last().unwrap());
        let mut forged = log.clone();
        let i = forged.iter().position(|e| e.action == AuditAction::CheckAcknowledged).unwrap();
        forged[i].fields[2].new = Some("00".repeat(32));
        assert!(matches!(audit_status(&forged, Some(&other)), ChainStatus::Broken { .. }));
    }

    /// A log of 12 entries with a break at seq 5 that is acknowledged, then the entries 1..=`cut`
    /// removed. Returns the log (the break first when `cut` is 4), the mark and the removed entries.
    fn acknowledged_break_log(cut: usize) -> (Vec<AuditEntry>, ChainMark, Vec<AuditEntry>) {
        let pend = |i: usize| PendingEntry { action: AuditAction::Changed, kind: AuditKind::Session, record: None, name: format!("s{i}"), fields: vec![], note: None };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..12).map(pend).collect(), "alice", 1_000);
        log[4].name = "anders".into(); // seq 5 broken
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("5".into())),
                audit::plain("before_hash", None, Some(audit::hex(&log[3].hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok);
        let removed: Vec<AuditEntry> = log.drain(..cut).collect();
        (log, mark, removed)
    }

    fn pruned_entry(anchor_seq: u64, anchor_hash: &str) -> PendingEntry {
        PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![audit::plain("anchor_seq", None, Some(anchor_seq.to_string())), audit::plain("anchor_hash", None, Some(anchor_hash.into()))],
            note: None,
        }
    }

    #[test]
    fn acknowledgement_survives_pruning_of_the_entry_before_the_break() {
        // Break at seq 5; pruning removes 1..=4, so seq 4 (k-1) is the anchor of a Pruned entry.
        let (mut log, mark, removed) = acknowledged_break_log(4);
        let last = removed.last().unwrap();
        assert_eq!(last.seq, 4);
        audit::chain(&mut log, vec![pruned_entry(last.seq, &audit::hex(&last.hash))], "alice", 3_000);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 5 });
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok, "still acknowledged");
    }

    #[test]
    fn prefix_deletion_after_acknowledge_is_still_detected() {
        // The entries before the break are removed without a Pruned entry: reported again.
        let (log, mark, _) = acknowledged_break_log(4);
        assert!(matches!(audit_status(&log, Some(&mark)), ChainStatus::Broken { at_seq: 5 }));
        // A Pruned entry that names another history does not help.
        let (mut log, mark, removed) = acknowledged_break_log(4);
        audit::chain(&mut log, vec![pruned_entry(removed.last().unwrap().seq, &"00".repeat(32))], "alice", 3_000);
        assert!(matches!(audit_status(&log, Some(&mark)), ChainStatus::Broken { at_seq: 5 }));
    }

    #[test]
    fn acknowledged_link_break_survives_pruning_of_its_predecessor() {
        // Entry 101 is rewritten with its hash recomputed: entry 102 no longer links to it.
        let pend = |i: usize| PendingEntry { action: AuditAction::Changed, kind: AuditKind::Session, record: None, name: format!("s{i}"), fields: vec![], note: None };
        let mut log = Vec::new();
        audit::chain(&mut log, (0..1_100).map(pend).collect(), "alice", 1_000);
        log[100].name = "umgeschrieben".into();
        log[100].hash = audit::entry_hash(&log[100]);
        assert_eq!(audit::verify(&log, None), ChainStatus::Broken { at_seq: 102 });
        let ack = PendingEntry {
            action: AuditAction::CheckAcknowledged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("found", None, Some("broken".into())),
                audit::plain("found_seq", None, Some("102".into())),
                audit::plain("before_hash", None, Some(audit::hex(&log[100].hash))),
            ],
            note: None,
        };
        audit::chain(&mut log, vec![ack], "alice", 2_000);
        let mark = ChainMark::of(log.last().unwrap());
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok);
        // RAK's own prune removes seq 1..=101, so the break is at the first entry.
        let policy = audit::AuditPolicy { max_entries: 1_000, ..audit::AuditPolicy::default() };
        let pruned = audit::prune(&mut log, &policy, 3_000).expect("pruned");
        assert_eq!(log[0].seq, 102);
        audit::chain(&mut log, vec![pruned], "alice", 3_000);
        assert_eq!(audit_status(&log, Some(&mark)), ChainStatus::Ok, "still acknowledged");
    }

    #[test]
    fn crafted_extreme_numbers_in_acknowledgements_terminate() {
        let max = u64::MAX.to_string();
        let mut top = crafted(u64::MAX, [0; 32], AuditAction::Changed, vec![]);
        top.name = "broken".into();
        let ack = ack_of(u64::MAX, top.hash, &max, "");
        let wrap = crafted(0, ack.hash, AuditAction::Changed, vec![]);
        let junk = crafted(u64::MAX, wrap.hash, AuditAction::CheckAcknowledged, vec![("found", "broken"), ("found_seq", "-1"), ("found_seq", &max)]);
        let log = vec![top, ack.clone(), wrap, junk];
        for mark in [ChainMark::of(&ack), ChainMark { seq: 0, hash: [0; 32], at_ms: i64::MIN }, ChainMark { seq: u64::MAX, hash: [9; 32], at_ms: i64::MAX }] {
            assert!(!matches!(status_in_time(log.clone(), mark), ChainStatus::Ok));
        }
    }
}
