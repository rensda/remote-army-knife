//! Data sent between the UI and the core. Nothing in here ever carries a stored secret,
//! except the explicit return value of `reveal_secret`. Input types that contain
//! secrets typed by the user wipe them on drop and have no `Debug`.

use rm_vault::{
    ChangeKind, Charset, MergeConflict, Protocol, RdpResolution, RecordKind, SessionOptions, Side, TerminalTheme, VaultError,
    VncQuality,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    None,
    Password,
    Key,
    Agent,
    /// Username and password from a central entry (`credential_id`).
    Credential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretField {
    Password,
    PrivateKey,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub favorite: bool,
    pub auth_kind: AuthKind,
    /// Set when `auth_kind` is `Credential`.
    pub credential_id: Option<String>,
    /// Connect in a window of its own (session option).
    pub open_in_window: bool,
    /// Serial sessions: the line settings, for the tree's "9600 8N1" instead of a host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialLineDto>,
    /// VNC sessions reached through an SSH tunnel (no "Ping" for them).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub vnc_tunnel: bool,
}

/// Per-session options as the UI sees them (camelCase); stored as
/// `rm_vault::SessionOptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionOptionsDto {
    pub legacy_algorithms: bool,
    pub font_size: u16,
    pub theme: TerminalTheme,
    pub charset: Charset,
    /// Telnet warning confirmed. Read-only for the UI: `session_save` keeps the stored value.
    pub insecure_ack: bool,
    pub rdp_resolution: RdpResolution,
    pub rdp_color_depth: u8,
    pub rdp_clipboard: bool,
    pub vnc_quality: VncQuality,
    pub vnc_view_only: bool,
    pub vnc_clipboard: bool,
    /// SSH session id used as tunnel host.
    pub vnc_tunnel: Option<String>,
    #[serde(default)]
    pub log_enabled: bool,
    /// Absolute folder for recordings; empty or missing = default folder.
    #[serde(default)]
    pub log_dir: Option<String>,
    /// Connect in a window of its own instead of a tab in the main window.
    #[serde(default)]
    pub open_in_window: bool,
    /// Serial line settings (format 5); the editor for them comes with the serial tab.
    #[serde(default)]
    pub serial: Option<SerialLineDto>,
    /// Hyper-V VM name or id (format 5).
    #[serde(default)]
    pub hyperv_vm: Option<String>,
}

impl Default for SessionOptionsDto {
    fn default() -> Self {
        SessionOptions::default().into()
    }
}

impl From<SessionOptions> for SessionOptionsDto {
    fn from(o: SessionOptions) -> Self {
        SessionOptionsDto {
            legacy_algorithms: o.legacy_algorithms,
            font_size: o.font_size,
            theme: o.theme,
            charset: o.charset,
            insecure_ack: o.insecure_ack,
            rdp_resolution: o.rdp_resolution,
            rdp_color_depth: o.rdp_color_depth,
            rdp_clipboard: o.rdp_clipboard,
            vnc_quality: o.vnc_quality,
            vnc_view_only: o.vnc_view_only,
            vnc_clipboard: o.vnc_clipboard,
            vnc_tunnel: o.vnc_tunnel.map(|u| u.to_string()),
            log_enabled: o.log_enabled,
            log_dir: o.log_dir,
            open_in_window: o.open_in_window,
            serial: o.serial.map(Into::into),
            hyperv_vm: o.hyperv_vm,
        }
    }
}

impl From<SessionOptionsDto> for SessionOptions {
    fn from(o: SessionOptionsDto) -> Self {
        SessionOptions {
            legacy_algorithms: o.legacy_algorithms,
            font_size: o.font_size,
            theme: o.theme,
            charset: o.charset,
            insecure_ack: o.insecure_ack,
            rdp_resolution: o.rdp_resolution,
            rdp_color_depth: o.rdp_color_depth,
            rdp_clipboard: o.rdp_clipboard,
            vnc_quality: o.vnc_quality,
            vnc_view_only: o.vnc_view_only,
            vnc_clipboard: o.vnc_clipboard,
            vnc_tunnel: o.vnc_tunnel.as_deref().and_then(|s| rm_vault::Uuid::parse_str(s).ok()),
            log_enabled: o.log_enabled,
            log_dir: o.log_dir.filter(|d| !d.trim().is_empty()),
            open_in_window: o.open_in_window,
            serial: o.serial.map(Into::into),
            hyperv_vm: o.hyperv_vm.filter(|v| !v.trim().is_empty()),
        }
    }
}

/// `rm_vault::SerialLine` as the UI sees it (camelCase; the model keeps snake_case in the
/// vault file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SerialLineDto {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: rm_vault::Parity,
    pub stop_bits: u8,
    pub flow: rm_vault::FlowControl,
    pub line_end: rm_vault::LineEnd,
    pub local_echo: bool,
}

impl Default for SerialLineDto {
    fn default() -> Self {
        rm_vault::SerialLine::default().into()
    }
}

impl From<rm_vault::SerialLine> for SerialLineDto {
    fn from(l: rm_vault::SerialLine) -> Self {
        SerialLineDto {
            baud: l.baud,
            data_bits: l.data_bits,
            parity: l.parity,
            stop_bits: l.stop_bits,
            flow: l.flow,
            line_end: l.line_end,
            local_echo: l.local_echo,
        }
    }
}

impl From<SerialLineDto> for rm_vault::SerialLine {
    fn from(l: SerialLineDto) -> Self {
        rm_vault::SerialLine {
            baud: l.baud,
            data_bits: l.data_bits,
            parity: l.parity,
            stop_bits: l.stop_bits,
            flow: l.flow,
            line_end: l.line_end,
            local_echo: l.local_echo,
        }
    }
}

pub const FONT_SIZE_RANGE: std::ops::RangeInclusive<u16> = 8..=32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetail {
    #[serde(flatten)]
    pub summary: SessionSummary,
    pub notes: String,
    pub options: SessionOptionsDto,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    /// The state the editor shows; sent back as `SessionInput::base_modified_ms`.
    pub modified_ms: i64,
    /// `Benutzer@Rechner` of the last change (team vaults).
    pub modified_by: Option<String>,
    pub personal: PersonalSessionDto,
}

/// The values of a session that belong to this user. In a team vault they come from the
/// local settings, falling back to the vault's values; otherwise they are the vault's.
/// `insecure_ack`: the "unencrypted" warning was confirmed for where the session points now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalSessionDto {
    pub favorite: bool,
    /// Zoom saved from the tab menu; `None` = `options.font_size`.
    pub font_size: Option<u16>,
    pub insecure_ack: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDto {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    /// Icon key as stored (may be unknown to this version).
    pub icon: Option<String>,
    /// Colour key as stored.
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeDto {
    pub folders: Vec<FolderDto>,
    pub sessions: Vec<SessionSummary>,
}

/// Credentials as edited in the UI. For each field: `None` = keep the stored value
/// (only if the auth kind did not change), `Some("")` = clear it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthInput {
    pub kind: AuthKind,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    /// For `AuthKind::Credential`.
    #[serde(default)]
    pub credential_id: Option<String>,
}

impl Drop for AuthInput {
    fn drop(&mut self) {
        self.password.zeroize();
        self.private_key.zeroize();
        self.passphrase.zeroize();
    }
}

/// Where a tab connects. The core tells it with every connect, from the vault as it is then: what
/// the UI read earlier may be out of date, a colleague can change a session of an open tab. A
/// serial port stands where the host does, with port 0 (as in the header of a recording).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressDto {
    pub host: String,
    pub port: u16,
    /// The user name RAK logs in with, if it knows one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl AddressDto {
    pub fn new(host: &str, port: u16, username: Option<&str>) -> Self {
        AddressDto { host: host.to_string(), port, username: username.filter(|u| !u.is_empty()).map(str::to_string) }
    }
}

/// Quick-connect target of a tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabTarget {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: Option<String>,
}

/// What a separate tab window ("Open in new window") shows; it connects on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabWindowSpec {
    pub protocol: Protocol,
    pub title: String,
    pub session_id: Option<String>,
    pub target: Option<TabTarget>,
    /// `"ping"` for a ping tab; absent for a protocol tab.
    #[serde(default)]
    pub kind: Option<String>,
}

/// What a ping tab pings: the host and port read from the session at start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingTargetDto {
    pub host: String,
    pub port: u16,
}

/// Events of a ping run for its tab (camelCase, tag `kind`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PingEvent {
    /// The host name resolved to this address; the attempts go there.
    Resolved { ip: String },
    /// The host name did not resolve at this tick (ms since the Unix epoch); retried next tick.
    Unresolved { at_ms: i64 },
    /// The system refuses ICMP for this user (Linux: `net.ipv4.ping_group_range`); the run
    /// uses TCP only. Sent once, before the first attempt that used TCP because of it.
    IcmpDenied,
    /// One counted attempt.
    Attempt {
        at_ms: i64,
        /// `"icmp"` or `"tcp"`.
        method: String,
        /// The session's port, for a TCP attempt.
        port: Option<u16>,
        /// `"reply"`, `"refused"` (port closed, host reachable) or `"lost"`.
        outcome: String,
        /// Round-trip / connect time in milliseconds; `None` when lost.
        ms: Option<f64>,
        /// The mode for the next attempt (`"icmp"` or `"tcp"`).
        mode: String,
    },
}

/// A central credential as the UI sees it: never the password itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialDto {
    pub id: String,
    pub name: String,
    pub username: String,
    pub notes: String,
    pub has_password: bool,
    /// Names of the sessions that use it, sorted.
    pub used_by: Vec<String>,
    /// The state the dialog shows; sent back as `CredentialInput::base_modified_ms`.
    pub modified_ms: i64,
    pub modified_by: Option<String>,
}

/// A record two people changed differently while sharing the vault (`vault_conflicts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeConflictDto {
    pub kind: RecordKind,
    pub key: String,
    pub name: String,
    pub mine: ChangeKind,
    pub theirs: ChangeKind,
    /// Who wrote the other version (`Benutzer@Rechner`), if known.
    pub theirs_by: Option<String>,
}

impl From<&MergeConflict> for MergeConflictDto {
    fn from(c: &MergeConflict) -> Self {
        MergeConflictDto {
            kind: c.kind,
            key: c.key.clone(),
            name: c.name.clone(),
            mine: c.mine,
            theirs: c.theirs,
            theirs_by: c.theirs_by.clone(),
        }
    }
}

/// The user's choice for one conflicting record (`vault_resolve`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickDto {
    pub kind: RecordKind,
    pub key: String,
    pub side: Side,
}

/// Create (`id` = None) or change a central credential. `password`: None keeps the stored
/// one. No `Debug`; the password is wiped on drop.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialInput {
    pub id: Option<String>,
    pub name: String,
    pub username: String,
    pub password: Option<String>,
    #[serde(default)]
    pub notes: String,
    /// Save even if another entry has the same username and password.
    #[serde(default)]
    pub allow_duplicate: bool,
    /// `modified_ms` of the entry when the dialog showed it (see `SessionInput`).
    #[serde(default)]
    pub base_modified_ms: Option<i64>,
    #[serde(default)]
    pub overwrite: bool,
}

impl Drop for CredentialInput {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CredentialSaveResult {
    Saved {
        id: String,
    },
    /// Not saved: entry `name` already has this username and password.
    Duplicate {
        id: String,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRefDto {
    pub id: String,
    pub name: String,
}

/// Sessions that store the same username and password (shown without the password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeGroupDto {
    pub username: String,
    pub sessions: Vec<SessionRefDto>,
    /// A central entry with exactly this username and password already exists: merging
    /// links the sessions to it instead of creating a second copy.
    pub existing: Option<SessionRefDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInput {
    pub id: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub favorite: bool,
    pub notes: String,
    pub auth: AuthInput,
    #[serde(default)]
    pub options: SessionOptionsDto,
    /// `modified_ms` of the session when the editor opened it. Changed since (by a
    /// colleague, taken over meanwhile) → `session.changed_elsewhere`, unless `overwrite`.
    #[serde(default)]
    pub base_modified_ms: Option<i64>,
    #[serde(default)]
    pub overwrite: bool,
    /// The session as the editor got it when it opened; `None`: a new one. What the user set in
    /// the form is told by this and not by what the vault holds when it is saved.
    #[serde(default)]
    pub shown: Option<ShownSession>,
    /// Where the SSH session picked as VNC tunnel in this form logged in when it was picked, as
    /// the list showed it; `None`: none was picked.
    #[serde(default)]
    pub picked_jump: Option<crate::settings::Jump>,
}

/// What a session's form showed of its target and recording folder: these parts of the
/// [`SessionDetail`] it was opened with, which the page sends back as it got it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShownSession {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub auth_kind: AuthKind,
    pub credential_id: Option<String>,
    pub has_password: bool,
    pub has_private_key: bool,
    pub options: SessionOptionsDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatus {
    pub unlocked: bool,
    pub path: Option<String>,
    pub name: Option<String>,
    /// A locked vault held changes that could not be saved (conflict, file gone): they
    /// were written to this copy, which opens with the master password, or with an earlier one.
    pub recovery: Option<String>,
    /// A change waits in memory for a save (team-upgrade question, merge conflict, write
    /// lock busy, …); the status bar offers to save it again.
    pub unsaved: bool,
    /// The audit log's integrity check failed (plan 13): the log was changed or shortened
    /// since this PC last saw it. Stays until "Hinweis gesehen" (`audit_acknowledge`).
    #[serde(rename = "auditWarning", skip_serializing_if = "Option::is_none")]
    pub audit_warning: Option<AuditWarningDto>,
    /// `settings.json` could not be read and the rollback protection and confirmed targets of
    /// this PC were reset; no vault opens until the user acknowledged it
    /// (`settings_reset_acknowledge`).
    #[serde(rename = "settingsReset", skip_serializing_if = "Option::is_none")]
    pub settings_reset: Option<crate::settings::SettingsReset>,
}

/// What the audit check found: `kind` `"broken"` (the entry `seq` does not match its hash
/// or its predecessor, or it is the first one and the entries before it were deleted) or
/// `"markMissing"` (the entry `seq` this PC last saw is gone or changed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditWarningDto {
    pub kind: String,
    pub seq: u64,
}

impl AuditWarningDto {
    /// The warning for a check result; `None` when the log is in order.
    pub fn of(s: rm_vault::audit::ChainStatus) -> Option<Self> {
        use rm_vault::audit::ChainStatus;
        match s {
            ChainStatus::Ok => None,
            ChainStatus::Broken { at_seq } => Some(AuditWarningDto { kind: "broken".into(), seq: at_seq }),
            ChainStatus::MarkMissing { mark_seq } => Some(AuditWarningDto { kind: "markMissing".into(), seq: mark_seq }),
        }
    }
}

/// What the vault's lock file says about its holder when this PC unlocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LockState {
    /// Renewed recently: the vault is open there.
    Open,
    /// Not renewed for longer: left behind ("last opened on …").
    Stale,
    /// Written by RAK 1.7 or older, without a time: still a warning.
    Legacy,
}

impl From<rm_vault::lockfile::Freshness> for LockState {
    fn from(f: rm_vault::lockfile::Freshness) -> Self {
        use rm_vault::lockfile::Freshness;
        match f {
            Freshness::Open => LockState::Open,
            Freshness::Stale => LockState::Stale,
            Freshness::Legacy => LockState::Legacy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockHolderDto {
    pub host: String,
    pub pid: u32,
    pub state: LockState,
    /// Unix ms: when the holder last renewed the lock, or for `Legacy` when the file was written.
    pub at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenResult {
    pub status: VaultStatus,
    pub lock_holder: Option<LockHolderDto>,
}

/// A backup picked for "Aus Sicherung wiederherstellen", shown before the user confirms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub revision: u64,
    /// When it was written: its last writer's time, else the file's modification time
    /// (milliseconds since the Unix epoch).
    pub saved_at_ms: Option<i64>,
    /// Its last writer (`Benutzer@Rechner`), if known.
    pub by: Option<String>,
    pub sessions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostDto {
    pub id: String,
    pub host: String,
    pub port: u16,
    /// "ssh" or "rdp"
    pub kind: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub added_ms: i64,
}

/// Error returned to the UI: a stable code that the UI translates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    pub code: String,
    /// `Benutzer@Rechner` the message names: who holds the write lock (`vault.busy`) or
    /// changed the record (`*.changed_elsewhere`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub who: Option<String>,
    /// `vault.rolled_back`: the file's revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<u64>,
    /// `vault.rolled_back`: the newest revision this PC saw (its high-water mark).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<u64>,
    /// `vault.rolled_back`: the file uses another key (an earlier master password).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_key: Option<bool>,
    /// `session.target_unconfirmed`: `by`, `old`, `new` (flattened into the error).
    #[serde(flatten)]
    pub target: Option<Box<TargetChange>>,
}

/// Where a session would send its stored secret, unconfirmed on this PC (M5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetChange {
    /// Who changed the session last (`modified_by`): for the text only, anybody with the
    /// master password can write any name there.
    pub by: String,
    /// The target this PC confirmed; `null` for a session it never confirmed (e.g. new from
    /// a colleague).
    pub old: Option<TargetDto>,
    /// Where the stored secret would go now.
    pub new: TargetDto,
    /// Opaque; `session_confirm_target` needs it back. It stands for exactly the target shown
    /// (ids included), so a target changed again meanwhile is not confirmed unseen.
    pub token: String,
}

/// A session's target as the confirmation dialog shows it (M5); the UI words it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDto {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    /// `None`: a binding recorded before the protocol was.
    pub protocol: Option<Protocol>,
    pub secret_kind: SecretKind,
    /// The central entry's name (`secret_kind` `credential`), if it still exists.
    pub secret_name: Option<String>,
    /// VNC: the name of the SSH session it tunnels through.
    pub tunnel_name: Option<String>,
    /// VNC: where that session logs in. `None`: no tunnel, or a binding recorded before this was.
    pub tunnel_target: Option<crate::settings::Jump>,
    /// Hyper-V: the VM on the host. `None`: another protocol, or a binding recorded before this was.
    pub vm: Option<String>,
}

/// Where a stored secret comes from, for the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretKind {
    /// The session's own password or key.
    Own,
    /// A central entry.
    Credential,
    /// None stored.
    None,
}

impl CommandError {
    pub fn new(code: &str) -> Self {
        Self::with_who(code, None)
    }
    pub fn with_who(code: &str, who: Option<String>) -> Self {
        CommandError { code: code.to_string(), who, file: None, mark: None, other_key: None, target: None }
    }
    /// `session.target_unconfirmed { by, old, new, token }` (M5): the stored secret of a
    /// session would go to `new`, which this PC has not confirmed (it confirmed `old`, if
    /// anything).
    pub fn target_unconfirmed(change: TargetChange) -> Self {
        CommandError { target: Some(Box::new(change)), ..Self::new("session.target_unconfirmed") }
    }
    pub fn locked() -> Self {
        Self::new("vault.locked")
    }
    pub fn invalid() -> Self {
        Self::new("input.invalid")
    }
    pub fn session_not_found() -> Self {
        Self::new("session.not_found")
    }
    pub fn folder_not_found() -> Self {
        Self::new("folder.not_found")
    }
}

impl From<&VaultError> for CommandError {
    fn from(e: &VaultError) -> Self {
        match e {
            VaultError::Busy { holder } => CommandError::with_who(e.code(), Some(holder.clone())),
            VaultError::RolledBack { file, mark, other_key } => {
                CommandError { file: Some(*file), mark: Some(*mark), other_key: Some(*other_key), ..CommandError::new(e.code()) }
            }
            _ => CommandError::new(e.code()),
        }
    }
}

impl From<VaultError> for CommandError {
    fn from(e: VaultError) -> Self {
        CommandError::from(&e)
    }
}

/// What `audit_list` and `audit_export` narrow the log down to (plan 13); every part is
/// optional. `who`: the writer exactly as logged; `from_ms`/`to_ms`: both ends included;
/// `record`: the record's id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditFilter {
    pub who: Option<String>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub record: Option<String>,
}

/// One changed field of an audit entry. A secret field carries no values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditFieldDto {
    pub field: String,
    pub old: Option<String>,
    pub new: Option<String>,
    pub secret: bool,
}

/// An audit log entry for the UI and the JSON export: `prev` and `hash` as hex, the time
/// in ms since the epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryDto {
    pub seq: u64,
    pub at_ms: i64,
    pub who: String,
    pub action: rm_vault::audit::AuditAction,
    pub kind: rm_vault::audit::AuditKind,
    pub record: Option<String>,
    pub name: String,
    pub fields: Vec<AuditFieldDto>,
    pub note: Option<String>,
    pub prev: String,
    pub hash: String,
}

impl AuditEntryDto {
    pub fn of(e: &rm_vault::audit::AuditEntry) -> Self {
        AuditEntryDto {
            seq: e.seq,
            at_ms: e.at_ms,
            who: e.who.clone(),
            action: e.action,
            kind: e.kind,
            record: e.record.map(|r| r.to_string()),
            name: e.name.clone(),
            fields: e
                .fields
                .iter()
                .map(|f| {
                    // A secret field never shows a value, even one a crafted vault stored.
                    let value = |v: &Option<String>| if f.secret { None } else { v.clone() };
                    AuditFieldDto { field: f.field.clone(), old: value(&f.old), new: value(&f.new), secret: f.secret }
                })
                .collect(),
            note: e.note.clone(),
            prev: rm_vault::audit::hex(&e.prev),
            hash: rm_vault::audit::hex(&e.hash),
        }
    }
}

/// The retention of the audit log in force (the defaults when the vault has none) and the
/// lowest values it may be set to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPolicyDto {
    pub max_age_days: u32,
    pub max_entries: u32,
    pub min_age_days: u32,
    pub min_entries: u32,
    pub modified_ms: i64,
    pub modified_by: Option<String>,
}

/// How an XML import treats what the file lacks (plan 13): `"merge"` keeps it, `"sync"`
/// deletes the sessions and empty folders missing from the file within its scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportMode {
    Merge,
    Sync,
}

/// A problem or warning of an import preview: `line` in the file (1-based), `key` an i18n
/// key (`import.error.*`, `import.warning.*`), `detail` the element, value or session name
/// it concerns, untranslated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportNoteDto {
    pub line: u32,
    pub key: String,
    pub detail: String,
}

/// One session or folder an import changes, with the fields it changes (`name`, `folder`,
/// `protocol`, `host`, `port`, `user`, `login`, `notes`, `icon`, `color`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportChangeDto {
    pub line: u32,
    pub name: String,
    pub fields: Vec<String>,
}

/// What an import would do (sessions and folders counted together). `deleted`: names of the
/// records `sync` deletes (folders end in `/`). Any `errors`: nothing can be applied and
/// `token` is empty. Otherwise `sessions_import_apply` takes `token`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewDto {
    pub created: u32,
    pub changed: u32,
    pub deleted: Vec<String>,
    pub unchanged: u32,
    pub changes: Vec<ImportChangeDto>,
    pub warnings: Vec<ImportNoteDto>,
    pub errors: Vec<ImportNoteDto>,
    pub token: String,
}

/// What an applied import did (sessions and folders counted together).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResultDto {
    pub created: u32,
    pub changed: u32,
    pub deleted: u32,
}

#[cfg(test)]
mod serial_dto_tests {
    use super::*;

    #[test]
    fn serial_options_use_camel_case_and_round_trip_to_the_model() {
        let line = rm_vault::SerialLine {
            baud: 19_200,
            data_bits: 7,
            parity: rm_vault::Parity::Odd,
            stop_bits: 2,
            flow: rm_vault::FlowControl::RtsCts,
            line_end: rm_vault::LineEnd::CrLf,
            local_echo: true,
        };
        let options = SessionOptions { serial: Some(line.clone()), hyperv_vm: Some("vm".into()), ..SessionOptions::default() };
        let dto = SessionOptionsDto::from(options.clone());
        let json = serde_json::to_value(&dto).unwrap();
        let s = &json["serial"];
        assert_eq!(s["dataBits"], 7);
        assert_eq!(s["stopBits"], 2);
        assert_eq!(s["lineEnd"], "crlf");
        assert_eq!(s["localEcho"], true);
        assert_eq!(s["flow"], "rtscts");
        assert!(s.get("data_bits").is_none() && s.get("line_end").is_none());
        assert_eq!(json["hypervVm"], "vm");
        let back: SessionOptionsDto = serde_json::from_value(json).unwrap();
        assert_eq!(SessionOptions::from(back), options);
    }
}

/// A serial port of this PC for the picker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortInfoDto {
    pub name: String,
    pub label: Option<String>,
}

impl From<crate::serial::ports::PortInfo> for PortInfoDto {
    fn from(p: crate::serial::ports::PortInfo) -> Self {
        PortInfoDto { name: p.name, label: p.label }
    }
}
