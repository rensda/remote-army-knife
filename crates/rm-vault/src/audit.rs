//! Audit log: entries, SHA-256 hash chain, verification and pruning.
//!
//! Everything here is pure: no I/O and no clock (`now_ms` is passed in). The store
//! chains pending entries under the write lock, so `seq` and `prev` are only assigned
//! there.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::merge::{index, same, Record};
use crate::model::{Auth, Credential, Folder, KnownHost, RdpResolution, Session, SessionOptions, VaultData};

/// Lowest retention a policy may be lowered to (enforced by the caller).
pub const MIN_AGE_DAYS: u32 = 90;
/// Lowest entry count a policy may be lowered to (enforced by the caller).
pub const MIN_ENTRIES: u32 = 1000;

const DAY_MS: i64 = 86_400_000;
/// Domain and version of the canonical entry encoding: the first item hashed, so an audit
/// hash can never equal a hash of the same bytes in another context, and a future encoding
/// change takes a new version.
const HASH_DOMAIN: &[u8] = b"rak-audit-v1";
/// `prev` of the very first entry of a log.
const GENESIS: [u8; 32] = [0; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditAction {
    Created,
    Changed,
    Deleted,
    Moved,
    PasswordChanged,
    Restored,
    WrittenBack,
    FormatUpgraded,
    Imported,
    Pruned,
    PolicyChanged,
    CheckAcknowledged,
}

impl AuditAction {
    fn name(self) -> &'static str {
        match self {
            AuditAction::Created => "Created",
            AuditAction::Changed => "Changed",
            AuditAction::Deleted => "Deleted",
            AuditAction::Moved => "Moved",
            AuditAction::PasswordChanged => "PasswordChanged",
            AuditAction::Restored => "Restored",
            AuditAction::WrittenBack => "WrittenBack",
            AuditAction::FormatUpgraded => "FormatUpgraded",
            AuditAction::Imported => "Imported",
            AuditAction::Pruned => "Pruned",
            AuditAction::PolicyChanged => "PolicyChanged",
            AuditAction::CheckAcknowledged => "CheckAcknowledged",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditKind {
    Folder,
    Session,
    Credential,
    KnownHost,
    Vault,
}

impl AuditKind {
    fn name(self) -> &'static str {
        match self {
            AuditKind::Folder => "Folder",
            AuditKind::Session => "Session",
            AuditKind::Credential => "Credential",
            AuditKind::KnownHost => "KnownHost",
            AuditKind::Vault => "Vault",
        }
    }
}

/// One changed field. For a secret field `old` and `new` are always `None`: a secret
/// value, hash or length never reaches the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field: String,
    pub old: Option<String>,
    pub new: Option<String>,
    pub secret: bool,
}

impl FieldChange {
    /// A secret field: only the fact that it changed is recorded.
    pub fn secret(field: &str) -> Self {
        FieldChange { field: field.to_string(), old: None, new: None, secret: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub at_ms: i64,
    pub who: String,
    pub action: AuditAction,
    pub kind: AuditKind,
    pub record: Option<Uuid>,
    pub name: String,
    pub fields: Vec<FieldChange>,
    pub note: Option<String>,
    pub prev: [u8; 32],
    pub hash: [u8; 32],
}

/// An entry before chaining.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEntry {
    pub action: AuditAction,
    pub kind: AuditKind,
    pub record: Option<Uuid>,
    pub name: String,
    pub fields: Vec<FieldChange>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPolicy {
    pub max_age_days: u32,
    pub max_entries: u32,
    pub modified_ms: i64,
    pub modified_by: Option<String>,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        AuditPolicy { max_age_days: 730, max_entries: 50_000, modified_ms: 0, modified_by: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    Ok,
    /// The entry with this `seq` does not match its hash or does not follow its predecessor.
    Broken {
        at_seq: u64,
    },
    /// The remembered mark is neither in the log nor covered by a logged prune anchor.
    MarkMissing {
        mark_seq: u64,
    },
}

fn put(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn put_opt_str(buf: &mut Vec<u8>, v: &Option<String>) {
    match v {
        None => put(buf, &[0]),
        Some(s) => {
            put(buf, &[1]);
            put(buf, s.as_bytes());
        }
    }
}

/// SHA-256 over the canonical encoding of every field of `e` except `hash`.
///
/// Canonical encoding (independent of serde/msgpack, so a serializer change cannot
/// alter hashes). Every item is a u64 little-endian length prefix followed by that
/// many bytes, in this order:
/// - the domain and encoding version `rak-audit-v1` (ASCII);
/// - then the fields in declaration order: `seq`, `at_ms`: 8 bytes little-endian;
/// - `who`, `name`: UTF-8 bytes;
/// - `action`, `kind`: the variant name as UTF-8;
/// - `record`: tag item 0 (none) or 1, then for 1 the 16 UUID bytes as a further item;
/// - `fields`: the count as u64 little-endian (an item), then per field `field`
///   (UTF-8), `old` and `new` (each: tag item 0/1, then for 1 the UTF-8 value as a
///   further item) and `secret` (one byte, 0 or 1);
/// - `note`: tag item 0/1, then for 1 the UTF-8 value;
/// - `prev`: its 32 raw bytes.
pub fn entry_hash(e: &AuditEntry) -> [u8; 32] {
    let mut b = Vec::new();
    put(&mut b, HASH_DOMAIN);
    put(&mut b, &e.seq.to_le_bytes());
    put(&mut b, &e.at_ms.to_le_bytes());
    put(&mut b, e.who.as_bytes());
    put(&mut b, e.action.name().as_bytes());
    put(&mut b, e.kind.name().as_bytes());
    match e.record {
        None => put(&mut b, &[0]),
        Some(id) => {
            put(&mut b, &[1]);
            put(&mut b, id.as_bytes());
        }
    }
    put(&mut b, e.name.as_bytes());
    put(&mut b, &(e.fields.len() as u64).to_le_bytes());
    for f in &e.fields {
        put(&mut b, f.field.as_bytes());
        put_opt_str(&mut b, &f.old);
        put_opt_str(&mut b, &f.new);
        put(&mut b, &[f.secret as u8]);
    }
    put_opt_str(&mut b, &e.note);
    put(&mut b, &e.prev);
    Sha256::digest(&b).into()
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The 32 bytes of 64 hex digits (either case); `None` for anything else.
pub fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Appends `pending` to `log`, assigning `seq`, `prev` and `hash`. The first entry of
/// an empty log has `seq` 1 and an all-zero `prev`. A secret field never keeps a value:
/// its `old` and `new` are cleared here whatever the caller passed.
pub fn chain(log: &mut Vec<AuditEntry>, pending: Vec<PendingEntry>, who: &str, now_ms: i64) {
    for mut p in pending {
        for f in p.fields.iter_mut().filter(|f| f.secret) {
            f.old = None;
            f.new = None;
        }
        let (seq, prev) = match log.last() {
            Some(last) => (last.seq.saturating_add(1), last.hash),
            None => (1, GENESIS),
        };
        let mut e = AuditEntry {
            seq,
            at_ms: now_ms,
            who: who.to_string(),
            action: p.action,
            kind: p.kind,
            record: p.record,
            name: p.name,
            fields: p.fields,
            note: p.note,
            prev,
            hash: [0; 32],
        };
        e.hash = entry_hash(&e);
        log.push(e);
    }
}

/// The most recent `Pruned` entry with its `(seq, hash)` anchor.
fn latest_anchor(log: &[AuditEntry]) -> Option<(&AuditEntry, u64, [u8; 32])> {
    let e = log.iter().rev().find(|e| e.action == AuditAction::Pruned)?;
    let (seq, hash) = anchor_of(e)?;
    Some((e, seq, hash))
}

/// The `anchor_seq` and `anchor_hash` a `Pruned` entry carries, if they read.
fn anchor_of(e: &AuditEntry) -> Option<(u64, [u8; 32])> {
    let field = |name: &str| e.fields.iter().find(|f| f.field == name).and_then(|f| f.new.as_deref());
    let seq = field("anchor_seq")?.parse().ok()?;
    let hash = unhex(field("anchor_hash")?)?;
    Some((seq, hash))
}

/// Whether the first entry of `log` links through `anchor` (the latest `Pruned` entry's).
fn is_anchored(log: &[AuditEntry], anchor: Option<&(&AuditEntry, u64, [u8; 32])>) -> bool {
    match (log.first(), anchor) {
        (Some(first), Some((_, aseq, ahash))) => aseq.checked_add(1) == Some(first.seq) && first.prev == *ahash,
        _ => false,
    }
}

/// The position of the first entry that does not match its hash or does not follow its
/// predecessor (the first entry: the genesis, or the anchor of the latest `Pruned` entry);
/// `None` for a sound chain. A position, not a `seq`: a crafted log may repeat a `seq`.
pub fn first_break(log: &[AuditEntry]) -> Option<usize> {
    let anchored = is_anchored(log, latest_anchor(log).as_ref());
    let mut prev: Option<&AuditEntry> = None;
    for (i, e) in log.iter().enumerate() {
        let linked = match prev {
            Some(p) => p.seq.checked_add(1) == Some(e.seq) && e.prev == p.hash,
            None => (e.seq == 1 && e.prev == GENESIS) || anchored,
        };
        if e.hash != entry_hash(e) || !linked {
            return Some(i);
        }
        prev = Some(e);
    }
    None
}

/// The `(seq, hash)` anchors of every `Pruned` entry in `log` that reads.
pub fn prune_anchors(log: &[AuditEntry]) -> impl Iterator<Item = (u64, [u8; 32])> + '_ {
    log.iter().filter(|e| e.action == AuditAction::Pruned).filter_map(anchor_of)
}

/// The newest entry this PC has seen: its `seq`, `hash` and `at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainMark {
    pub seq: u64,
    pub hash: [u8; 32],
    pub at_ms: i64,
}

impl ChainMark {
    pub fn of(e: &AuditEntry) -> Self {
        ChainMark { seq: e.seq, hash: e.hash, at_ms: e.at_ms }
    }
}

/// Checks the chain and the remembered `mark`. A chain break wins over a missing mark.
///
/// A log that starts after a prune (its first entry links to the anchor of the latest
/// `Pruned` entry) must hold at least `MIN_ENTRIES` entries whenever there is a mark, also
/// one inside the retained range: [`prune`] never leaves fewer, by count or by age, so a
/// prune below that is not RAK's. A mark inside the retained range must be found with the
/// same hash. A mark below it is accepted only when the first remaining entry really links
/// to that anchor.
/// The time a `Pruned` entry claims is not trusted (a PC's clock can be years off).
///
/// Residual limit: someone with the master password who forges a plausible prune
/// (at least `MIN_ENTRIES` entries kept) is not detected, but the forged `Pruned` entry
/// stays visible in the log.
pub fn verify(log: &[AuditEntry], mark: Option<&ChainMark>) -> ChainStatus {
    if let Some(i) = first_break(log) {
        return ChainStatus::Broken { at_seq: log[i].seq };
    }
    let anchor = latest_anchor(log);
    let anchored = is_anchored(log, anchor.as_ref());
    let Some(m) = mark else { return ChainStatus::Ok };
    let big_enough = log.len() >= MIN_ENTRIES as usize;
    // A log that starts after a prune holds at least MIN_ENTRIES entries, wherever the mark
    // lies: a forged prune keeping only a short tail with every mark in it is no prune of RAK.
    if anchored && !big_enough {
        return ChainStatus::MarkMissing { mark_seq: m.seq };
    }
    let first_seq = log.first().map_or(u64::MAX, |e| e.seq);
    if m.seq >= first_seq {
        return if log.iter().any(|e| e.seq == m.seq && e.hash == m.hash) {
            ChainStatus::Ok
        } else {
            ChainStatus::MarkMissing { mark_seq: m.seq }
        };
    }
    if let (true, Some((_, aseq, ahash))) = (anchored, anchor) {
        let hash_ok = m.seq != aseq || m.hash == ahash;
        if hash_ok && big_enough {
            return ChainStatus::Ok;
        }
    }
    ChainStatus::MarkMissing { mark_seq: m.seq }
}

/// The time age pruning measures from when `writer` writes at `now_ms` to a file whose log
/// is `log` (before its own entries are chained): the time of the newest entry another
/// writer made (of the newest entry, without one), and never later than `now_ms`. A PC
/// whose clock runs ahead (wrong BIOS year, a skewed VM) thus prunes by the team's time,
/// also after its own entries carry its wrong time; a clock behind only prunes less.
pub fn age_reference(log: &[AuditEntry], writer: &str, now_ms: i64) -> i64 {
    let newest = log.iter().rev().find(|e| e.who != writer).or(log.last());
    newest.map_or(now_ms, |e| e.at_ms.min(now_ms))
}

/// When the count limit is exceeded, prune this share of it more (hysteresis), so a
/// `Pruned` entry is written once per batch, not on every save at the limit.
const BATCH_DIVISOR: usize = 10;

/// Removes the oldest entries in batches, so that a `Pruned` entry stays rare:
/// - by count: once the log holds more than `max_entries`, down to 90 % of it;
/// - by age: once the oldest entry is older than `max_age_days` plus a tenth of it (at
///   least a day), every entry older than `max_age_days`, measured from `age_ref_ms`
///   ([`age_reference`]: `age_ref_ms - at_ms > max_age_days * 86_400_000`).
///
/// Never below `MIN_ENTRIES` entries, whatever the policy says (the check of the other PCs,
/// [`verify`], relies on it); held there, it waits until a batch of `MIN_ENTRIES / 10` can
/// go. With a `max_entries` near `MIN_ENTRIES` the log may exceed it by that batch. Returns
/// the `Pruned` entry for the caller to chain; its `fields` carry `anchor_seq` and
/// `anchor_hash` (hex) of the last removed entry.
pub fn prune(log: &mut Vec<AuditEntry>, policy: &AuditPolicy, age_ref_ms: i64) -> Option<PendingEntry> {
    let floor = MIN_ENTRIES as usize;
    let len = log.len();
    let cap = (policy.max_entries as usize).max(floor);
    let batch = (cap / BATCH_DIVISOR).max(1);
    let low = cap.saturating_sub(batch).max(floor);
    let high = cap.max(low.saturating_add(batch));
    let by_count = if len > high { len - low } else { 0 };
    let max_age_ms = i64::from(policy.max_age_days).saturating_mul(DAY_MS);
    let slack_ms = (max_age_ms / BATCH_DIVISOR as i64).max(DAY_MS);
    let older = |e: &AuditEntry, limit: i64| age_ref_ms.saturating_sub(e.at_ms) > limit;
    let by_age = if log.first().is_some_and(|e| older(e, max_age_ms.saturating_add(slack_ms))) {
        log.iter().take_while(|e| older(e, max_age_ms)).count()
    } else {
        0
    };
    let wanted = by_count.max(by_age);
    let n = wanted.min(len.saturating_sub(floor));
    if n == 0 || (n < wanted && n < floor / BATCH_DIVISOR) {
        return None;
    }
    let removed: Vec<AuditEntry> = log.drain(..n).collect();
    let anchor = removed.last()?;
    let change = |field: &str, v: String| FieldChange { field: field.to_string(), old: None, new: Some(v), secret: false };
    Some(PendingEntry {
        action: AuditAction::Pruned,
        kind: AuditKind::Vault,
        record: None,
        name: String::new(),
        fields: vec![change("anchor_seq", anchor.seq.to_string()), change("anchor_hash", hex(&anchor.hash))],
        note: Some(format!("{n} entries removed")),
    })
}

/// One write's audit work on `log` (the file's log as it will be written): `entries`
/// chained as `who` at `now_ms`, then pruned with `policy` (age measured from the
/// [`age_reference`] of the log before these entries) and the `Pruned` entry chained too.
pub fn seal(log: &mut Vec<AuditEntry>, entries: Vec<PendingEntry>, policy: &AuditPolicy, who: &str, now_ms: i64) {
    let age_ref = age_reference(log, who, now_ms);
    chain(log, entries, who, now_ms);
    if let Some(pruned) = prune(log, policy, age_ref) {
        chain(log, vec![pruned], who, now_ms);
    }
}

/// A changed field that is not secret.
pub fn plain(field: &str, old: Option<String>, new: Option<String>) -> FieldChange {
    FieldChange { field: field.to_string(), old, new, secret: false }
}

fn diff(out: &mut Vec<FieldChange>, field: &str, old: Option<String>, new: Option<String>) {
    if old != new {
        out.push(plain(field, old, new));
    }
}

fn text(s: &str) -> Option<String> {
    Some(s.to_string())
}

fn shown(v: impl ToString) -> Option<String> {
    Some(v.to_string())
}

/// A unit enum as its variant name in lower case (`Ssh` → `ssh`).
fn variant(v: impl std::fmt::Debug) -> Option<String> {
    Some(format!("{v:?}").to_lowercase())
}

fn id_text(id: Option<Uuid>) -> Option<String> {
    id.map(|i| i.to_string())
}

/// A record kind the audit log follows.
trait Audited: Record {
    const AUDIT_KIND: AuditKind;
    /// The one field whose change alone is a move.
    const PLACE: Option<&'static str>;
    fn id(&self) -> Uuid;
    /// The changed fields, in a fixed order. `modified_*` and the favourite flag do not count.
    fn fields(old: &Self, new: &Self) -> Vec<FieldChange>;
}

impl Audited for Folder {
    const AUDIT_KIND: AuditKind = AuditKind::Folder;
    const PLACE: Option<&'static str> = Some("parent");
    fn id(&self) -> Uuid {
        self.id
    }
    fn fields(o: &Self, n: &Self) -> Vec<FieldChange> {
        let mut out = Vec::new();
        diff(&mut out, "name", text(&o.name), text(&n.name));
        diff(&mut out, "parent", id_text(o.parent), id_text(n.parent));
        diff(&mut out, "icon", o.icon.clone(), n.icon.clone());
        diff(&mut out, "color", o.color.clone(), n.color.clone());
        out
    }
}

fn auth_kind(a: &Auth) -> &'static str {
    match a {
        Auth::None => "none",
        Auth::Password { .. } => "password",
        Auth::Key { .. } => "key",
        Auth::Agent => "agent",
        Auth::Credential { .. } => "credential",
    }
}

/// The kind of authentication and the credential it refers to with values; passwords,
/// keys and passphrases only as "changed".
fn auth_fields(out: &mut Vec<FieldChange>, o: &Auth, n: &Auth) {
    diff(out, "auth", text(auth_kind(o)), text(auth_kind(n)));
    let credential = |a: &Auth| match a {
        Auth::Credential { id } => Some(id.to_string()),
        _ => None,
    };
    diff(out, "credential", credential(o), credential(n));
    let password = |a: &Auth| match a {
        Auth::Password { password } => Some(password.clone()),
        _ => None,
    };
    let key = |a: &Auth| match a {
        Auth::Key { private_key, .. } => Some(private_key.clone()),
        _ => None,
    };
    let passphrase = |a: &Auth| match a {
        Auth::Key { passphrase, .. } => passphrase.clone(),
        _ => None,
    };
    if password(o) != password(n) {
        out.push(FieldChange::secret("password"));
    }
    if key(o) != key(n) {
        out.push(FieldChange::secret("privateKey"));
    }
    if passphrase(o) != passphrase(n) {
        out.push(FieldChange::secret("passphrase"));
    }
}

fn resolution(r: RdpResolution) -> Option<String> {
    match r {
        RdpResolution::Fit => text("fit"),
        RdpResolution::Fixed { width, height } => Some(format!("{width}x{height}")),
    }
}

fn option_fields(out: &mut Vec<FieldChange>, o: &SessionOptions, n: &SessionOptions) {
    diff(out, "legacyAlgorithms", shown(o.legacy_algorithms), shown(n.legacy_algorithms));
    diff(out, "fontSize", shown(o.font_size), shown(n.font_size));
    diff(out, "theme", variant(o.theme), variant(n.theme));
    diff(out, "charset", variant(o.charset), variant(n.charset));
    diff(out, "insecureAck", shown(o.insecure_ack), shown(n.insecure_ack));
    diff(out, "rdpResolution", resolution(o.rdp_resolution), resolution(n.rdp_resolution));
    diff(out, "rdpColorDepth", shown(o.rdp_color_depth), shown(n.rdp_color_depth));
    diff(out, "rdpClipboard", shown(o.rdp_clipboard), shown(n.rdp_clipboard));
    diff(out, "vncQuality", variant(o.vnc_quality), variant(n.vnc_quality));
    diff(out, "vncViewOnly", shown(o.vnc_view_only), shown(n.vnc_view_only));
    diff(out, "vncClipboard", shown(o.vnc_clipboard), shown(n.vnc_clipboard));
    diff(out, "vncTunnel", id_text(o.vnc_tunnel), id_text(n.vnc_tunnel));
    diff(out, "logEnabled", shown(o.log_enabled), shown(n.log_enabled));
    diff(out, "logDir", o.log_dir.clone(), n.log_dir.clone());
    diff(out, "openInWindow", shown(o.open_in_window), shown(n.open_in_window));
    // Keys only: the VM id and the line settings are not written to the log.
    if o.hyperv_vm != n.hyperv_vm {
        out.push(plain("hypervVm", None, None));
    }
    if o.serial != n.serial {
        out.push(plain("serial", None, None));
    }
}

/// Notes are free text: only that they changed, without the text.
fn notes_field(out: &mut Vec<FieldChange>, o: &str, n: &str) {
    if o != n {
        out.push(plain("notes", None, None));
    }
}

impl Audited for Session {
    const AUDIT_KIND: AuditKind = AuditKind::Session;
    const PLACE: Option<&'static str> = Some("folder");
    fn id(&self) -> Uuid {
        self.id
    }
    fn fields(o: &Self, n: &Self) -> Vec<FieldChange> {
        let mut out = Vec::new();
        diff(&mut out, "name", text(&o.name), text(&n.name));
        diff(&mut out, "folder", id_text(o.folder), id_text(n.folder));
        diff(&mut out, "protocol", variant(o.protocol), variant(n.protocol));
        diff(&mut out, "host", text(&o.host), text(&n.host));
        diff(&mut out, "port", shown(o.port), shown(n.port));
        diff(&mut out, "username", o.username.clone(), n.username.clone());
        auth_fields(&mut out, &o.auth, &n.auth);
        notes_field(&mut out, &o.notes, &n.notes);
        option_fields(&mut out, &o.options, &n.options);
        out
    }
}

impl Audited for Credential {
    const AUDIT_KIND: AuditKind = AuditKind::Credential;
    const PLACE: Option<&'static str> = None;
    fn id(&self) -> Uuid {
        self.id
    }
    fn fields(o: &Self, n: &Self) -> Vec<FieldChange> {
        let mut out = Vec::new();
        diff(&mut out, "name", text(&o.name), text(&n.name));
        diff(&mut out, "username", text(&o.username), text(&n.username));
        if o.password != n.password {
            out.push(FieldChange::secret("password"));
        }
        notes_field(&mut out, &o.notes, &n.notes);
        out
    }
}

impl Audited for KnownHost {
    const AUDIT_KIND: AuditKind = AuditKind::KnownHost;
    const PLACE: Option<&'static str> = None;
    fn id(&self) -> Uuid {
        self.id
    }
    fn fields(o: &Self, n: &Self) -> Vec<FieldChange> {
        let mut out = Vec::new();
        // The key holds host (any case), port and kind: only the case can change here.
        diff(&mut out, "host", text(&o.host), text(&n.host));
        diff(&mut out, "algorithm", text(&o.algorithm), text(&n.algorithm));
        diff(&mut out, "fingerprint", text(&o.fingerprint_sha256), text(&n.fingerprint_sha256));
        out
    }
}

fn entry_of<T: Audited>(action: AuditAction, r: &T, fields: Vec<FieldChange>) -> PendingEntry {
    PendingEntry { action, kind: T::AUDIT_KIND, record: Some(r.id()), name: r.name(), fields, note: None }
}

fn kind_changes<T: Audited>(base: &[T], written: &[T], mine: &[T], out: &mut Vec<PendingEntry>) {
    let (b, w, m) = (index(base), index(written), index(mine));
    let mut seen = HashSet::new();
    for r in mine {
        let key = r.key();
        if !seen.insert(key.clone()) {
            continue;
        }
        let old = b.get(&key).copied();
        // Not changed by me, or the written state is not mine (picked "theirs", restored).
        if same(old, Some(r)) || !same(w.get(&key).copied(), Some(r)) {
            continue;
        }
        let entry = match old {
            None => entry_of(AuditAction::Created, r, Vec::new()),
            Some(o) => {
                let fields = T::fields(o, r);
                if fields.is_empty() {
                    continue; // e.g. only the favourite flag
                }
                let moved = T::PLACE.is_some_and(|p| fields.iter().all(|f| f.field == p));
                entry_of(if moved { AuditAction::Moved } else { AuditAction::Changed }, r, fields)
            }
        };
        out.push(entry);
    }
    for r in base {
        let key = r.key();
        if m.contains_key(&key) || w.contains_key(&key) || !seen.insert(key) {
            continue;
        }
        out.push(entry_of(AuditAction::Deleted, r, Vec::new()));
    }
}

/// The retention policy as this PC changed it and the write kept it: one `PolicyChanged`
/// entry with `maxAgeDays`/`maxEntries` old → new (a missing policy counts as the defaults).
/// A policy the merge took from the file ("theirs") is not ours: no entry.
fn policy_changes(base: &VaultData, written: &VaultData, mine: &VaultData, out: &mut Vec<PendingEntry>) {
    let (b, w, m) = (base.audit_policy.as_ref(), written.audit_policy.as_ref(), mine.audit_policy.as_ref());
    if same(b, m) || !same(w, m) {
        return;
    }
    let (old, new) = (b.cloned().unwrap_or_default(), m.cloned().unwrap_or_default());
    let mut fields = Vec::new();
    diff(&mut fields, "maxAgeDays", shown(old.max_age_days), shown(new.max_age_days));
    diff(&mut fields, "maxEntries", shown(old.max_entries), shown(new.max_entries));
    if !fields.is_empty() {
        out.push(PendingEntry {
            action: AuditAction::PolicyChanged,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields,
            note: None,
        });
    }
}

/// The entries for what this PC changed and what actually reached the file: records where
/// `mine` differs from `base` and `written` equals `mine` (in the sense of the merge, so
/// `modified_*` do not count). A record whose conflict was resolved "theirs", or that the
/// merge restored, gets none; nor does a colleague's change merged in. Secret fields appear
/// only as [`FieldChange::secret`]. `note` is left to the caller.
pub fn own_changes(base: &VaultData, written: &VaultData, mine: &VaultData) -> Vec<PendingEntry> {
    let mut out = Vec::new();
    kind_changes(&base.folders, &written.folders, &mine.folders, &mut out);
    kind_changes(&base.sessions, &written.sessions, &mine.sessions, &mut out);
    kind_changes(&base.credentials, &written.credentials, &mine.credentials, &mut out);
    kind_changes(&base.known_hosts, &written.known_hosts, &mine.known_hosts, &mut out);
    policy_changes(base, written, mine, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Auth, Folder, KnownHost, Protocol, Session, SessionOptions, TrustKind};
    use crate::Secret;

    fn pend(name: &str) -> PendingEntry {
        PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: Some(Uuid::from_u128(1)),
            name: name.into(),
            fields: vec![],
            note: None,
        }
    }

    fn log_of(n: usize) -> Vec<AuditEntry> {
        let mut log = Vec::new();
        for i in 0..n {
            chain(&mut log, vec![pend(&format!("s{}", i + 1))], "alice", 1_000 + i as i64);
        }
        log
    }

    fn mk(e: &AuditEntry) -> ChainMark {
        ChainMark::of(e)
    }

    fn policy(days: u32, entries: u32) -> AuditPolicy {
        AuditPolicy { max_age_days: days, max_entries: entries, modified_ms: 0, modified_by: None }
    }

    #[test]
    fn chain_links_and_verifies() {
        let log = log_of(4);
        assert_eq!(log[0].seq, 1);
        assert_eq!(log[0].prev, [0; 32]);
        for w in log.windows(2) {
            assert_eq!(w[1].seq, w[0].seq + 1);
            assert_eq!(w[1].prev, w[0].hash);
        }
        assert_eq!(verify(&log, None), ChainStatus::Ok);
        assert_eq!(verify(&log, Some(&mk(&log[3]))), ChainStatus::Ok);
        assert_eq!(verify(&[], None), ChainStatus::Ok);
    }

    #[test]
    fn edited_old_entry_is_detected() {
        let mut log = log_of(4);
        log[1].name = "tampered".into();
        assert_eq!(verify(&log, None), ChainStatus::Broken { at_seq: 2 });
    }

    #[test]
    fn deleted_middle_entry_is_detected() {
        let mut log = log_of(5);
        log.remove(2);
        assert_eq!(verify(&log, None), ChainStatus::Broken { at_seq: 4 });
    }

    #[test]
    fn mark_must_exist_with_same_hash() {
        let log = log_of(7);
        let mark = mk(&log[4]);
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::Ok);
        // the log is rewritten from entry 5 on: a consistent chain with other content
        let mut rewritten = log[..4].to_vec();
        chain(&mut rewritten, vec![pend("other5"), pend("other6")], "mallory", 9_999);
        assert_eq!(verify(&rewritten, None), ChainStatus::Ok);
        assert_eq!(verify(&rewritten, Some(&mark)), ChainStatus::MarkMissing { mark_seq: 5 });
        // truncated tail
        assert_eq!(verify(&log[..3], Some(&mark)), ChainStatus::MarkMissing { mark_seq: 5 });
    }

    /// Gives entry `i` of `log` the time `at(i)` and chains it again.
    fn restamp(log: &mut [AuditEntry], at: impl Fn(usize) -> i64) {
        for i in 0..log.len() {
            log[i].at_ms = at(i);
            log[i].prev = if i == 0 { GENESIS } else { log[i - 1].hash };
            log[i].hash = entry_hash(&log[i]);
        }
    }

    #[test]
    fn prune_by_count_in_batches_and_logs_anchor() {
        // At the cap nothing goes; above it, down to 90 % of it.
        let mut log = log_of(2_000);
        assert!(prune(&mut log, &policy(730, 2_000), 2_000).is_none(), "at the cap");
        let mut log = log_of(2_001);
        let removed_last = log[200].clone();
        let p = prune(&mut log, &policy(730, 2_000), 2_000).expect("pruned");
        assert_eq!(log.len(), 1_800);
        assert_eq!(log[0].seq, 202);
        assert_eq!(log.last().unwrap().seq, 2_001);
        assert_eq!(p.action, AuditAction::Pruned);
        let get = |n: &str| p.fields.iter().find(|f| f.field == n).unwrap().new.clone().unwrap();
        assert_eq!(get("anchor_seq"), "201");
        assert_eq!(get("anchor_hash"), hex(&removed_last.hash));
        assert!(p.fields.iter().all(|f| !f.secret));
        chain(&mut log, vec![p], "alice", 2_000);
        assert_eq!(verify(&log, None), ChainStatus::Ok);

        // At MIN_ENTRIES the batch lies above the cap: up to 1,100, then down to 1,000.
        let mut log = log_of(1_100);
        assert!(prune(&mut log, &policy(730, MIN_ENTRIES), 2_000).is_none());
        let mut log = log_of(1_101);
        assert!(prune(&mut log, &policy(730, MIN_ENTRIES), 2_000).is_some());
        assert_eq!(log.len(), MIN_ENTRIES as usize);
        // A policy below the minimum (a crafted vault) counts as the minimum.
        let mut log = log_of(1_050);
        assert!(prune(&mut log, &policy(730, 5), 2_000).is_none());
        assert_eq!(log.len(), 1_050);
    }

    #[test]
    fn prune_by_age_in_batches() {
        // 300 entries of day 0, 1,200 of day 800; at most 730 days (plus a tenth before it acts).
        let mut log = log_of(1_500);
        restamp(&mut log, |i| if i < 300 { 0 } else { 800 * DAY_MS });
        assert!(prune(&mut log.clone(), &policy(730, 50_000), 802 * DAY_MS).is_none(), "within the slack");
        let p = prune(&mut log, &policy(730, 50_000), 804 * DAY_MS).expect("pruned");
        assert_eq!(log.len(), 1_200);
        assert_eq!(log[0].seq, 301);
        chain(&mut log, vec![p], "alice", 804 * DAY_MS);
        assert_eq!(verify(&log, None), ChainStatus::Ok);
        // Nothing old: nothing goes.
        let mut log = log_of(1_200);
        assert!(prune(&mut log, &policy(730, 50_000), 2_000).is_none());
        // Held at MIN_ENTRIES, it waits for a batch of a tenth of it.
        let mut log = log_of(1_050);
        restamp(&mut log, |_| 0);
        assert!(prune(&mut log, &policy(MIN_AGE_DAYS, 50_000), 1_000 * DAY_MS).is_none());
        let mut log = log_of(1_100);
        restamp(&mut log, |_| 0);
        assert!(prune(&mut log, &policy(MIN_AGE_DAYS, 50_000), 1_000 * DAY_MS).is_some());
        assert_eq!(log.len(), MIN_ENTRIES as usize);
    }

    #[test]
    fn mark_below_logged_anchor_is_ok() {
        let mut log = log_of(1_200);
        let mark = mk(&log[1]);
        let p = prune(&mut log, &policy(730, MIN_ENTRIES), 2_000).unwrap();
        chain(&mut log, vec![p], "alice", 100 * DAY_MS);
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::Ok);
        // a mark above the anchor that is gone is still missing
        let gone = ChainMark { seq: 700, hash: [7; 32], at_ms: 1_000 };
        assert_eq!(verify(&log, Some(&gone)), ChainStatus::MarkMissing { mark_seq: 700 });
        // a forged first entry that does not match the anchor is broken
        let mut forged = log.clone();
        forged[0].prev = [9; 32];
        forged[0].hash = entry_hash(&forged[0]);
        assert_eq!(verify(&forged, None), ChainStatus::Broken { at_seq: forged[0].seq });
    }

    #[test]
    fn legit_prune_by_count_keeps_mark_ok() {
        let mut log = log_of(1_200);
        let mark = mk(&log[4]);
        let p = prune(&mut log, &policy(730, MIN_ENTRIES), 2_000).unwrap();
        chain(&mut log, vec![p], "alice", 2_000);
        assert!(log.len() >= MIN_ENTRIES as usize);
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::Ok);
    }

    #[test]
    fn age_prune_never_drops_below_min_entries() {
        let mut log = log_of(1_500);
        assert!(prune(&mut log, &policy(MIN_AGE_DAYS, 50_000), 1_000 * DAY_MS).is_some());
        assert_eq!(log.len(), MIN_ENTRIES as usize, "all are expired, the newest MIN_ENTRIES stay");
        let mut small = log_of(900);
        assert!(prune(&mut small, &policy(MIN_AGE_DAYS, 50_000), 1_000 * DAY_MS).is_none());
        assert_eq!(small.len(), 900);
    }

    #[test]
    fn fifty_saves_at_the_default_cap_write_one_pruned_entry() {
        let cap = AuditPolicy::default().max_entries as usize;
        let mut log = Vec::new();
        chain(&mut log, (0..cap).map(|i| pend(&format!("s{i}"))).collect(), "bob", 1_000);
        for i in 0..50 {
            seal(&mut log, vec![pend(&format!("save{i}"))], &AuditPolicy::default(), "alice", 2_000 + i);
        }
        let pruned = log.iter().filter(|e| e.action == AuditAction::Pruned).count();
        assert_eq!(pruned, 1, "one batch, not one per save");
        assert!(pruned * 1_000 < log.len(), "a tiny share");
        assert!(log.len() <= cap && log.len() >= cap - cap / 10);
        assert_eq!(verify(&log, None), ChainStatus::Ok);
    }

    #[test]
    fn a_future_clock_prunes_by_the_team_time() {
        // 3,000 entries by bob over days 0..700, then alice, whose clock says day 5000,
        // saves twice: her second save sees her own future entry last, but age is measured
        // from bob's newest entry, so nothing goes.
        let mut log = log_of(3_000);
        for e in &mut log {
            e.who = "bob".into();
        }
        restamp(&mut log, |i| i as i64 * 700 / 3_000 * DAY_MS);
        let mark = mk(log.last().unwrap());
        for i in 0..2 {
            seal(&mut log, vec![pend(&format!("f{i}"))], &AuditPolicy::default(), "alice", 5_000 * DAY_MS);
        }
        assert_eq!(log.len(), 3_002, "nothing pruned by alice's clock");
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::Ok);
        // bob, whose clock is right (day 1001), prunes what is older than 730 days by his time.
        seal(&mut log, vec![pend("b")], &AuditPolicy::default(), "bob", 1_001 * DAY_MS);
        assert!(log.len() < 3_003 && log.len() >= MIN_ENTRIES as usize);
        assert!(log
            .iter()
            .filter(|e| e.who == "bob" && e.action != AuditAction::Pruned)
            .all(|e| 1_001 * DAY_MS - e.at_ms <= 730 * DAY_MS));
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::Ok);
    }

    #[test]
    fn short_tail_after_a_prune_is_flagged_with_the_mark_inside_it() {
        // A forged prune keeps only the newest entries, every PC's mark among them, and a
        // Pruned entry with a matching anchor: fewer than MIN_ENTRIES left is never RAK's.
        let mut log = log_of(5_000);
        let mark = mk(&log[4_995]);
        let removed: Vec<AuditEntry> = log.drain(..4_989).collect();
        let last = removed.last().unwrap();
        let fake = PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: anchor_fields(&last.seq.to_string(), &last.hash),
            note: None,
        };
        chain(&mut log, vec![fake], "mallory", 9_000);
        assert_eq!(log.len(), 12);
        assert_eq!(verify(&log, None), ChainStatus::Ok, "the chain itself links");
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::MarkMissing { mark_seq: mark.seq });
        // A log never pruned may be short; and a sound prune keeps MIN_ENTRIES.
        let short = log_of(12);
        assert_eq!(verify(&short, Some(&mk(&short[5]))), ChainStatus::Ok);
        let mut kept = log_of(1_200);
        let inside = mk(&kept[1_150]);
        let p = prune(&mut kept, &policy(730, MIN_ENTRIES), 2_000).unwrap();
        chain(&mut kept, vec![p], "alice", 2_000);
        assert_eq!(verify(&kept, Some(&inside)), ChainStatus::Ok);
    }

    #[test]
    fn prune_below_min_entries_is_flagged_whatever_its_time() {
        // A prune that leaves fewer than MIN_ENTRIES is one RAK never writes: a mark below
        // its anchor is missing, even when the Pruned entry claims to be years later.
        let mut log = log_of(10);
        let mark = mk(&log[1]);
        let removed: Vec<AuditEntry> = log.drain(..5).collect();
        let fake = PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: anchor_fields(&removed[4].seq.to_string(), &removed[4].hash),
            note: None,
        };
        chain(&mut log, vec![fake], "future@pc", 5_000 * DAY_MS);
        assert_eq!(verify(&log, None), ChainStatus::Ok, "the chain itself links");
        assert_eq!(verify(&log, Some(&mark)), ChainStatus::MarkMissing { mark_seq: 2 });
    }

    fn anchor_fields(seq: &str, hash: &[u8; 32]) -> Vec<FieldChange> {
        vec![
            FieldChange { field: "anchor_seq".into(), old: None, new: Some(seq.into()), secret: false },
            FieldChange { field: "anchor_hash".into(), old: None, new: Some(hex(hash)), secret: false },
        ]
    }

    #[test]
    fn fake_single_entry_truncation_is_detected() {
        let log = log_of(10);
        let mark = mk(&log[9]);
        // everything replaced by one Pruned entry that claims a huge anchor
        let anchor_hash = [5u8; 32];
        let mut e = AuditEntry {
            seq: 1_001,
            at_ms: 5_000,
            who: "mallory".into(),
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: anchor_fields("1000", &anchor_hash),
            note: None,
            prev: anchor_hash,
            hash: [0; 32],
        };
        e.hash = entry_hash(&e);
        assert_eq!(verify(&[e], Some(&mark)), ChainStatus::MarkMissing { mark_seq: 10 });
    }

    #[test]
    fn fake_pruned_entry_cannot_hide_a_rewritten_tail() {
        let log = log_of(10);
        let mark = mk(&log[9]);
        let mut forged = log[..4].to_vec();
        chain(&mut forged, vec![pend("x5"), pend("x6")], "mallory", 9_000);
        let fake = PendingEntry {
            action: AuditAction::Pruned,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: anchor_fields("1000", &[1; 32]),
            note: None,
        };
        chain(&mut forged, vec![fake], "mallory", 9_001);
        assert_eq!(verify(&forged, Some(&mark)), ChainStatus::MarkMissing { mark_seq: 10 });
    }

    #[test]
    fn secret_field_change_never_carries_values() {
        let f = FieldChange::secret("password");
        assert_eq!(f.field, "password");
        assert!(f.secret);
        assert_eq!(f.old, None);
        assert_eq!(f.new, None);
    }

    #[test]
    fn chain_strips_values_of_secret_fields() {
        let mut p = pend("s");
        p.fields = vec![
            FieldChange { field: "password".into(), old: Some("old-pw".into()), new: Some("new-pw".into()), secret: true },
            FieldChange { field: "host".into(), old: Some("a".into()), new: Some("b".into()), secret: false },
        ];
        let mut log = Vec::new();
        chain(&mut log, vec![p], "alice", 1);
        assert_eq!(log[0].fields[0], FieldChange::secret("password"));
        assert_eq!(log[0].fields[1].new.as_deref(), Some("b"), "plain fields keep their values");
        assert_eq!(verify(&log, None), ChainStatus::Ok);
        assert!(!format!("{log:?}").contains("-pw"));
    }

    #[test]
    fn verify_and_prune_survive_extreme_values() {
        let entry = |seq: u64, at_ms: i64, prev: [u8; 32], action: AuditAction, fields: Vec<FieldChange>| {
            let mut e = AuditEntry {
                seq,
                at_ms,
                who: "mallory".into(),
                action,
                kind: AuditKind::Vault,
                record: None,
                name: String::new(),
                fields,
                note: None,
                prev,
                hash: [0; 32],
            };
            e.hash = entry_hash(&e);
            e
        };
        // a Pruned entry anchored at u64::MAX, then an entry at seq u64::MAX
        let anchor = anchor_fields("18446744073709551615", &[3; 32]);
        let first = entry(u64::MAX, i64::MIN, [3; 32], AuditAction::Pruned, anchor);
        let second = entry(u64::MAX, i64::MAX, first.hash, AuditAction::Changed, vec![]);
        let log = vec![first.clone(), second];
        let lo = ChainMark { seq: 1, hash: [1; 32], at_ms: i64::MAX };
        let hi = ChainMark { seq: u64::MAX, hash: [1; 32], at_ms: i64::MIN };
        assert!(matches!(verify(&log, None), ChainStatus::Broken { .. }));
        assert!(matches!(verify(&log, Some(&lo)), ChainStatus::Broken { .. }));
        let single = vec![first.clone()];
        assert_eq!(verify(&single, None), ChainStatus::Broken { at_seq: u64::MAX }, "u64::MAX + 1 links nothing");
        assert_eq!(verify(&single, Some(&hi)), ChainStatus::Broken { at_seq: u64::MAX });
        // anchored at u64::MAX - 1: the first entry links, the next one cannot follow it
        let top = entry(u64::MAX, 0, [4; 32], AuditAction::Pruned, anchor_fields("18446744073709551614", &[4; 32]));
        let after = entry(0, 0, top.hash, AuditAction::Changed, vec![]);
        assert_eq!(verify(std::slice::from_ref(&top), Some(&lo)), ChainStatus::MarkMissing { mark_seq: 1 });
        assert_eq!(verify(&[top.clone(), after], None), ChainStatus::Broken { at_seq: 0 });
        // a sound pruned log whose Pruned entry is at i64::MIN or i64::MAX: its time plays no part
        let full = log_of(1_200);
        let mut ok = full.clone();
        let p = prune(&mut ok, &policy(730, MIN_ENTRIES), 2_000).unwrap();
        chain(&mut ok, vec![p], "alice", i64::MIN);
        let old = ChainMark { at_ms: i64::MAX, ..mk(&full[1]) };
        assert_eq!(verify(&ok, Some(&old)), ChainStatus::Ok);
        let ancient = ChainMark { at_ms: i64::MIN, ..old };
        let mut late = full.clone();
        let p = prune(&mut late, &policy(730, MIN_ENTRIES), 2_000).unwrap();
        chain(&mut late, vec![p], "alice", i64::MAX);
        assert_eq!(verify(&late, Some(&ancient)), ChainStatus::Ok);

        // prune: ages from i64::MIN up to now = i64::MAX and the reverse, limits at u32::MAX
        let mut log = log_of(2_000);
        restamp(&mut log, |i| if i < 600 { i64::MIN } else { i64::MAX });
        let mut a = log.clone();
        assert!(prune(&mut a, &policy(MIN_AGE_DAYS, u32::MAX), i64::MAX).is_some());
        assert_eq!(a.len(), 1_400);
        let mut b = log.clone();
        assert!(prune(&mut b, &policy(u32::MAX, u32::MAX), i64::MIN).is_none());
        let mut c = log.clone();
        assert!(prune(&mut c, &policy(0, 0), i64::MAX).is_some());
        assert_eq!(c.len(), MIN_ENTRIES as usize, "never below the minimum");
        assert_eq!(age_reference(&log, "alice", i64::MIN), i64::MIN);
        assert_eq!(age_reference(&log, "bob", i64::MAX), i64::MAX);
        assert_eq!(age_reference(&[], "bob", 5), 5);
        // chaining onto seq u64::MAX does not panic
        let mut c = vec![entry(u64::MAX, 0, GENESIS, AuditAction::Changed, vec![])];
        chain(&mut c, vec![pend("x")], "alice", 0);
        assert_eq!(c.len(), 2);
        assert!(matches!(verify(&c, None), ChainStatus::Broken { .. }));
    }

    fn vault_with_session() -> (VaultData, Uuid) {
        let s = Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "web".into(),
            protocol: Protocol::Ssh,
            host: "10.0.0.1".into(),
            port: 22,
            username: Some("root".into()),
            auth: Auth::Password { password: Secret::new("pw-1".into()) },
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        };
        let id = s.id;
        (VaultData { sessions: vec![s], ..VaultData::default() }, id)
    }

    #[test]
    fn serial_line_and_hyperv_vm_changes_log_keys_only() {
        let (base, _) = vault_with_session();
        let vm = "2f4d6c1e-8a3b-4c5d-9e7f-0a1b2c3d4e5f";
        let mut mine = base.clone();
        mine.sessions[0].options.hyperv_vm = Some(vm.into());
        let c = own_changes(&base, &mine, &mine);
        assert_eq!(c[0].fields, vec![plain("hypervVm", None, None)]);
        // any one setting of the line counts, as one key
        for change in [
            (|l: &mut crate::SerialLine| l.baud = 115_200) as fn(&mut crate::SerialLine),
            |l| l.data_bits = 7,
            |l| l.parity = crate::Parity::Even,
            |l| l.stop_bits = 2,
            |l| l.flow = crate::FlowControl::RtsCts,
            |l| l.line_end = crate::LineEnd::CrLf,
            |l| l.local_echo = true,
        ] {
            let mut line = crate::SerialLine::default();
            change(&mut line);
            let mut m = base.clone();
            m.sessions[0].options.serial = Some(line.clone());
            let c = own_changes(&base, &m, &m);
            assert_eq!(c[0].fields, vec![plain("serial", None, None)], "{line:?}");
        }
        // unchanged: nothing; no value ever reaches the log
        let c = own_changes(&mine, &mine, &mine);
        assert!(c.is_empty());
        let mut both = mine.clone();
        both.sessions[0].options.serial = Some(crate::SerialLine { baud: 57_600, ..Default::default() });
        let log = format!("{:?}", own_changes(&base, &both, &both));
        assert!(!log.contains(vm) && !log.contains("57600"), "{log}");
    }

    #[test]
    fn own_changes_lists_fields_moves_and_deletions() {
        let (base, sid) = vault_with_session();
        let f =
            Folder { id: Uuid::new_v4(), parent: None, name: "F".into(), modified_ms: 1, modified_by: None, icon: None, color: None };
        let fid = f.id;
        let mut mine = base.clone();
        mine.folders.push(f);
        mine.sessions[0].folder = Some(fid);
        let changes = own_changes(&base, &mine, &mine);
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert_eq!((changes[0].action, changes[0].kind, changes[0].record), (AuditAction::Created, AuditKind::Folder, Some(fid)));
        assert_eq!((changes[1].action, changes[1].kind), (AuditAction::Moved, AuditKind::Session));
        assert_eq!(changes[1].fields, vec![plain("folder", None, Some(fid.to_string()))]);

        // several fields, options and the secret in one go; modified_* and favourite do not count
        let mut mine2 = base.clone();
        let s = &mut mine2.sessions[0];
        s.port = 2222;
        s.username = None;
        s.options.font_size = 18;
        s.auth = Auth::Password { password: Secret::new("pw-2".into()) };
        s.favorite = true;
        s.modified_ms = 99;
        s.modified_by = Some("me".into());
        let c = own_changes(&base, &mine2, &mine2);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].action, AuditAction::Changed);
        assert_eq!(
            c[0].fields,
            vec![
                plain("port", Some("22".into()), Some("2222".into())),
                plain("username", Some("root".into()), None),
                FieldChange::secret("password"),
                plain("fontSize", Some("14".into()), Some("18".into())),
            ]
        );
        assert!(!format!("{c:?}").contains("pw-"));

        // a deletion, and a record the written state does not have as mine: no entry
        let gone = VaultData::default();
        let d = own_changes(&base, &gone, &gone);
        assert_eq!((d[0].action, d[0].record, d[0].name.as_str()), (AuditAction::Deleted, Some(sid), "web"));
        assert!(own_changes(&base, &base, &gone).is_empty(), "written kept it (theirs or restored)");
        assert!(own_changes(&base, &base, &mine2).is_empty(), "written is not mine");

        // known hosts and credentials
        let mut mine3 = base.clone();
        mine3.known_hosts.push(KnownHost {
            id: Uuid::new_v4(),
            host: "srv".into(),
            port: 22,
            kind: TrustKind::SshHostKey,
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:a".into(),
            added_ms: 1,
            modified_by: None,
        });
        let c = own_changes(&base, &mine3, &mine3);
        assert_eq!((c[0].action, c[0].kind, c[0].name.as_str()), (AuditAction::Created, AuditKind::KnownHost, "srv:22"));
        let mut mine4 = mine3.clone();
        mine4.known_hosts[0].fingerprint_sha256 = "SHA256:b".into();
        let c = own_changes(&mine3, &mine4, &mine4);
        assert_eq!(c[0].fields, vec![plain("fingerprint", Some("SHA256:a".into()), Some("SHA256:b".into()))]);
    }

    /// Known answer for the canonical encoding with its domain prefix, computed independently
    /// (Node `crypto`, from the encoding documented at [`entry_hash`]). A change here means
    /// every vault's chain breaks: only with a new prefix version and a migration.
    #[test]
    fn entry_hash_known_answer_with_domain_prefix() {
        let e = AuditEntry {
            seq: 1,
            at_ms: 1_700_000_000_000,
            who: "alice@pc1".into(),
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: Some(Uuid::from_u128(1)),
            name: "web".into(),
            fields: vec![plain("host", Some("10.0.0.1".into()), Some("10.0.0.2".into())), FieldChange::secret("password")],
            note: Some("per Import".into()),
            prev: [0; 32],
            hash: [0; 32],
        };
        assert_eq!(hex(&entry_hash(&e)), "de20f56ab05cd13553f34384a0828ed5cefcac29f35e1a14ce79be566ac478ac");
    }

    #[test]
    fn hash_covers_every_field() {
        let log = log_of(2);
        let base = entry_hash(&log[1]);
        let mut e = log[1].clone();
        e.note = Some("x".into());
        assert_ne!(entry_hash(&e), base);
        let mut e = log[1].clone();
        e.fields.push(FieldChange::secret("password"));
        assert_ne!(entry_hash(&e), base);
        let mut e = log[1].clone();
        e.who = "bob".into();
        assert_ne!(entry_hash(&e), base);
    }

    fn pol_fields(e: &PendingEntry) -> Vec<(&str, Option<&str>, Option<&str>)> {
        e.fields.iter().map(|f| (f.field.as_str(), f.old.as_deref(), f.new.as_deref())).collect()
    }

    #[test]
    fn policy_change_is_logged_from_the_merge_outcome() {
        let base = VaultData::default();
        let mut mine = base.clone();
        mine.audit_policy = Some(policy(365, 50_000));
        let c = own_changes(&base, &mine, &mine);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].action, c[0].kind, c[0].record), (AuditAction::PolicyChanged, AuditKind::Vault, None));
        assert_eq!(pol_fields(&c[0]), vec![("maxAgeDays", Some("730"), Some("365"))], "only what differs from the defaults");
        // lowered again from a stored policy
        let mut later = mine.clone();
        later.audit_policy = Some(policy(365, 2_000));
        let c = own_changes(&mine, &later, &later);
        assert_eq!(pol_fields(&c[0]), vec![("maxEntries", Some("50000"), Some("2000"))]);
        // only the stamp changed: nothing
        let mut stamped = later.clone();
        stamped.audit_policy.as_mut().unwrap().modified_ms = 5;
        assert!(own_changes(&later, &stamped, &stamped).is_empty());
    }

    #[test]
    fn policy_theirs_pick_logs_nothing() {
        let base = VaultData::default();
        let mut mine = base.clone();
        mine.audit_policy = Some(policy(365, 50_000));
        let mut theirs = base.clone();
        theirs.audit_policy = Some(policy(200, 50_000));
        assert!(own_changes(&base, &theirs, &mine).is_empty(), "the file kept the colleague's policy");
        assert!(own_changes(&base, &base, &mine).is_empty(), "written is not mine");
    }
}
