//! Audit log: entries, SHA-256 hash chain, verification and pruning.
//!
//! Everything here is pure: no I/O and no clock (`now_ms` is passed in). The store
//! chains pending entries under the write lock, so `seq` and `prev` are only assigned
//! there.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Lowest retention a policy may be lowered to (enforced by the caller).
pub const MIN_AGE_DAYS: u32 = 90;
/// Lowest entry count a policy may be lowered to (enforced by the caller).
pub const MIN_ENTRIES: u32 = 1000;

const DAY_MS: i64 = 86_400_000;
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
    Broken { at_seq: u64 },
    /// The remembered mark is neither in the log nor covered by a logged prune anchor.
    MarkMissing { mark_seq: u64 },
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
/// many bytes, in declaration order:
/// - `seq`, `at_ms`: 8 bytes little-endian;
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

fn unhex(s: &str) -> Option<[u8; 32]> {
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
/// an empty log has `seq` 1 and an all-zero `prev`.
pub fn chain(log: &mut Vec<AuditEntry>, pending: Vec<PendingEntry>, who: &str, now_ms: i64) {
    for p in pending {
        let (seq, prev) = match log.last() {
            Some(last) => (last.seq + 1, last.hash),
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

/// The `(seq, hash)` anchor recorded by the most recent `Pruned` entry of the log.
fn latest_anchor(log: &[AuditEntry]) -> Option<(u64, [u8; 32])> {
    let e = log.iter().rev().find(|e| e.action == AuditAction::Pruned)?;
    let field = |name: &str| e.fields.iter().find(|f| f.field == name).and_then(|f| f.new.as_deref());
    let seq = field("anchor_seq")?.parse().ok()?;
    let hash = unhex(field("anchor_hash")?)?;
    Some((seq, hash))
}

/// Checks the chain and the remembered `mark` (the newest `(seq, hash)` this PC has
/// seen). A chain break wins over a missing mark.
pub fn verify(log: &[AuditEntry], mark: Option<(u64, [u8; 32])>) -> ChainStatus {
    let anchor = latest_anchor(log);
    let mut prev: Option<&AuditEntry> = None;
    for e in log {
        if e.hash != entry_hash(e) {
            return ChainStatus::Broken { at_seq: e.seq };
        }
        let linked = match prev {
            Some(p) => e.seq == p.seq + 1 && e.prev == p.hash,
            None => {
                (e.seq == 1 && e.prev == GENESIS) || anchor.is_some_and(|(s, h)| e.seq == s + 1 && e.prev == h)
            }
        };
        if !linked {
            return ChainStatus::Broken { at_seq: e.seq };
        }
        prev = Some(e);
    }
    let Some((mark_seq, mark_hash)) = mark else { return ChainStatus::Ok };
    if let Some((aseq, ahash)) = anchor {
        if mark_seq < aseq || (mark_seq == aseq && mark_hash == ahash) {
            return ChainStatus::Ok;
        }
    }
    if log.iter().any(|e| e.seq == mark_seq && e.hash == mark_hash) {
        ChainStatus::Ok
    } else {
        ChainStatus::MarkMissing { mark_seq }
    }
}

/// Removes the oldest entries beyond `max_entries` or older than `max_age_days`
/// (`now_ms - at_ms > max_age_days * 86_400_000`). The newest entry always stays, so
/// the log is never empty. Returns the `Pruned` entry for the caller to chain; its
/// `fields` carry `anchor_seq` and `anchor_hash` (hex) of the last removed entry.
pub fn prune(log: &mut Vec<AuditEntry>, policy: &AuditPolicy, now_ms: i64) -> Option<PendingEntry> {
    let max_age_ms = i64::from(policy.max_age_days) * DAY_MS;
    let by_count = log.len().saturating_sub(policy.max_entries as usize);
    let by_age = log.iter().take_while(|e| now_ms - e.at_ms > max_age_ms).count();
    let n = by_count.max(by_age).min(log.len().saturating_sub(1));
    if n == 0 {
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(verify(&log, Some((4, log[3].hash))), ChainStatus::Ok);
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
        let mark = (5, log[4].hash);
        assert_eq!(verify(&log, Some(mark)), ChainStatus::Ok);
        // the log is rewritten from entry 5 on: a consistent chain with other content
        let mut rewritten = log[..4].to_vec();
        chain(&mut rewritten, vec![pend("other5"), pend("other6")], "mallory", 9_999);
        assert_eq!(verify(&rewritten, None), ChainStatus::Ok);
        assert_eq!(verify(&rewritten, Some(mark)), ChainStatus::MarkMissing { mark_seq: 5 });
        // truncated tail
        assert_eq!(verify(&log[..3], Some(mark)), ChainStatus::MarkMissing { mark_seq: 5 });
    }

    #[test]
    fn prune_by_count_and_age_keeps_newest_and_logs_anchor() {
        // by count
        let mut log = log_of(10);
        let removed_last = log[3].clone();
        let p = prune(&mut log, &policy(730, 6), 2_000).expect("pruned");
        assert_eq!(log.len(), 6);
        assert_eq!(log[0].seq, 5);
        assert_eq!(log.last().unwrap().seq, 10);
        assert_eq!(p.action, AuditAction::Pruned);
        let get = |n: &str| p.fields.iter().find(|f| f.field == n).unwrap().new.clone().unwrap();
        assert_eq!(get("anchor_seq"), "4");
        assert_eq!(get("anchor_hash"), hex(&removed_last.hash));
        assert!(p.fields.iter().all(|f| !f.secret));
        chain(&mut log, vec![p], "alice", 2_000);
        assert_eq!(verify(&log, None), ChainStatus::Ok);

        // by age: entries 1..=3 are old, 4 and 5 are recent
        let mut log = log_of(5);
        for i in 0..5 {
            if i >= 3 {
                log[i].at_ms = 99 * DAY_MS;
            }
            log[i].prev = if i == 0 { [0; 32] } else { log[i - 1].hash };
            log[i].hash = entry_hash(&log[i]);
        }
        let p = prune(&mut log, &policy(90, 50_000), 100 * DAY_MS).expect("pruned");
        assert_eq!(log.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
        chain(&mut log, vec![p], "alice", 100 * DAY_MS);
        assert_eq!(verify(&log, None), ChainStatus::Ok);

        // nothing to prune
        let mut log = log_of(3);
        assert!(prune(&mut log, &policy(730, 50_000), 2_000).is_none());
        assert_eq!(log.len(), 3);

        // the newest entry always stays
        let mut log = log_of(3);
        assert!(prune(&mut log, &policy(90, 50_000), 1_000 * DAY_MS).is_some());
        assert_eq!(log.len(), 1);
    }

    #[test]
    fn mark_below_logged_anchor_is_ok() {
        let mut log = log_of(10);
        let mark = (2, log[1].hash);
        let p = prune(&mut log, &policy(730, 5), 2_000).unwrap();
        chain(&mut log, vec![p], "alice", 2_000);
        assert_eq!(verify(&log, Some(mark)), ChainStatus::Ok);
        // a mark above the anchor that is gone is still missing
        assert_eq!(verify(&log, Some((7, [7; 32]))), ChainStatus::MarkMissing { mark_seq: 7 });
        // a forged first entry that does not match the anchor is broken
        let mut forged = log.clone();
        forged[0].prev = [9; 32];
        forged[0].hash = entry_hash(&forged[0]);
        assert_eq!(verify(&forged, None), ChainStatus::Broken { at_seq: forged[0].seq });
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
}
