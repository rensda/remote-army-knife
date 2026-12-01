//! The change list of a vault: which record somebody created, changed, moved or deleted,
//! and which fields. Never a value: a password, key or fingerprint is named, not copied.

use std::collections::HashSet;

use crate::merge::{index, Picks, Record, RecordKind, Side};
use crate::model::{Auth, Change, ChangeAction, Credential, Folder, KnownHost, Session, Uuid, VaultData};

/// The change list keeps at most this many entries; the oldest fall off first.
pub const MAX_CHANGES: usize = 2000;

/// Sort by (`at_ms`, `id`) and drop the oldest entries beyond [`MAX_CHANGES`].
fn cap(list: &mut Vec<Change>) {
    list.sort_by_key(|c| (c.at_ms, c.id));
    if list.len() > MAX_CHANGES {
        list.drain(..list.len() - MAX_CHANGES);
    }
}

/// Both lists, each entry once (by `id`), oldest first, capped at [`MAX_CHANGES`].
pub(crate) fn union(a: &[Change], b: &[Change]) -> Vec<Change> {
    let mut seen = HashSet::new();
    let mut all: Vec<Change> = a.iter().chain(b).filter(|c| seen.insert(c.id)).cloned().collect();
    cap(&mut all);
    all
}

fn session_fields(a: &Session, b: &Session) -> Vec<&'static str> {
    let mut f = Vec::new();
    let mut add = |differs: bool, key: &'static str| {
        if differs {
            f.push(key);
        }
    };
    add(a.name != b.name, "name");
    add(a.folder != b.folder, "folder");
    add(a.protocol != b.protocol, "protocol");
    add(a.host != b.host, "host");
    add(a.port != b.port, "port");
    add(a.username != b.username, "username");
    if std::mem::discriminant(&a.auth) != std::mem::discriminant(&b.auth) {
        add(true, "auth");
    } else {
        match (&a.auth, &b.auth) {
            (Auth::Password { password: x }, Auth::Password { password: y }) => add(x != y, "password"),
            (Auth::Key { private_key: k1, passphrase: p1 }, Auth::Key { private_key: k2, passphrase: p2 }) => {
                add(k1 != k2, "private_key");
                add(p1 != p2, "passphrase");
            }
            (Auth::Credential { id: x }, Auth::Credential { id: y }) => add(x != y, "credential"),
            _ => {}
        }
    }
    add(a.notes != b.notes, "notes");
    add(a.options != b.options, "options");
    f
}

fn folder_fields(a: &Folder, b: &Folder) -> Vec<&'static str> {
    let mut f = Vec::new();
    if a.name != b.name {
        f.push("name");
    }
    if a.parent != b.parent {
        f.push("folder");
    }
    if a.icon != b.icon {
        f.push("icon");
    }
    f
}

fn credential_fields(a: &Credential, b: &Credential) -> Vec<&'static str> {
    let mut f = Vec::new();
    if a.name != b.name {
        f.push("name");
    }
    if a.username != b.username {
        f.push("username");
    }
    if a.password != b.password {
        f.push("password");
    }
    if a.notes != b.notes {
        f.push("notes");
    }
    f
}

fn known_host_fields(a: &KnownHost, b: &KnownHost) -> Vec<&'static str> {
    let mut f = Vec::new();
    if a.algorithm != b.algorithm {
        f.push("algorithm");
    }
    if a.fingerprint_sha256 != b.fingerprint_sha256 {
        f.push("fingerprint");
    }
    f
}

struct Ctx<'a> {
    who: &'a str,
    at_ms: i64,
}

fn entry(ctx: &Ctx, record: RecordKind, record_id: Uuid, name: String, action: ChangeAction, fields: &[&str]) -> Change {
    Change {
        id: Uuid::new_v4(),
        at_ms: ctx.at_ms,
        who: ctx.who.to_string(),
        record,
        record_id,
        name,
        action,
        fields: fields.iter().map(|s| s.to_string()).collect(),
    }
}

fn diff_kind<T: Record>(
    base: &[T],
    mine: &[T],
    id: fn(&T) -> Uuid,
    fields: fn(&T, &T) -> Vec<&'static str>,
    ctx: &Ctx,
    out: &mut Vec<Change>,
) {
    let old = index(base);
    let new = index(mine);
    for r in mine {
        if new.get(&r.key()).is_none_or(|first| !std::ptr::eq(*first, r)) {
            continue; // a duplicate key: only the first counts, as in the merge
        }
        match old.get(&r.key()) {
            None => out.push(entry(ctx, T::KIND, id(r), r.name(), ChangeAction::Created, &[])),
            Some(b) if b.normalized() != r.normalized() => {
                let f = fields(b, r);
                if f.is_empty() {
                    continue; // only something that is not on the list (e.g. favorite)
                }
                let action = if f == ["folder"] { ChangeAction::Moved } else { ChangeAction::Changed };
                out.push(entry(ctx, T::KIND, id(r), r.name(), action, &f));
            }
            Some(_) => {}
        }
    }
    for b in base {
        if old.get(&b.key()).is_some_and(|first| std::ptr::eq(*first, b)) && !new.contains_key(&b.key()) {
            out.push(entry(ctx, T::KIND, id(b), b.name(), ChangeAction::Deleted, &[]));
        }
    }
}

/// Append one entry per own difference between `base` and `mine` to `mine.changes`, and
/// cap the list. Entries a failed save already appended (same record, action and fields,
/// not in `base`) are not appended again.
pub(crate) fn record(base: &VaultData, mine: &mut VaultData, who: &str, at_ms: i64) {
    let ctx = Ctx { who, at_ms };
    let mut found = Vec::new();
    diff_kind(&base.folders, &mine.folders, |f| f.id, folder_fields, &ctx, &mut found);
    diff_kind(&base.sessions, &mine.sessions, |s| s.id, session_fields, &ctx, &mut found);
    diff_kind(&base.credentials, &mine.credentials, |c| c.id, credential_fields, &ctx, &mut found);
    diff_kind(&base.known_hosts, &mine.known_hosts, |h| h.id, known_host_fields, &ctx, &mut found);
    let known: HashSet<Uuid> = base.changes.iter().map(|c| c.id).collect();
    let pending: Vec<Change> = mine.changes.iter().filter(|c| !known.contains(&c.id)).cloned().collect();
    let same = |a: &Change, b: &Change| {
        (a.who.as_str(), a.record, a.record_id, a.name.as_str(), a.action, &a.fields)
            == (b.who.as_str(), b.record, b.record_id, b.name.as_str(), b.action, &b.fields)
    };
    mine.changes.extend(found.into_iter().filter(|c| !pending.iter().any(|p| same(p, c))));
    cap(&mut mine.changes);
}

/// Records of one kind where `picks` chose the other side and the merged result is not the
/// own version: (kind, id).
fn overruled_kind<T: Record>(mine: &[T], merged: &[T], id: fn(&T) -> Uuid, picks: &Picks, out: &mut HashSet<(RecordKind, Uuid)>) {
    let (m_map, r_map) = (index(mine), index(merged));
    for ((kind, key), side) in picks {
        if *kind != T::KIND || *side != Side::Theirs {
            continue;
        }
        let (m, r) = (m_map.get(key).copied(), r_map.get(key).copied());
        if m.map(Record::normalized) != r.map(Record::normalized) {
            if let Some(x) = m.or(r) {
                out.insert((T::KIND, id(x)));
            }
        }
    }
}

/// After a merge: drop the own entries of this save (`pending`: their ids) for records
/// whose conflict was resolved with the other side's version, so the log does not name
/// the own writer for a change that was thrown away.
pub(crate) fn drop_overruled(merged: &mut VaultData, mine: &VaultData, pending: &HashSet<Uuid>, picks: &Picks) {
    let mut gone = HashSet::new();
    overruled_kind(&mine.folders, &merged.folders, |f| f.id, picks, &mut gone);
    overruled_kind(&mine.sessions, &merged.sessions, |s| s.id, picks, &mut gone);
    overruled_kind(&mine.credentials, &merged.credentials, |c| c.id, picks, &mut gone);
    overruled_kind(&mine.known_hosts, &merged.known_hosts, |h| h.id, picks, &mut gone);
    if !gone.is_empty() {
        merged.changes.retain(|c| !(pending.contains(&c.id) && gone.contains(&(c.record, c.record_id))));
    }
}

/// Append the entry for a restore from a backup (`name`: the backup's file name).
/// Team vaults only (the caller checks `vault_id`; the list makes a vault version 4).
pub(crate) fn restored(data: &mut VaultData, who: &str, at_ms: i64, name: &str) -> Uuid {
    let ctx = Ctx { who, at_ms };
    let id = data.vault_id.unwrap_or(Uuid::nil());
    let e = entry(&ctx, RecordKind::Vault, id, name.to_string(), ChangeAction::Restored, &[]);
    let entry_id = e.id;
    data.changes.push(e);
    cap(&mut data.changes);
    entry_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, SessionOptions, TrustKind};
    use crate::Secret;

    fn session(name: &str, auth: Auth) -> Session {
        Session {
            id: Uuid::new_v4(),
            folder: None,
            name: name.into(),
            protocol: Protocol::Ssh,
            host: "h".into(),
            port: 22,
            username: None,
            auth,
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        }
    }

    fn folder(name: &str) -> Folder {
        Folder { id: Uuid::new_v4(), parent: None, name: name.into(), modified_ms: 1, modified_by: None, icon: None }
    }

    fn with_sessions(s: Vec<Session>) -> VaultData {
        VaultData { sessions: s, ..VaultData::default() }
    }

    fn change(at_ms: i64) -> Change {
        Change {
            id: Uuid::new_v4(),
            at_ms,
            who: "a@pc".into(),
            record: RecordKind::Session,
            record_id: Uuid::new_v4(),
            name: "x".into(),
            action: ChangeAction::Changed,
            fields: vec![],
        }
    }

    fn contains(bytes: &[u8], needle: &str) -> bool {
        bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    #[test]
    fn created_changed_moved_deleted_for_sessions() {
        let keep = session("keep", Auth::None);
        let gone = session("gone", Auth::None);
        let moved = session("moved", Auth::None);
        let touched = session("touched", Auth::None);
        let base = with_sessions(vec![keep, gone.clone(), moved, touched.clone()]);
        let mut mine = base.clone();
        mine.sessions.retain(|s| s.name != "gone");
        mine.sessions[0].host = "neu".into();
        mine.sessions[0].port = 2222;
        mine.sessions[1].folder = Some(Uuid::new_v4());
        // modified_* does not count
        mine.sessions[2].modified_ms = 99;
        mine.sessions[2].modified_by = Some("x".into());
        let fresh = session("fresh", Auth::None);
        mine.sessions.push(fresh.clone());

        record(&base, &mut mine, "me@pc", 5);

        let by = |n: &str| mine.changes.iter().find(|c| c.name == n).unwrap();
        assert_eq!(mine.changes.len(), 4);
        assert_eq!(by("keep").action, ChangeAction::Changed);
        assert_eq!(by("keep").fields, ["host", "port"]);
        assert_eq!((by("moved").action, by("moved").fields.clone()), (ChangeAction::Moved, vec!["folder".to_string()]));
        assert_eq!((by("fresh").action, by("fresh").record_id), (ChangeAction::Created, fresh.id));
        assert!(by("fresh").fields.is_empty());
        assert_eq!((by("gone").action, by("gone").record_id), (ChangeAction::Deleted, gone.id));
        assert!(mine.changes.iter().all(|c| c.who == "me@pc" && c.at_ms == 5 && c.record == RecordKind::Session));
    }

    #[test]
    fn auth_changes_use_stable_keys() {
        let s = session("s", Auth::None);
        let fields_of = |a: Session, b: Session| {
            let base = with_sessions(vec![a]);
            let mut mine = with_sessions(vec![b]);
            record(&base, &mut mine, "w", 1);
            mine.changes[0].fields.clone()
        };
        assert_eq!(fields_of(s.clone(), Session { auth: Auth::Agent, ..s.clone() }), ["auth"]);

        let k = |key: &str, pass: &str| Auth::Key {
            private_key: Secret::new(key.into()),
            passphrase: Some(Secret::new(pass.into())),
        };
        let (a, b) = (Session { auth: k("k1", "p1"), ..s.clone() }, Session { auth: k("k2", "p2"), ..s.clone() });
        assert_eq!(fields_of(a, b), ["private_key", "passphrase"]);

        let (c1, c2) = (Uuid::new_v4(), Uuid::new_v4());
        let (a, b) =
            (Session { auth: Auth::Credential { id: c1 }, ..s.clone() }, Session { auth: Auth::Credential { id: c2 }, ..s.clone() });
        assert_eq!(fields_of(a, b), ["credential"]);

        let o = SessionOptions { font_size: 20, ..Default::default() };
        assert_eq!(fields_of(s.clone(), Session { options: o, ..s }), ["options"]);
    }

    #[test]
    fn password_change_lists_field_without_value() {
        let pw = |p: &str| Auth::Password { password: Secret::new(p.into()) };
        let s = session("web01", pw("alt-geheim-123"));
        let base = with_sessions(vec![s.clone()]);
        let mut mine = with_sessions(vec![Session { auth: pw("neu-geheim-456"), ..s }]);

        record(&base, &mut mine, "me@pc", 1);

        assert_eq!(mine.changes.len(), 1);
        assert_eq!(mine.changes[0].fields, ["password"]);
        let bytes = rmp_serde::to_vec_named(&mine.changes).unwrap();
        assert!(!contains(&bytes, "alt-geheim-123") && !contains(&bytes, "neu-geheim-456"));
    }

    #[test]
    fn credential_changes_list_fields_without_values() {
        let c = Credential {
            id: Uuid::new_v4(),
            name: "dom".into(),
            username: "u".into(),
            password: Secret::new("cred-alt-777".into()),
            notes: String::new(),
            modified_ms: 1,
            modified_by: None,
        };
        let base = VaultData { credentials: vec![c], ..VaultData::default() };
        let mut mine = base.clone();
        mine.credentials[0].password = Secret::new("cred-neu-888".into());
        mine.credentials[0].notes = "n".into();

        record(&base, &mut mine, "w", 1);

        assert_eq!(mine.changes[0].record, RecordKind::Credential);
        assert_eq!(mine.changes[0].fields, ["password", "notes"]);
        let bytes = rmp_serde::to_vec_named(&mine.changes).unwrap();
        assert!(!contains(&bytes, "cred-neu-888") && !contains(&bytes, "cred-alt-777"));
    }

    #[test]
    fn known_host_fingerprint_change_has_no_fingerprint_value() {
        let h = KnownHost {
            id: Uuid::new_v4(),
            host: "srv".into(),
            port: 22,
            kind: TrustKind::SshHostKey,
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:alt-abdruck-xyz".into(),
            added_ms: 1,
            modified_by: None,
        };
        let base = VaultData { known_hosts: vec![h], ..VaultData::default() };
        let mut mine = base.clone();
        mine.known_hosts[0].fingerprint_sha256 = "SHA256:neu-abdruck-xyz".into();

        record(&base, &mut mine, "w", 1);

        assert_eq!(mine.changes.len(), 1);
        assert_eq!((mine.changes[0].record, mine.changes[0].name.as_str()), (RecordKind::KnownHost, "srv:22"));
        assert_eq!(mine.changes[0].fields, ["fingerprint"]);
        let bytes = rmp_serde::to_vec_named(&mine.changes).unwrap();
        assert!(!contains(&bytes, "abdruck"));
    }

    #[test]
    fn folder_icon_and_parent_changes() {
        let base = VaultData { folders: vec![folder("prod")], ..VaultData::default() };
        let mut mine = base.clone();
        mine.folders[0].icon = Some("server".into());
        record(&base, &mut mine, "w", 1);
        assert_eq!((mine.changes[0].action, mine.changes[0].fields.clone()), (ChangeAction::Changed, vec!["icon".to_string()]));

        let mut mine = base.clone();
        mine.folders[0].parent = Some(Uuid::new_v4());
        record(&base, &mut mine, "w", 1);
        assert_eq!((mine.changes[0].action, mine.changes[0].fields.clone()), (ChangeAction::Moved, vec!["folder".to_string()]));
        assert_eq!(mine.changes[0].record, RecordKind::Folder);
    }

    #[test]
    fn no_difference_records_nothing() {
        let base = with_sessions(vec![session("a", Auth::None)]);
        let mut mine = base.clone();
        mine.sessions[0].favorite = true;
        mine.sessions[0].modified_ms = 50;
        record(&base, &mut mine, "w", 1);
        assert!(mine.changes.is_empty());
    }

    #[test]
    fn repeated_record_does_not_duplicate() {
        let base = with_sessions(vec![session("a", Auth::None)]);
        let mut mine = base.clone();
        mine.sessions[0].host = "x".into();
        record(&base, &mut mine, "w", 1);
        record(&base, &mut mine, "w", 2);
        assert_eq!(mine.changes.len(), 1);
    }

    #[test]
    fn cap_drops_oldest() {
        let base = VaultData { changes: (0..2004).map(change).collect(), ..VaultData::default() };
        let mut mine = base.clone();
        mine.folders.push(folder("new"));
        record(&base, &mut mine, "w", 5000);
        assert_eq!(mine.changes.len(), MAX_CHANGES);
        assert_eq!(mine.changes[0].at_ms, 5);
        assert_eq!(mine.changes.last().unwrap().at_ms, 5000);
        let u = union(&base.changes, &[]);
        assert_eq!(u.len(), MAX_CHANGES);
        assert_eq!(u[0].at_ms, 4);
    }

    #[test]
    fn union_is_idempotent_and_ordered() {
        let a: Vec<Change> = [3, 1, 5].into_iter().map(change).collect();
        let mut b: Vec<Change> = [2, 4, 4].into_iter().map(change).collect();
        b.push(a[0].clone());
        let ab = union(&a, &b);
        assert_eq!(ab, union(&b, &a));
        assert_eq!(union(&ab, &ab), ab);
        assert_eq!(union(&a, &a).len(), 3);
        let times: Vec<i64> = ab.iter().map(|c| c.at_ms).collect();
        assert_eq!(times, [1, 2, 3, 4, 4, 5]);
    }
}
