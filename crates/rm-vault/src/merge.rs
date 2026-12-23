//! Three-way merge of two vault states per record (shared vault on a network drive).
//!
//! `base` is what RAK last read or wrote, `mine` is base plus the local change and
//! `theirs` is the file now on the share. Each record (same key) is decided on its own;
//! records that both sides changed differently are reported as conflicts and resolved
//! by the caller through [`Picks`].

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::audit::AuditPolicy;
use crate::model::{Auth, Credential, Folder, KnownHost, Session, TrustKind, Uuid, VaultData};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecordKind {
    Folder,
    Session,
    Credential,
    KnownHost,
    /// The retention of the audit log (one record, key `"policy"`).
    AuditPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Mine,
    Theirs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeKind {
    Modified,
    Deleted,
}

/// A record that both sides changed in different ways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    pub kind: RecordKind,
    /// `id` as string; for known hosts `"{host_lowercase}:{port}:{SshHostKey|RdpCert}"`.
    pub key: String,
    /// Display name (known hosts: `host:port`).
    pub name: String,
    pub mine: ChangeKind,
    pub theirs: ChangeKind,
    /// Who wrote the other side's version (`None` if deleted there or unknown).
    pub theirs_by: Option<String>,
}

/// The user's decision per conflicting record.
pub type Picks = HashMap<(RecordKind, String), Side>;

pub struct Merged {
    pub data: VaultData,
    /// Deleted records that were brought back because something still refers to them, and
    /// folders moved back to their place in `theirs` because the merge made a loop.
    pub restored: Vec<(RecordKind, String)>,
}

pub(crate) trait Record: Clone + PartialEq {
    const KIND: RecordKind;
    fn key(&self) -> String;
    fn name(&self) -> String;
    fn modified_by(&self) -> Option<String>;
    fn set_modified_by(&mut self, who: &str);
    /// A copy without the fields that do not count as a change.
    fn normalized(&self) -> Self;
}

impl Record for Folder {
    const KIND: RecordKind = RecordKind::Folder;
    fn key(&self) -> String {
        self.id.to_string()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn modified_by(&self) -> Option<String> {
        self.modified_by.clone()
    }
    fn set_modified_by(&mut self, who: &str) {
        self.modified_by = Some(who.to_string());
    }
    fn normalized(&self) -> Self {
        Folder { modified_ms: 0, modified_by: None, ..self.clone() }
    }
}

impl Record for Session {
    const KIND: RecordKind = RecordKind::Session;
    fn key(&self) -> String {
        self.id.to_string()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn modified_by(&self) -> Option<String> {
        self.modified_by.clone()
    }
    fn set_modified_by(&mut self, who: &str) {
        self.modified_by = Some(who.to_string());
    }
    fn normalized(&self) -> Self {
        Session { modified_ms: 0, modified_by: None, ..self.clone() }
    }
}

impl Record for Credential {
    const KIND: RecordKind = RecordKind::Credential;
    fn key(&self) -> String {
        self.id.to_string()
    }
    fn name(&self) -> String {
        self.name.clone()
    }
    fn modified_by(&self) -> Option<String> {
        self.modified_by.clone()
    }
    fn set_modified_by(&mut self, who: &str) {
        self.modified_by = Some(who.to_string());
    }
    fn normalized(&self) -> Self {
        Credential { modified_ms: 0, modified_by: None, ..self.clone() }
    }
}

impl Record for KnownHost {
    const KIND: RecordKind = RecordKind::KnownHost;
    fn key(&self) -> String {
        let kind = match self.kind {
            TrustKind::SshHostKey => "SshHostKey",
            TrustKind::RdpCert => "RdpCert",
        };
        format!("{}:{}:{kind}", self.host.to_lowercase(), self.port)
    }
    fn name(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    fn modified_by(&self) -> Option<String> {
        self.modified_by.clone()
    }
    fn set_modified_by(&mut self, who: &str) {
        self.modified_by = Some(who.to_string());
    }
    fn normalized(&self) -> Self {
        KnownHost { id: Uuid::nil(), host: self.host.to_lowercase(), added_ms: 0, modified_by: None, ..self.clone() }
    }
}

/// The audit retention is one vault-wide record: changed differently on two PCs, it is a
/// conflict like any other record.
impl Record for AuditPolicy {
    const KIND: RecordKind = RecordKind::AuditPolicy;
    fn key(&self) -> String {
        "policy".into()
    }
    fn name(&self) -> String {
        "policy".into()
    }
    fn modified_by(&self) -> Option<String> {
        self.modified_by.clone()
    }
    fn set_modified_by(&mut self, who: &str) {
        self.modified_by = Some(who.to_string());
    }
    fn normalized(&self) -> Self {
        AuditPolicy { modified_ms: 0, modified_by: None, ..self.clone() }
    }
}

pub(crate) fn index<T: Record>(list: &[T]) -> HashMap<String, &T> {
    let mut map = HashMap::new();
    for r in list {
        map.entry(r.key()).or_insert(r);
    }
    map
}

pub(crate) fn same<T: Record>(a: Option<&T>, b: Option<&T>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.normalized() == y.normalized(),
        _ => false,
    }
}

fn change_kind<T>(r: Option<&T>) -> ChangeKind {
    if r.is_some() {
        ChangeKind::Modified
    } else {
        ChangeKind::Deleted
    }
}

/// Merge one kind of record. Order: theirs first, then my new records.
fn merge_kind<T: Record>(base: &[T], mine: &[T], theirs: &[T], picks: &Picks, conflicts: &mut Vec<MergeConflict>) -> Vec<T> {
    let (b_map, m_map, t_map) = (index(base), index(mine), index(theirs));
    let mut keys: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for r in theirs.iter().chain(mine) {
        let k = r.key();
        if seen.insert(k.clone()) {
            keys.push(k);
        }
    }

    let mut out = Vec::new();
    for key in keys {
        let (b, m, t) = (b_map.get(&key).copied(), m_map.get(&key).copied(), t_map.get(&key).copied());
        let chosen = if same(m, b) {
            t
        } else if same(t, b) {
            m
        } else if same(m, t) {
            t
        } else {
            match picks.get(&(T::KIND, key.clone())) {
                Some(Side::Mine) => m,
                Some(Side::Theirs) => t,
                None => {
                    conflicts.push(MergeConflict {
                        kind: T::KIND,
                        key: key.clone(),
                        name: m.or(t).or(b).map(|r| r.name()).unwrap_or_default(),
                        mine: change_kind(m),
                        theirs: change_kind(t),
                        theirs_by: t.and_then(|r| r.modified_by()),
                    });
                    None
                }
            }
        };
        if let Some(r) = chosen {
            out.push(r.clone());
        }
    }
    out
}

/// Bring back deleted folders and credentials that a session or folder still refers to.
fn restore_references(data: &mut VaultData, sources: [&VaultData; 3], restored: &mut Vec<(RecordKind, String)>) {
    loop {
        let folders: HashSet<Uuid> = data.folders.iter().map(|f| f.id).collect();
        let creds: HashSet<Uuid> = data.credentials.iter().map(|c| c.id).collect();
        let mut missing_folders: Vec<Uuid> = data
            .sessions
            .iter()
            .filter_map(|s| s.folder)
            .chain(data.folders.iter().filter_map(|f| f.parent))
            .filter(|id| !folders.contains(id))
            .collect();
        missing_folders.dedup();
        let missing_creds: Vec<Uuid> = data
            .sessions
            .iter()
            .filter_map(|s| match s.auth {
                Auth::Credential { id } if !creds.contains(&id) => Some(id),
                _ => None,
            })
            .collect();

        let mut progress = false;
        for id in missing_folders {
            if data.folders.iter().any(|f| f.id == id) {
                continue;
            }
            if let Some(f) = sources.iter().find_map(|v| v.folders.iter().find(|f| f.id == id)) {
                data.folders.push(f.clone());
                restored.push((RecordKind::Folder, id.to_string()));
                progress = true;
            }
        }
        for id in missing_creds {
            if data.credentials.iter().any(|c| c.id == id) {
                continue;
            }
            if let Some(c) = sources.iter().find_map(|v| v.credentials.iter().find(|c| c.id == id)) {
                data.credentials.push(c.clone());
                restored.push((RecordKind::Credential, id.to_string()));
                progress = true;
            }
        }
        if !progress {
            return;
        }
    }
}

/// The folders of one loop in the parent chains (`a` under `b`, `b` under `a`), if any.
/// A parent that does not exist ends a chain like the top level.
fn find_cycle(folders: &[Folder]) -> Option<Vec<Uuid>> {
    let parent: HashMap<Uuid, Option<Uuid>> = folders.iter().map(|f| (f.id, f.parent)).collect();
    // Folders whose chain is known to end.
    let mut ends: HashSet<Uuid> = HashSet::new();
    for f in folders {
        let mut path: Vec<Uuid> = Vec::new();
        let mut cur = Some(f.id);
        while let Some(c) = cur {
            if ends.contains(&c) {
                break;
            }
            if let Some(start) = path.iter().position(|x| *x == c) {
                return Some(path.split_off(start));
            }
            path.push(c);
            cur = parent.get(&c).copied().flatten();
        }
        ends.extend(path);
    }
    None
}

/// Crossing moves (I moved A under B, a colleague B under A) merge into a loop, and the
/// folders on it would hang below nothing. Every folder on a loop whose parent is not the
/// one in `theirs` gets that one back (`theirs` is a saved state without loops; a folder
/// it does not have goes to the top level), until no loop is left. Moved folders are
/// reported in `restored`. Returns whether anything moved.
fn break_cycles(folders: &mut [Folder], theirs: &[Folder], restored: &mut Vec<(RecordKind, String)>) -> bool {
    let mut moved = false;
    while let Some(cycle) = find_cycle(folders) {
        let mut fixed = false;
        for id in &cycle {
            let target = theirs.iter().find(|t| t.id == *id).and_then(|t| t.parent);
            if let Some(f) = folders.iter_mut().find(|f| f.id == *id).filter(|f| f.parent != target) {
                f.parent = target;
                fixed = true;
                report(restored, RecordKind::Folder, *id);
            }
        }
        if !fixed {
            // The loop is in `theirs` itself (a damaged file): its first folder goes up.
            if let Some(f) = folders.iter_mut().find(|f| f.id == cycle[0]) {
                f.parent = None;
                report(restored, RecordKind::Folder, cycle[0]);
            }
        }
        moved = true;
    }
    moved
}

fn report(restored: &mut Vec<(RecordKind, String)>, kind: RecordKind, id: Uuid) {
    let entry = (kind, id.to_string());
    if !restored.contains(&entry) {
        restored.push(entry);
    }
}

fn stamp_kind<T: Record>(base: &[T], mine: &mut [T], who: &str) {
    let base = index(base);
    for r in mine {
        if !same(base.get(&r.key()).copied(), Some(&*r)) {
            r.set_modified_by(who);
        }
    }
}

/// Set `modified_by = who` on every record of `mine` that is new or changed compared to
/// `base`, in the sense of [`merge`] (`modified_*` fields do not count).
pub(crate) fn stamp_changes(base: &VaultData, mine: &mut VaultData, who: &str) {
    stamp_kind(&base.folders, &mut mine.folders, who);
    stamp_kind(&base.sessions, &mut mine.sessions, who);
    stamp_kind(&base.credentials, &mut mine.credentials, who);
    stamp_kind(&base.known_hosts, &mut mine.known_hosts, who);
    stamp_kind(base.audit_policy.as_slice(), mine.audit_policy.as_mut_slice(), who);
}

/// Merge `mine` and `theirs` against their common `base`, record by record.
///
/// `Err` lists the records both sides changed differently; call again with `picks` for
/// them. Deleted records that something still refers to are restored (`restored`).
pub fn merge(base: &VaultData, mine: &VaultData, theirs: &VaultData, picks: &Picks) -> Result<Merged, Vec<MergeConflict>> {
    let mut conflicts = Vec::new();
    let folders = merge_kind(&base.folders, &mine.folders, &theirs.folders, picks, &mut conflicts);
    let sessions = merge_kind(&base.sessions, &mine.sessions, &theirs.sessions, picks, &mut conflicts);
    let credentials = merge_kind(&base.credentials, &mine.credentials, &theirs.credentials, picks, &mut conflicts);
    let known_hosts = merge_kind(&base.known_hosts, &mine.known_hosts, &theirs.known_hosts, picks, &mut conflicts);
    let [b, m, t] = [base, mine, theirs].map(|d| d.audit_policy.as_slice());
    let audit_policy = merge_kind(b, m, t, picks, &mut conflicts).into_iter().next();
    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    let mut data = VaultData {
        schema: base.schema.max(mine.schema).max(theirs.schema),
        folders,
        sessions,
        known_hosts,
        credentials,
        vault_id: theirs.vault_id.or(mine.vault_id),
        // The file's, like its log; a save puts its own writer and entries on top. With the one
        // from before, a merge of no own change would still look like a change to save.
        last_writer: theirs.last_writer.clone(),
        audit: theirs.audit.clone(),
        audit_policy,
    };
    let mut restored = Vec::new();
    // A folder moved back to its place in `theirs` may need a parent restored, and a
    // restored folder may close a loop.
    loop {
        restore_references(&mut data, [mine, theirs, base], &mut restored);
        if !break_cycles(&mut data.folders, &theirs.folders, &mut restored) {
            break;
        }
    }
    Ok(Merged { data, restored })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, SessionOptions};
    use crate::Secret;

    fn folder(name: &str) -> Folder {
        Folder { id: Uuid::new_v4(), parent: None, name: name.into(), modified_ms: 1, modified_by: None, icon: None, color: None }
    }

    fn session(name: &str) -> Session {
        Session {
            id: Uuid::new_v4(),
            folder: None,
            name: name.into(),
            protocol: Protocol::Ssh,
            host: "h".into(),
            port: 22,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        }
    }

    fn cred(name: &str) -> Credential {
        Credential {
            id: Uuid::new_v4(),
            name: name.into(),
            username: "u".into(),
            password: Secret::new("pw".into()),
            notes: String::new(),
            modified_ms: 1,
            modified_by: None,
        }
    }

    fn host(h: &str, fp: &str) -> KnownHost {
        KnownHost {
            id: Uuid::new_v4(),
            host: h.into(),
            port: 22,
            kind: TrustKind::SshHostKey,
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: fp.into(),
            added_ms: 1,
            modified_by: None,
        }
    }

    fn vault_with(s: &[Session]) -> VaultData {
        VaultData { sessions: s.to_vec(), ..VaultData::default() }
    }

    fn no_picks() -> Picks {
        Picks::new()
    }

    #[test]
    fn only_mine_changed_takes_mine() {
        let base = vault_with(&[session("a")]);
        let mut mine = base.clone();
        mine.sessions[0].name = "mine".into();
        let m = merge(&base, &mine, &base, &no_picks()).unwrap();
        assert_eq!(m.data.sessions[0].name, "mine");
        assert!(m.restored.is_empty());
    }

    #[test]
    fn only_theirs_changed_takes_theirs() {
        let base = vault_with(&[session("a")]);
        let mut theirs = base.clone();
        theirs.sessions[0].name = "theirs".into();
        let m = merge(&base, &base, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.sessions[0].name, "theirs");
    }

    #[test]
    fn both_same_change_is_no_conflict() {
        let base = vault_with(&[session("a")]);
        let mut mine = base.clone();
        mine.sessions[0].name = "x".into();
        let mut theirs = base.clone();
        theirs.sessions[0].name = "x".into();
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.sessions.len(), 1);
        assert_eq!(m.data.sessions[0].name, "x");
    }

    #[test]
    fn both_changed_differently_is_a_conflict() {
        let base = vault_with(&[session("a")]);
        let mut mine = base.clone();
        mine.sessions[0].name = "mine".into();
        let mut theirs = base.clone();
        theirs.sessions[0].name = "theirs".into();
        theirs.sessions[0].modified_by = Some("anna@pc1".into());
        let c = merge(&base, &mine, &theirs, &no_picks()).err().unwrap();
        assert_eq!(
            c,
            vec![MergeConflict {
                kind: RecordKind::Session,
                key: base.sessions[0].id.to_string(),
                name: "mine".into(),
                mine: ChangeKind::Modified,
                theirs: ChangeKind::Modified,
                theirs_by: Some("anna@pc1".into()),
            }]
        );
    }

    #[test]
    fn mine_changed_theirs_deleted_is_a_conflict() {
        let base = vault_with(&[session("a")]);
        let mut mine = base.clone();
        mine.sessions[0].name = "mine".into();
        let theirs = vault_with(&[]);
        let c = merge(&base, &mine, &theirs, &no_picks()).err().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].mine, c[0].theirs), (ChangeKind::Modified, ChangeKind::Deleted));
        assert_eq!(c[0].theirs_by, None);
    }

    #[test]
    fn mine_deleted_theirs_changed_is_a_conflict() {
        let base = vault_with(&[session("a")]);
        let mine = vault_with(&[]);
        let mut theirs = base.clone();
        theirs.sessions[0].name = "theirs".into();
        let c = merge(&base, &mine, &theirs, &no_picks()).err().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].mine, c[0].theirs), (ChangeKind::Deleted, ChangeKind::Modified));
        assert_eq!(c[0].name, "theirs");
    }

    #[test]
    fn both_added_keeps_both() {
        let base = vault_with(&[]);
        let mine = vault_with(&[session("m")]);
        let theirs = vault_with(&[session("t")]);
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        let names: Vec<_> = m.data.sessions.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["t", "m"], "theirs order first, my new entries behind");
    }

    #[test]
    fn pick_mine_and_pick_theirs_resolve() {
        let base = vault_with(&[session("a")]);
        let id = base.sessions[0].id;
        let mut mine = base.clone();
        mine.sessions[0].name = "mine".into();
        let mut theirs = base.clone();
        theirs.sessions[0].name = "theirs".into();
        let key = (RecordKind::Session, id.to_string());

        let p = Picks::from([(key.clone(), Side::Mine)]);
        assert_eq!(merge(&base, &mine, &theirs, &p).unwrap().data.sessions[0].name, "mine");
        let p = Picks::from([(key.clone(), Side::Theirs)]);
        assert_eq!(merge(&base, &mine, &theirs, &p).unwrap().data.sessions[0].name, "theirs");

        // Mine changed, theirs deleted: picking the deletion drops the record.
        let gone = vault_with(&[]);
        let p = Picks::from([(key.clone(), Side::Theirs)]);
        assert!(merge(&base, &mine, &gone, &p).unwrap().data.sessions.is_empty());
        let p = Picks::from([(key, Side::Mine)]);
        assert_eq!(merge(&base, &mine, &gone, &p).unwrap().data.sessions[0].name, "mine");
    }

    #[test]
    fn deleted_credential_still_used_is_restored() {
        let c = cred("C");
        let mut base = vault_with(&[session("s")]);
        base.credentials.push(c.clone());
        let mut mine = base.clone();
        mine.sessions[0].auth = Auth::Credential { id: c.id };
        let mut theirs = base.clone();
        theirs.credentials.clear();
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.credentials.len(), 1);
        assert_eq!(m.data.credentials[0].id, c.id);
        assert_eq!(m.restored, vec![(RecordKind::Credential, c.id.to_string())]);
    }

    #[test]
    fn deleted_folder_with_new_session_is_restored() {
        let f = folder("F");
        let mut base = vault_with(&[]);
        base.folders.push(f.clone());
        let mut mine = base.clone();
        let mut s = session("new");
        s.folder = Some(f.id);
        mine.sessions.push(s);
        let mut theirs = base.clone();
        theirs.folders.clear();
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.folders.len(), 1);
        assert_eq!(m.restored, vec![(RecordKind::Folder, f.id.to_string())]);
    }

    /// Whether some folder's parent chain comes back to itself.
    fn has_cycle(folders: &[Folder]) -> bool {
        folders.iter().any(|f| {
            let mut seen = HashSet::new();
            let mut cur = Some(f.id);
            while let Some(c) = cur {
                if !seen.insert(c) {
                    return true;
                }
                cur = folders.iter().find(|x| x.id == c).and_then(|x| x.parent);
            }
            false
        })
    }

    #[test]
    fn crossing_reparent_does_not_create_a_cycle() {
        let (f1, f2) = (folder("F1"), folder("F2"));
        let base = VaultData { folders: vec![f1.clone(), f2.clone()], ..VaultData::default() };
        let mut mine = base.clone();
        mine.folders[0].parent = Some(f2.id); // I move F1 under F2 ...
        let mut theirs = base.clone();
        theirs.folders[1].parent = Some(f1.id); // ... a colleague F2 under F1
        let mut s = session("in F1");
        s.folder = Some(f1.id);
        mine.sessions.push(s);

        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert!(!has_cycle(&m.data.folders), "{:?}", m.data.folders);
        let parent = |id: Uuid| m.data.folders.iter().find(|f| f.id == id).unwrap().parent;
        assert_eq!(parent(f2.id), Some(f1.id), "F2 keeps theirs' parent");
        assert_eq!(parent(f1.id), None, "F1 goes back to where theirs has it");
        assert_eq!(m.restored, vec![(RecordKind::Folder, f1.id.to_string())], "reported");
        assert_eq!(m.data.folders.len(), 2);
    }

    #[test]
    fn same_known_host_added_twice_stays_one() {
        let base = vault_with(&[]);
        let mut mine = base.clone();
        mine.known_hosts.push(host("Srv", "fp1"));
        let mut theirs = base.clone();
        theirs.known_hosts.push(host("srv", "fp1"));
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.known_hosts.len(), 1);
    }

    #[test]
    fn same_known_host_with_other_fingerprint_is_a_conflict() {
        let base = vault_with(&[]);
        let mut mine = base.clone();
        mine.known_hosts.push(host("srv", "fp1"));
        let mut theirs = base.clone();
        theirs.known_hosts.push(host("srv", "fp2"));
        let c = merge(&base, &mine, &theirs, &no_picks()).err().unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].kind, RecordKind::KnownHost);
        assert_eq!(c[0].key, "srv:22:SshHostKey");
        assert_eq!(c[0].name, "srv:22");
    }

    #[test]
    fn modified_stamps_are_not_a_change() {
        let base = vault_with(&[session("a")]);
        let mut mine = base.clone();
        mine.sessions[0].modified_ms = 99;
        mine.sessions[0].modified_by = Some("me@pc".into());
        let mut theirs = base.clone();
        theirs.sessions[0].name = "theirs".into();
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.sessions[0].name, "theirs");

        let mut theirs2 = base.clone();
        theirs2.sessions[0].modified_ms = 5;
        assert!(merge(&base, &mine, &theirs2, &no_picks()).is_ok());
    }

    #[test]
    fn other_fields_schema_max_vault_id_theirs() {
        let mut base = vault_with(&[]);
        base.schema = 2;
        let mut mine = base.clone();
        mine.schema = 3;
        let mut theirs = base.clone();
        theirs.vault_id = Some(Uuid::new_v4());
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.schema, 3);
        assert_eq!(m.data.vault_id, theirs.vault_id);
    }

    #[test]
    fn audit_is_theirs_and_policy_merges_as_a_record() {
        use crate::audit::{chain, AuditAction, AuditKind, PendingEntry};
        let ev = || PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: None,
            name: "x".into(),
            fields: vec![],
            note: None,
        };
        let base = vault_with(&[]);
        let mut mine = base.clone();
        chain(&mut mine.audit, vec![ev()], "me", 1);
        let mut theirs = base.clone();
        chain(&mut theirs.audit, vec![ev(), ev()], "them", 2);
        let m = merge(&base, &mine, &theirs, &no_picks()).unwrap();
        assert_eq!(m.data.audit, theirs.audit, "the file's log, never mine");

        let pol = |days| Some(AuditPolicy { max_age_days: days, ..AuditPolicy::default() });
        mine.audit_policy = pol(100);
        assert_eq!(merge(&base, &mine, &theirs, &no_picks()).unwrap().data.audit_policy, pol(100));
        theirs.audit_policy = pol(200);
        let c = merge(&base, &mine, &theirs, &no_picks()).err().unwrap();
        assert_eq!((c[0].kind, c[0].key.as_str(), c[0].mine), (RecordKind::AuditPolicy, "policy", ChangeKind::Modified));
        let p = Picks::from([((RecordKind::AuditPolicy, "policy".to_string()), Side::Theirs)]);
        assert_eq!(merge(&base, &mine, &theirs, &p).unwrap().data.audit_policy, pol(200));
        mine.audit_policy = None;
        let base2 = VaultData { audit_policy: pol(200), ..base.clone() };
        theirs.audit_policy = pol(200);
        assert_eq!(merge(&base2, &mine, &theirs, &no_picks()).unwrap().data.audit_policy, None, "back to the defaults");
    }
}
