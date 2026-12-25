//! Import of the session list from XML (plan 13, spec 10.5 and 10.6): [`plan`] computes the
//! whole new vault state in memory from the file, with a preview of what changes. Nothing is
//! applied here; [`crate::service::VaultService::sessions_import_apply`] replaces the state and
//! saves it like any change. An import never confirms a target (M5): that stays the user's
//! answer on connect.
//!
//! Matching (spec 10.5): a folder or session with an `id` the vault has is exactly that
//! record, wherever the file puts it and whatever it calls it. Without an id (or with one the
//! vault does not know) a folder or session is the one of that name in the folder the file
//! puts it in, if there is exactly one not matched otherwise; else it is new.

use std::collections::{HashMap, HashSet};

use rm_vault::model::{FOLDER_COLORS, FOLDER_ICONS};
use rm_vault::{Auth, Folder, Protocol, Session, SessionOptions, Uuid, VaultData};

use crate::dto::{ImportChangeDto, ImportMode, ImportNoteDto, ImportPreviewDto};
use crate::sessions_xml::{self, ImportDoc, XAuth, XFolder, XSession};

/// What applying an import does that the core asks about natively first (project rule:
/// steps that delete or weaken): the records it deletes and the sessions that lose a stored
/// password or key (names, in file order).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmation {
    pub deleted: Vec<String>,
    pub secrets_removed: Vec<String>,
}

impl Confirmation {
    pub fn is_empty(&self) -> bool {
        self.deleted.is_empty() && self.secrets_removed.is_empty()
    }
}

/// The outcome of planning an import.
pub struct Plan {
    /// The new state, `None` when the preview has errors (nothing may be applied).
    pub data: Option<VaultData>,
    /// Counts, changes, warnings and errors; `token` empty.
    pub preview: ImportPreviewDto,
    /// Existing sessions whose target (host, port, protocol) the import changes.
    pub retargeted: Vec<Uuid>,
    /// Every record the import creates, changes or deletes: only their audit entries carry
    /// the note "import".
    pub touched: HashSet<Uuid>,
}

impl Plan {
    /// What the native question before applying names (empty: no question).
    pub fn confirmation(&self) -> Confirmation {
        let secret = |n: &&ImportNoteDto| n.key == "import.warning.password_removed" || n.key == "import.warning.key_removed";
        Confirmation {
            deleted: self.preview.deleted.clone(),
            secrets_removed: self.preview.warnings.iter().filter(secret).map(|n| n.detail.clone()).collect(),
        }
    }
}

/// Plans importing the file `bytes` into `current`. `scope`: the folder a folder export was
/// made of (the file must hold exactly that folder, and `sync` deletes only below it);
/// `None` = the whole tree. `now` stamps what changes.
pub fn plan(current: &VaultData, bytes: &[u8], mode: ImportMode, scope: Option<Uuid>, now: i64) -> Plan {
    let doc = match sessions_xml::parse(bytes) {
        Ok(doc) => doc,
        Err(errors) => {
            let errors = errors.into_iter().map(|e| ImportNoteDto { line: e.line, key: e.message_key, detail: e.detail }).collect();
            let preview = ImportPreviewDto { errors, ..ImportPreviewDto::default() };
            return Plan { data: None, preview, retargeted: Vec::new(), touched: HashSet::new() };
        }
    };
    let mut p = Planner::new(current, now);
    p.run(&doc, mode, scope);
    // In file order (the walk takes the top-level sessions first).
    p.preview.errors.sort_by_key(|n| n.line);
    p.preview.warnings.sort_by_key(|n| n.line);
    p.preview.changes.sort_by_key(|n| n.line);
    let data = p.preview.errors.is_empty().then_some(p.new);
    Plan { data, preview: p.preview, retargeted: p.retargeted, touched: p.touched }
}

struct Planner<'a> {
    cur: &'a VaultData,
    /// The state being built: a copy of `cur`, changed as the file says.
    new: VaultData,
    now: i64,
    preview: ImportPreviewDto,
    retargeted: Vec<Uuid>,
    touched: HashSet<Uuid>,
    cur_folders: HashMap<Uuid, usize>,
    cur_sessions: HashMap<Uuid, usize>,
    new_folders: HashMap<Uuid, usize>,
    new_sessions: HashMap<Uuid, usize>,
    /// Vault records the file names: by id (all known before the walk), or by path and name.
    claimed_folders: HashSet<Uuid>,
    claimed_sessions: HashSet<Uuid>,
    /// The vault folders above the scope folder: none of them may move below it.
    above_scope: HashSet<Uuid>,
    /// Vault folders and sessions by place and name, for matching without an id.
    folders_at: Places,
    sessions_at: Places,
}

fn index<T>(items: &[T], id: impl Fn(&T) -> Uuid) -> HashMap<Uuid, usize> {
    items.iter().enumerate().map(|(i, x)| (id(x), i)).collect()
}

/// Records by the folder the tree shows them in and their name.
type Places = HashMap<(Option<Uuid>, String), Vec<Uuid>>;

fn places<'x>(items: impl Iterator<Item = (Option<Uuid>, &'x str, Uuid)>, folders: &HashMap<Uuid, usize>) -> Places {
    let mut out = Places::new();
    for (parent, name, id) in items {
        // A parent that does not exist shows the record at the top level.
        let shown = parent.filter(|p| folders.contains_key(p));
        out.entry((shown, name.to_string())).or_default().push(id);
    }
    out
}

/// The one record of `ids` not claimed yet, if there is exactly one.
fn only_one(ids: Option<&Vec<Uuid>>, claimed: &HashSet<Uuid>) -> Option<Uuid> {
    let mut free = ids.into_iter().flatten().filter(|id| !claimed.contains(id));
    match (free.next(), free.next()) {
        (Some(id), None) => Some(*id),
        _ => None,
    }
}

/// An icon or colour key from the file: absent, a known key, or the one the folder already
/// has (from a later version, passed through unchanged).
fn key_allowed(new: Option<&str>, known: &[&str], stored: Option<&str>) -> bool {
    new.is_none_or(|k| known.contains(&k) || stored == Some(k))
}

impl<'a> Planner<'a> {
    fn new(cur: &'a VaultData, now: i64) -> Self {
        let cur_folders = index(&cur.folders, |f| f.id);
        let cur_sessions = index(&cur.sessions, |s| s.id);
        let folders_at = places(cur.folders.iter().map(|f| (f.parent, f.name.as_str(), f.id)), &cur_folders);
        let sessions_at = places(cur.sessions.iter().map(|s| (s.folder, s.name.as_str(), s.id)), &cur_folders);
        Planner {
            folders_at,
            sessions_at,
            cur,
            new: cur.clone(),
            now,
            preview: ImportPreviewDto::default(),
            retargeted: Vec::new(),
            touched: HashSet::new(),
            new_folders: cur_folders.clone(),
            new_sessions: cur_sessions.clone(),
            cur_folders,
            cur_sessions,
            claimed_folders: HashSet::new(),
            claimed_sessions: HashSet::new(),
            above_scope: HashSet::new(),
        }
    }

    fn error(&mut self, line: u32, key: &str, detail: impl Into<String>) {
        self.preview.errors.push(ImportNoteDto { line, key: format!("import.error.{key}"), detail: detail.into() });
    }

    fn warn(&mut self, line: u32, key: &str, detail: impl Into<String>) {
        self.preview.warnings.push(ImportNoteDto { line, key: format!("import.warning.{key}"), detail: detail.into() });
    }

    fn cur_folder(&self, id: Uuid) -> Option<&'a Folder> {
        let cur = self.cur;
        self.cur_folders.get(&id).map(|&i| &cur.folders[i])
    }

    fn cur_session(&self, id: Uuid) -> Option<&'a Session> {
        let cur = self.cur;
        self.cur_sessions.get(&id).map(|&i| &cur.sessions[i])
    }

    /// Where the tree shows a record whose parent folder is `p`: a folder that does not exist
    /// counts as the top level, as in the export.
    fn shown_in(&self, p: Option<Uuid>) -> Option<Uuid> {
        p.filter(|p| self.cur_folders.contains_key(p))
    }

    /// The parent to store: the old value while it shows the record where the file wants it
    /// (a dangling parent stays as it was), else `want`.
    fn placed(&self, old: Option<Option<Uuid>>, want: Option<Uuid>) -> Option<Uuid> {
        match old {
            Some(o) if self.shown_in(o) == want => o,
            _ => want,
        }
    }

    /// The vault folders below `root` (not `root` itself); a loop in damaged data ends.
    fn below(&self, root: Uuid) -> HashSet<Uuid> {
        let mut out = HashSet::new();
        let mut todo = vec![root];
        while let Some(p) = todo.pop() {
            for f in self.cur.folders.iter().filter(|f| f.parent == Some(p)) {
                if f.id != root && out.insert(f.id) {
                    todo.push(f.id);
                }
            }
        }
        out
    }

    fn run(&mut self, doc: &ImportDoc, mode: ImportMode, scope: Option<Uuid>) {
        let Some((root, top)) = doc.folders.split_first() else { return };
        self.claim_ids(doc);
        match scope {
            None => {
                for s in &root.sessions {
                    self.session(s, None);
                }
                for f in top {
                    self.folder(f, None, false);
                }
            }
            Some(s) => {
                // A folder export: exactly the scope folder at the top.
                let [only] = top else { return self.error(root.line, "scope", String::new()) };
                if !root.sessions.is_empty() || only.id != Some(s) {
                    return self.error(root.line, "scope", String::new());
                }
                let mut up = self.cur_folder(s).and_then(|f| f.parent);
                while let Some(p) = up.filter(|p| *p != s && self.above_scope.insert(*p)) {
                    up = self.cur_folder(p).and_then(|f| f.parent);
                }
                let parent = self.cur_folder(s).and_then(|f| self.shown_in(f.parent));
                self.folder(only, parent, true);
            }
        }
        if mode == ImportMode::Sync && self.preview.errors.is_empty() {
            self.delete_missing(scope);
        }
    }

    /// Every id in the file that the vault has: those records are taken before any match by
    /// path and name.
    fn claim_ids(&mut self, doc: &ImportDoc) {
        let mut todo: Vec<&XFolder> = doc.folders.iter().collect();
        while let Some(f) = todo.pop() {
            if let Some(id) = f.id.filter(|id| self.cur_folders.contains_key(id)) {
                self.claimed_folders.insert(id);
            }
            for s in &f.sessions {
                if let Some(id) = s.id.filter(|id| self.cur_sessions.contains_key(id)) {
                    self.claimed_sessions.insert(id);
                }
            }
            todo.extend(f.children.iter());
        }
    }

    /// The vault folder `xf` stands for below `parent`, if any.
    fn match_folder(&mut self, xf: &XFolder, parent: Option<Uuid>) -> Option<Uuid> {
        if let Some(id) = xf.id.filter(|id| self.cur_folders.contains_key(id)) {
            return Some(id);
        }
        let found = only_one(self.folders_at.get(&(parent, xf.name.clone())), &self.claimed_folders);
        if let Some(id) = found {
            self.claimed_folders.insert(id);
        }
        found
    }

    /// The folder `xf` below `parent` (`scope_root`: it is the scope folder, which stays where
    /// it is), then what it holds.
    fn folder(&mut self, xf: &XFolder, parent: Option<Uuid>, scope_root: bool) {
        let matched = self.match_folder(xf, parent);
        if matched.is_some_and(|id| self.above_scope.contains(&id)) {
            self.error(xf.line, "folder_cycle", xf.name.clone());
        }
        let old = matched.and_then(|id| self.cur_folder(id));
        let stored = |f: fn(&Folder) -> &Option<String>| old.and_then(|o| f(o).as_deref());
        if !key_allowed(xf.icon.as_deref(), &FOLDER_ICONS, stored(|f| &f.icon)) {
            self.error(xf.line, "bad_value", format!("icon=\"{}\"", xf.icon.as_deref().unwrap_or_default()));
        }
        if !key_allowed(xf.color.as_deref(), &FOLDER_COLORS, stored(|f| &f.color)) {
            self.error(xf.line, "bad_value", format!("color=\"{}\"", xf.color.as_deref().unwrap_or_default()));
        }
        let parent_now = match (scope_root, old) {
            (true, Some(o)) => o.parent,
            _ => self.placed(old.map(|o| o.parent), parent),
        };
        let id = match old {
            Some(o) => {
                let mut fields = Vec::new();
                if o.name != xf.name {
                    fields.push("name");
                }
                if o.parent != parent_now {
                    fields.push("folder");
                }
                if o.icon != xf.icon {
                    fields.push("icon");
                }
                if o.color != xf.color {
                    fields.push("color");
                }
                if fields.is_empty() {
                    self.preview.unchanged += 1;
                } else {
                    let f = Folder {
                        parent: parent_now,
                        name: xf.name.clone(),
                        icon: xf.icon.clone(),
                        color: xf.color.clone(),
                        modified_ms: self.now,
                        ..o.clone()
                    };
                    self.new.folders[self.new_folders[&o.id]] = f;
                    self.touched.insert(o.id);
                    self.changed(xf.line, format!("{}/", xf.name), &fields);
                }
                o.id
            }
            None => {
                let f = Folder {
                    id: Uuid::new_v4(),
                    parent: parent_now,
                    name: xf.name.clone(),
                    modified_ms: self.now,
                    modified_by: None,
                    icon: xf.icon.clone(),
                    color: xf.color.clone(),
                };
                let id = f.id;
                self.new_folders.insert(id, self.new.folders.len());
                self.new.folders.push(f);
                self.claimed_folders.insert(id);
                self.touched.insert(id);
                self.preview.created += 1;
                id
            }
        };
        for s in &xf.sessions {
            self.session(s, Some(id));
        }
        for c in &xf.children {
            self.folder(c, Some(id), false);
        }
    }

    fn changed(&mut self, line: u32, name: String, fields: &[&str]) {
        self.preview.changed += 1;
        self.preview.changes.push(ImportChangeDto { line, name, fields: fields.iter().map(|f| (*f).to_string()).collect() });
    }

    /// The vault session `xs` stands for in `folder`, if any.
    fn match_session(&mut self, xs: &XSession, folder: Option<Uuid>) -> Option<Uuid> {
        if let Some(id) = xs.id.filter(|id| self.cur_sessions.contains_key(id)) {
            return Some(id);
        }
        let found = only_one(self.sessions_at.get(&(folder, xs.name.clone())), &self.claimed_sessions);
        if let Some(id) = found {
            self.claimed_sessions.insert(id);
        }
        found
    }

    /// The login the file asks for: `credential` by name, `auth` as a kind (a password or
    /// key only if the session has that kind already: the file cannot carry one), neither =
    /// unchanged (`none` for a new session). `None`: an error was reported.
    fn login(&mut self, xs: &XSession, prev: Option<&Auth>) -> Option<Auth> {
        if let Some(name) = &xs.credential {
            let mut hits = self.cur.credentials.iter().filter(|c| c.name == *name);
            return match (hits.next(), hits.next()) {
                (Some(c), None) => Some(Auth::Credential { id: c.id }),
                (None, _) => {
                    self.error(xs.line, "credential_missing", name.clone());
                    None
                }
                _ => {
                    self.error(xs.line, "credential_ambiguous", name.clone());
                    None
                }
            };
        }
        match (xs.auth, prev) {
            (None, prev) => Some(prev.cloned().unwrap_or(Auth::None)),
            (Some(XAuth::None), _) => Some(Auth::None),
            (Some(XAuth::Agent), _) => Some(Auth::Agent),
            (Some(XAuth::Password), Some(a @ Auth::Password { .. })) | (Some(XAuth::Key), Some(a @ Auth::Key { .. })) => {
                Some(a.clone())
            }
            (Some(XAuth::Password | XAuth::Key), _) => {
                self.error(xs.line, "secret_not_settable", xs.name.clone());
                None
            }
        }
    }

    fn session(&mut self, xs: &XSession, folder: Option<Uuid>) {
        let old = self.match_session(xs, folder).and_then(|id| self.cur_session(id));
        let Some(auth) = self.login(xs, old.map(|o| &o.auth)) else { return };
        let key_capable = matches!(xs.protocol, Protocol::Ssh | Protocol::Sftp);
        if !key_capable && matches!(auth, Auth::Key { .. } | Auth::Agent) {
            return self.error(xs.line, "auth_protocol", xs.name.clone());
        }
        if !key_capable && old.is_some_and(|o| o.options.legacy_algorithms) {
            return self.error(xs.line, "options_protocol", xs.name.clone());
        }
        if xs.protocol == Protocol::HyperV && xs.hyperv_vm.as_deref().and_then(crate::service::connect_vm).is_none() {
            self.warn(xs.line, "hyperv_vm", xs.name.clone());
        }
        let port = xs.port.unwrap_or_else(|| xs.protocol.default_port());
        let Some(o) = old else {
            let s = Session {
                id: Uuid::new_v4(),
                folder,
                name: xs.name.clone(),
                protocol: xs.protocol,
                host: xs.host.clone(),
                port,
                username: xs.user.clone(),
                auth,
                favorite: false,
                notes: xs.notes.clone(),
                options: SessionOptions { serial: xs.serial.clone(), hyperv_vm: xs.hyperv_vm.clone(), ..SessionOptions::default() },
                modified_ms: self.now,
                modified_by: None,
            };
            self.new_sessions.insert(s.id, self.new.sessions.len());
            self.claimed_sessions.insert(s.id);
            self.touched.insert(s.id);
            self.new.sessions.push(s);
            self.preview.created += 1;
            return;
        };
        match &o.auth {
            Auth::Password { password } if !password.is_empty() && !matches!(auth, Auth::Password { .. }) => {
                self.warn(xs.line, "password_removed", xs.name.clone());
            }
            Auth::Key { private_key, .. } if !private_key.is_empty() && !matches!(auth, Auth::Key { .. }) => {
                self.warn(xs.line, "key_removed", xs.name.clone());
            }
            _ => {}
        }
        let folder = self.placed(Some(o.folder), folder);
        let same_target = o.host == xs.host && o.port == port && o.protocol == xs.protocol;
        let mut fields = Vec::new();
        for (name, differs) in [
            ("name", o.name != xs.name),
            ("folder", o.folder != folder),
            ("protocol", o.protocol != xs.protocol),
            ("host", o.host != xs.host),
            ("port", o.port != port),
            ("user", o.username != xs.user),
            ("login", o.auth != auth),
            ("notes", o.notes != xs.notes),
            ("serial", o.options.serial != xs.serial),
            ("hyperv_vm", o.options.hyperv_vm != xs.hyperv_vm),
        ] {
            if differs {
                fields.push(name);
            }
        }
        if fields.is_empty() {
            self.preview.unchanged += 1;
            return;
        }
        let mut options = SessionOptions { serial: xs.serial.clone(), hyperv_vm: xs.hyperv_vm.clone(), ..o.options.clone() };
        if !same_target {
            // A new target: the Telnet warning comes again, as after an editor save.
            options.insecure_ack = false;
            self.retargeted.push(o.id);
        }
        let s = Session {
            folder,
            name: xs.name.clone(),
            protocol: xs.protocol,
            host: xs.host.clone(),
            port,
            username: xs.user.clone(),
            auth,
            notes: xs.notes.clone(),
            options,
            modified_ms: self.now,
            ..o.clone()
        };
        self.new.sessions[self.new_sessions[&o.id]] = s;
        self.touched.insert(o.id);
        self.changed(xs.line, xs.name.clone(), &fields);
    }

    /// `sync`: the sessions in the scope the file does not name go, then the folders in the
    /// scope it does not name, once empty (never the scope folder itself).
    fn delete_missing(&mut self, scope: Option<Uuid>) {
        // The folders in the scope, and those whose sessions are (`None`: every session).
        let (folders, holders) = match scope {
            None => (self.cur.folders.iter().map(|f| f.id).collect(), None),
            Some(s) => {
                let below = self.below(s);
                let mut holders = below.clone();
                holders.insert(s);
                (below, Some(holders))
            }
        };
        let in_scope = |x: &Session| holders.as_ref().is_none_or(|h| x.folder.is_some_and(|f| h.contains(&f)));
        let gone: HashSet<Uuid> =
            self.cur.sessions.iter().filter(|s| in_scope(s) && !self.claimed_sessions.contains(&s.id)).map(|s| s.id).collect();
        let mut deleted: Vec<String> = self.cur.sessions.iter().filter(|s| gone.contains(&s.id)).map(|s| s.name.clone()).collect();
        self.new.sessions.retain(|s| !gone.contains(&s.id));
        self.touched.extend(gone.iter().copied());
        let mut candidates: HashSet<Uuid> = folders.into_iter().filter(|f| !self.claimed_folders.contains(f)).collect();
        let mut removed = HashSet::new();
        loop {
            let used: HashSet<Uuid> = self
                .new
                .sessions
                .iter()
                .filter_map(|s| s.folder)
                .chain(self.new.folders.iter().filter(|f| !removed.contains(&f.id)).filter_map(|f| f.parent))
                .collect();
            let empty: Vec<Uuid> = candidates.iter().filter(|f| !used.contains(f)).copied().collect();
            if empty.is_empty() {
                break;
            }
            for f in empty {
                candidates.remove(&f);
                removed.insert(f);
            }
        }
        deleted.extend(self.cur.folders.iter().filter(|f| removed.contains(&f.id)).map(|f| format!("{}/", f.name)));
        self.new.folders.retain(|f| !removed.contains(&f.id));
        self.touched.extend(removed.iter().copied());
        self.preview.deleted = deleted;
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests;
