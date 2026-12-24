//! The tree: sessions and folders, their editor and per-user values.

use super::*;

impl VaultService {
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

    pub(super) fn session(&self, id: &str) -> Res<&Session> {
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
            personal: PersonalSessionDto {
                favorite: favorite_of(s, personal),
                font_size: personal.and_then(|p| p.font_size),
                insecure_ack: self.insecure_acked(s),
            },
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
            && (input.protocol == Protocol::Serial || (!hostkeys::connect_host(&host).is_empty() && input.port != 0))
            && FONT_SIZE_RANGE.contains(&input.options.font_size)
            && (key_capable || !input.options.legacy_algorithms)
            && (key_capable || !matches!(input.auth.kind, AuthKind::Key | AuthKind::Agent))
            && valid_rdp_options(&input.options)
            // a recording folder must be absolute (never relative to wherever RAK runs) and on a
            // local drive: no network or device path
            && input.options.log_dir.as_deref().is_none_or(|d| d.trim().is_empty() || local_log_dir(d).is_some());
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
        let same_target =
            prev.as_ref().is_some_and(|p| clean_name(&p.host) == host && p.port == input.port && p.protocol == input.protocol);
        let shown_favorite = prev.as_ref().is_some_and(|p| favorite_of(p, self.personal_of(p)));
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
                hyperv_vm: input
                    .options
                    .hyperv_vm
                    .as_deref()
                    .map(|v| v.trim().to_lowercase())
                    .filter(|_| input.protocol == Protocol::HyperV),
                ..input.options.clone().into()
            },
            modified_ms: now_ms(),
            modified_by: None,
        };
        let sid = session.id;
        // What the user set in this form is told by what it showed when it opened: the vault may
        // hold something else by now, also without a sign of it (`form_up_to_date` goes by the
        // time of change, and `overwrite` skips it). A new session's form showed nothing.
        let base = input.shown.as_ref().map(|shown| shown_session(shown, &session)).or_else(|| prev.clone());
        let typed = Session { auth: build_auth(&input.auth, base.as_ref().map(|b| &b.auth)), ..session.clone() };
        // M5: the target the user saved in the editor is confirmed on this PC if this PC made
        // it: a new session, one whose target this edit changed, or one it left at a target this
        // PC may send to already. A colleague's target it was never asked about stays
        // unconfirmed (an edit of the notes is no answer to "send the password there?"): the
        // next connect asks. "Changed" is decided on both sides spelled the same way
        // ([`comparable`]): the editor trims, the vault holds whatever a colleague wrote.
        let mut submitted = self.binding_now(&session);
        let differs = |new: &Binding, old: &Session| !comparable(new).same_target(&comparable(&self.binding_now(old)));
        let target_set = base.as_ref().is_none_or(|b| differs(&self.binding_now(&typed), b));
        let target_kept = prev.as_ref().is_some_and(|p| !differs(&submitted, p));
        let confirm = target_set || (target_kept && prev.as_ref().is_some_and(|p| self.may_send(p)));
        // The VNC sessions tunnelling through this one that this PC may send to now stay
        // confirmed with this own change.
        let mut through = if target_set || target_kept { self.sendable(self.with_tunnelled([sid])) } else { Vec::new() };
        through.retain(|id| *id != sid);
        // The jump server of a VNC tunnel is no field of this form but part of another session:
        // unless this edit picked the tunnel (the list shows where it logs in), the one this PC
        // recorded stays the confirmed one, and the next connect asks about another one. A
        // picked one is confirmed as the list showed it: a colleague may have moved it since.
        if base.as_ref().is_some_and(|b| self.binding_now(b).tunnel == submitted.tunnel) {
            submitted.jump = self.recorded_jump(sid, submitted.tunnel);
        } else if let (Some(jump), Some(picked)) = (&mut submitted.jump, &input.picked_jump) {
            *jump = Jump {
                host: hostkeys::normalize_host(&picked.host),
                port: picked.port,
                username: picked.username.clone().filter(|u| !u.is_empty()),
            };
        }
        // The recording folder likewise: one this edit set (compared without what an input field
        // may drop) is allowed on this PC. One it left alone is not, whoever set it; an earlier
        // no to it is forgotten, so the next recording asks again. Saved over a newer state
        // (`overwrite`) by a form that does not say what it showed: that asks as well.
        let folder = own_log_dir(&session).map(str::to_string);
        let same_folder = base.as_ref().and_then(own_log_dir).map(clean_name) == folder.as_deref().map(clean_name);
        let log_dir = folder.and_then(|d| match same_folder {
            false => (input.shown.is_some() || !input.overwrite).then_some((d, Some(true))),
            true if self.log_dir_answer(sid, &d) == Some(false) => Some((d, None)),
            true => None,
        });
        let before = self.snapshot()?;
        let sessions = &mut self.vault_mut()?.data.sessions;
        match sessions.iter_mut().find(|s| s.id == session.id) {
            Some(slot) => *slot = session,
            None => sessions.push(session),
        }
        let mut expected = self.bindings_now(&through);
        expected.extend(confirm.then_some((sid, submitted)));
        let result = self.commit(before);
        if let Some(vault_id) = team {
            let favorite = (input.favorite != shown_favorite).then_some(input.favorite);
            self.keep_editor_personal(vault_id, sid, favorite);
        }
        if !same_target {
            let _ = self.keep_insecure_ack(sid, None);
        }
        // Only if it is in memory like that (saved, or waiting); a merge may have changed
        // its entry's user name meanwhile: then that asks.
        self.confirm_saved(expected);
        if let Some((dir, allowed)) = log_dir {
            self.keep_log_dir_answer(sid, &dir, allowed);
        }
        result?;
        Ok(sid.to_string())
    }

    /// The personal part of an editor save in a team vault: the favorite tick (`Some` if
    /// the user changed it). Only for a session still in memory. Not reported if it fails: the
    /// shared save stands on its own, and a retry of the form would find its own change
    /// "changed elsewhere".
    fn keep_editor_personal(&mut self, vault_id: Uuid, session: Uuid, favorite: Option<bool>) {
        let exists = self.vault.as_ref().is_some_and(|v| v.data.sessions.iter().any(|s| s.id == session));
        if exists && favorite.is_some() {
            let _ = self.set_personal(vault_id, session, |p| p.favorite = favorite);
        }
    }

    /// Remember (or, `None`, forget) on this PC where the user confirmed the "unencrypted"
    /// warning of `session`: with its confirmed target (M5), for a vault without `vault_id` too.
    pub(super) fn keep_insecure_ack(&mut self, session: Uuid, acked: Option<AckedTarget>) -> Res<()> {
        let scope = self.bound_scope.clone().ok_or_else(CommandError::locked)?;
        if self.settings.set_insecure_ack(&scope, session, acked) {
            self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        }
        Ok(())
    }

    /// Confirmations of the "unencrypted" warning from before RAK kept where they were given (up
    /// to 1.9.4): this user's own, and those in the vault file. When this PC opens the vault for
    /// the first time since, each is taken over for where the session points now, if this PC
    /// recorded the session there itself (M5, [`Self::adopt_bindings`]); else a colleague may have
    /// pointed it elsewhere, and it warns once more. Only that once: later nothing tells who
    /// wrote a confirmation into the file, and an own edit records a target nobody was warned of.
    pub(super) fn adopt_insecure_acks(&mut self) {
        let (Some(v), Some(names), Some(scope)) = (self.vault.as_ref(), self.mark_names.as_ref(), self.bound_scope.clone()) else {
            return;
        };
        let known = names.iter().any(|n| self.settings.insecure_acks_known(v.data.vault_id, n));
        let mut older = Vec::new();
        for s in v.data.sessions.iter().filter(|_| !known) {
            let own = self.settings.personal.get(&scope).and_then(|m| m.get(&s.id.to_string())?.insecure_ack);
            let now = AckedTarget::of(s);
            if own.unwrap_or(s.options.insecure_ack) && self.recorded_at(s.id, &now) {
                older.push((s.id, now));
            }
        }
        let read = &mut self.settings.insecure_acks_read;
        let before = read.len();
        read.extend(names.mark_keys(v.data.vault_id));
        if read.len() == before {
            return;
        }
        for p in self.settings.personal.get_mut(&scope).into_iter().flat_map(|m| m.values_mut()) {
            p.insecure_ack = None;
        }
        for (id, acked) in older {
            self.settings.set_insecure_ack(&scope, id, Some(acked));
        }
        let _ = self.settings.save(&self.data_dir);
    }

    pub fn session_delete(&mut self, id: &str) -> Res<()> {
        let id = self.session(id)?.id;
        let before = self.snapshot()?;
        self.vault_mut()?.data.sessions.retain(|s| s.id != id);
        self.commit(before)
    }

    /// A copy of a session. M5: the copy is confirmed on this PC as far as the original is, its
    /// recording folder too; a copy of a session it would ask about asks as well.
    pub fn session_duplicate(&mut self, id: &str) -> Res<String> {
        let original = self.session(id)?;
        let mut copy = original.clone();
        let confirmed = self.stays_confirmed(original).then(|| self.binding_now(original));
        let log_dir = own_log_dir(original).and_then(|d| Some((d.to_string(), self.log_dir_answer(original.id, d)?)));
        copy.id = Uuid::new_v4();
        copy.name = format!("{} (2)", copy.name);
        copy.modified_ms = now_ms();
        let (copy_id, new_id) = (copy.id, copy.id.to_string());
        let before = self.snapshot()?;
        self.vault_mut()?.data.sessions.push(copy);
        let result = self.commit(before);
        self.confirm_saved(confirmed.map(|b| (copy_id, b)).into_iter().collect());
        if let Some((dir, allowed)) = log_dir {
            self.keep_log_dir_answer(copy_id, &dir, Some(allowed));
        }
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
                let f = self.vault_mut()?.data.folders.iter_mut().find(|f| f.id == me).ok_or_else(CommandError::folder_not_found)?;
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
        self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?.favorite =
            favorite;
        self.commit(before)
    }

    /// Did this user confirm the "unencrypted" warning for where `s` points now? This PC's own
    /// record alone tells: whoever writes the vault file can write a confirmation into it.
    fn insecure_acked(&self, s: &Session) -> bool {
        let acked = self.bound_scope.as_deref().and_then(|scope| self.settings.insecure_ack(scope, s.id));
        acked == Some(&AckedTarget::of(s))
    }

    /// Does `s` point at `shown`, the address the warning named?
    fn points_at(s: &Session, shown: &AddressDto) -> bool {
        hostkeys::normalize_host(&s.host) == hostkeys::normalize_host(&shown.host) && s.port == shown.port
    }

    /// Spec 7, before a connection of session `session_id` that nothing encrypts (Telnet, VNC
    /// without a tunnel): the user confirmed the warning for where the session points now, in the
    /// dialog that named `shown` or earlier. Else `session.insecure_unconfirmed`: a colleague's
    /// change arrived since the UI read the session, and it warns with the address as it is now.
    pub fn check_insecure_ack(&self, session_id: &str, shown: Option<&AddressDto>) -> Res<()> {
        let s = self.session(session_id)?;
        match shown.is_some_and(|a| Self::points_at(s, a)) || self.insecure_acked(s) {
            true => Ok(()),
            false => Err(CommandError::new("session.insecure_unconfirmed")),
        }
    }

    /// The user confirmed the "unencrypted" warning that named `shown` for this session (spec
    /// 7): kept on this PC, and without a team vault in the file too, as in 1.1 (for another PC
    /// that opens it for the first time), unless it is there already. Nothing is remembered if
    /// the session points elsewhere by now.
    pub fn session_ack_insecure(&mut self, session_id: &str, shown: &AddressDto) -> Res<()> {
        let s = self.session(session_id)?;
        if !Self::points_at(s, shown) {
            return Err(CommandError::new("session.insecure_unconfirmed"));
        }
        let (id, acked, in_file) = (s.id, AckedTarget::of(s), s.options.insecure_ack);
        self.keep_insecure_ack(id, Some(acked))?;
        if in_file || self.team_id()?.is_some() {
            return Ok(());
        }
        let before = self.snapshot()?;
        let s = self.vault_mut()?.data.sessions.iter_mut().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)?;
        s.options.insecure_ack = true;
        self.commit(before)
    }

    /// Save a password the user typed at the prompt and ticked "save".
    pub fn session_store_password(&mut self, session_id: &str, password: &str) -> Res<()> {
        let current = self.session(session_id)?;
        // A session using a central entry: the entry gets the new password, so every session
        // that refers to it uses it from now on (the UI said so when asking).
        if let Auth::Credential { id } = current.auth {
            if self.vault()?.data.credential(id).is_some() {
                let before = self.snapshot()?;
                let c = self
                    .vault_mut()?
                    .data
                    .credentials
                    .iter_mut()
                    .find(|c| c.id == id)
                    .ok_or_else(|| CommandError::new("credentials.not_found"))?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    #[test]
    fn hyperv_without_vm_is_invalid() {
        let mut f = unlocked();
        for vm in [
            None,
            Some(""),
            Some("  "),
            Some("Win11"),
            Some("0a1b2c3d-0000-4000-8000-00000000000"),
            Some("{0a1b2c3d-0000-4000-8000-000000000001}x"),
        ] {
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

    #[test]
    fn ack_insecure_is_persisted_and_not_overwritten_by_save() {
        let mut f = unlocked();
        let tel = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        assert!(!f.svc.session_get(&tel).unwrap().options.insecure_ack);
        f.svc.session_ack_insecure(&tel, &address_of(&f.svc, &tel)).unwrap();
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
    fn ack_is_reset_when_target_changes() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("t", Protocol::Telnet, pw("x"))).unwrap();
        f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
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
        f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
        f.svc.session_save(resave("other.example", 2323)).unwrap();
        assert!(!f.svc.session_get(&id).unwrap().options.insecure_ack, "new port: warn again");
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
        f.svc.folder_save(Some(id.clone()), None, "Renamed".into(), Some("future-icon".into()), Some("future-color".into())).unwrap();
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
    fn set_font_size_rejects_out_of_range() {
        let mut f = unlocked();
        let id = f.svc.session_save(input("web", Protocol::Ssh, pw("x"))).unwrap();
        f.svc.session_set_font_size(&id, 18).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().options.font_size, 18);
        assert_eq!(f.svc.session_set_font_size(&id, 7).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.session_set_font_size(&id, 33).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.session_get(&id).unwrap().options.font_size, 18);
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
    fn session_save_rejects_an_unknown_credential() {
        let mut f = unlocked();
        let err = f.svc.session_save(input("x", Protocol::Ssh, via(&Uuid::new_v4().to_string()))).unwrap_err();
        assert_eq!(err.code, "input.invalid");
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
        f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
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
    fn a_confirmed_warning_holds_only_for_the_address_it_named() {
        for protocol in [Protocol::Telnet, Protocol::Vnc] {
            let mut f = team();
            let i = || input("t", protocol, keep(AuthKind::None));
            let id = f.svc.session_save(i()).unwrap();
            let first = address_of(&f.svc, &id);
            f.svc.session_ack_insecure(&id, &first).unwrap();
            assert!(f.svc.check_insecure_ack(&id, None).is_ok());

            // A colleague points the session at another host, then at another port.
            let mut b = kollege(&f);
            for (host, port) in [("evil.example", first.port), ("host.example", 2323)] {
                b.session_save(SessionInput { port, ..at(edited(i(), &id), host, "admin") }).unwrap();
                f.take_over();
                assert!(!f.svc.session_get(&id).unwrap().personal.insecure_ack, "{host}:{port}");
                for shown in [None, Some(&first)] {
                    let e = f.svc.check_insecure_ack(&id, shown).unwrap_err();
                    assert_eq!(e.code, "session.insecure_unconfirmed", "{host}:{port}, shown {shown:?}");
                }
                assert!(f.svc.check_insecure_ack(&id, Some(&address_of(&f.svc, &id))).is_ok(), "confirmed just now");
                // The dialog still named the old address: that is no confirmation of the new one.
                assert_eq!(f.svc.session_ack_insecure(&id, &first).unwrap_err().code, "session.insecure_unconfirmed");
                assert!(!f.svc.session_get(&id).unwrap().personal.insecure_ack);
            }
            // Back where it was confirmed: nothing to ask again.
            b.session_save(edited(i(), &id)).unwrap();
            f.take_over();
            assert!(f.svc.check_insecure_ack(&id, None).is_ok());
        }
    }

    #[test]
    fn older_confirmations_are_kept_where_this_pc_recorded_the_session() {
        let mut f = team();
        let tel = |name: &str| input(name, Protocol::Telnet, keep(AuthKind::None));
        let kept = f.svc.session_save(tel("kept")).unwrap();
        let moved = f.svc.session_save(tel("moved")).unwrap();
        let mut b = kollege(&f);
        let theirs = b.session_save(tel("theirs")).unwrap();
        f.take_over();
        // As RAK 1.9.4 left it: all three confirmed, none with an address. Then one is moved.
        let vault_id = f.svc.team_id().unwrap().unwrap();
        f.svc.settings.insecure_acks_read.clear();
        for id in [&kept, &moved, &theirs] {
            f.svc.set_personal(vault_id, sid(id), |p| p.insecure_ack = Some(true)).unwrap();
        }
        f.svc.vault_lock();
        b.session_save(at(edited(tel("moved"), &moved), "evil.example", "admin")).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();

        let acked = |svc: &VaultService, id: &str| svc.session_get(id).unwrap().personal.insecure_ack;
        assert!(acked(&f.svc, &kept), "still where this PC recorded it");
        assert!(!acked(&f.svc, &moved), "somebody pointed it elsewhere");
        assert!(!acked(&f.svc, &theirs), "never recorded here: confirmed for nobody knows where");
        // An own edit records the session where it points now, but is no answer to the warning.
        f.svc.session_save(SessionInput { notes: "x".into(), ..at(edited(tel("moved"), &moved), "evil.example", "admin") }).unwrap();
        reopened(&mut f);
        assert!(acked(&f.svc, &kept) && !acked(&f.svc, &moved));
        let now = address_of(&f.svc, &moved);
        f.svc.session_ack_insecure(&moved, &now).unwrap();
        reopened(&mut f);
        assert!(acked(&f.svc, &moved), "asked once");

        // A vault without `vault_id`, where RAK 1.9.4 kept the confirmations in the file alone.
        let mut f = unlocked();
        let kept = f.svc.session_save(tel("kept")).unwrap();
        let moved = f.svc.session_save(tel("moved")).unwrap();
        f.svc.vault_lock();
        planted(&f, &kept, "host.example", None);
        planted(&f, &moved, "evil.example", None);
        f.svc.settings.insecure_acks_read.clear();
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert!(acked(&f.svc, &kept) && !acked(&f.svc, &moved));
    }

    #[test]
    fn a_confirmation_in_the_vault_file_does_not_cover_another_target() {
        let mut f = unlocked(); // saves like 1.1: the confirmation goes into the vault
        let id = f.svc.session_save(input("t", Protocol::Telnet, keep(AuthKind::None))).unwrap();
        f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
        reopened(&mut f);
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        let acked = |svc: &VaultService| svc.session_get(&id).unwrap().personal.insecure_ack;
        assert!(acked(&f.svc));
        assert!(acked(&colleague(&f)), "the old value is everyone's default");
        // RAK takes it back with a new target; whoever writes the file themselves need not.
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        assert!(other.data.sessions[0].options.insecure_ack);
        other.data.sessions[0].host = "evil.example".into();
        other.save().unwrap();
        f.take_over();
        assert!(!acked(&f.svc));
        reopened(&mut f);
        assert!(!acked(&f.svc));
        assert!(!acked(&colleague(&f)), "the colleague's PC recorded the old target");
    }

    /// Whoever writes the file with a tool of their own: session `id` points at `host`, confirmed
    /// for everyone, in a vault with the id `vault_id`.
    fn planted(f: &Fixture, id: &str, host: &str, vault_id: Option<Uuid>) {
        let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
        other.data.vault_id = vault_id;
        let s = other.data.sessions.iter_mut().find(|s| s.id == sid(id)).unwrap();
        s.host = host.into();
        s.options.insecure_ack = true;
        other.save().unwrap();
    }

    #[test]
    fn a_confirmation_somebody_writes_into_the_file_counts_for_nothing() {
        let tel = || input("t", Protocol::Telnet, keep(AuthKind::None));
        let unconfirmed = |svc: &VaultService, id: &str| {
            !svc.session_get(id).unwrap().personal.insecure_ack
                && svc.check_insecure_ack(id, None).is_err_and(|e| e.code == "session.insecure_unconfirmed")
        };
        for (team_vault, new_id, open, confirmed_before) in [
            (true, None, true, false),
            (true, None, false, false),
            (true, None, true, true),
            (true, None, false, true),
            (true, Some(Uuid::new_v4()), true, false),
            (true, Some(Uuid::new_v4()), false, true),
            (false, None, true, false),
            (false, None, false, true),
            (false, Some(Uuid::new_v4()), false, false),
        ] {
            let case = format!("team {team_vault}, then {new_id:?}, open {open}, confirmed before {confirmed_before}");
            let mut f = if team_vault { team() } else { unlocked() };
            let id = f.svc.session_save(tel()).unwrap();
            if confirmed_before {
                f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
            }
            match open {
                true => {
                    planted(&f, &id, "evil.example", new_id);
                    f.take_over();
                }
                false => {
                    f.svc.vault_lock();
                    planted(&f, &id, "evil.example", new_id);
                    f.svc.vault_open(&f.path(), "master").unwrap();
                }
            }
            f.svc.upgrade_declined = true;
            assert!(unconfirmed(&f.svc, &id), "{case}");
            // An own edit records the session where it points now, but is no answer to the warning.
            f.svc.session_save(SessionInput { notes: "x".into(), ..at(edited(tel(), &id), "evil.example", "admin") }).unwrap();
            reopened(&mut f);
            assert!(unconfirmed(&f.svc, &id), "{case}: after an own edit");
            // Nor does yet another `vault_id` make the file one this PC never read.
            f.svc.vault_lock();
            planted(&f, &id, "evil.example", Some(Uuid::new_v4()));
            f.svc.vault_open(&f.path(), "master").unwrap();
            assert!(unconfirmed(&f.svc, &id), "{case}: after another vault_id");
            f.svc.upgrade_declined = true;
            f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
            reopened(&mut f);
            assert!(f.svc.check_insecure_ack(&id, None).is_ok(), "{case}: asked once");
        }
    }

    #[test]
    fn a_confirmation_the_file_holds_already_changes_nothing_there() {
        let mut f = unlocked(); // saves like 1.1: the confirmation goes into the vault
        let id = f.svc.session_save(input("t", Protocol::Telnet, keep(AuthKind::None))).unwrap();
        let mut b = colleague(&f); // knows the vault, so the file's note confirms nothing there
        f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
        take_over(&mut b, &f.path());
        let d = b.session_get(&id).unwrap();
        assert!(d.options.insecure_ack && !d.personal.insecure_ack);
        let bytes = fs::read(f.path()).unwrap();
        // No team-upgrade question, no change that waits and no save for a note that is there.
        b.session_ack_insecure(&id, &address_of(&b, &id)).unwrap();
        assert!(b.check_insecure_ack(&id, None).is_ok() && !b.vault_status().unsaved);
        assert_eq!(fs::read(f.path()).unwrap(), bytes);
    }

    #[test]
    fn the_team_upgrade_confirms_no_warning_the_user_never_saw() {
        let mut f = unlocked();
        let mut save = |name: &str| f.svc.session_save(input(name, Protocol::Telnet, keep(AuthKind::None))).unwrap();
        let (mine, moved) = (save("mine"), save("moved"));
        f.svc.session_ack_insecure(&mine, &address_of(&f.svc, &mine)).unwrap();
        f.svc.vault_lock();
        planted(&f, &moved, "evil.example", None);
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.upgrade_question");
        // The save has to wait: what this user confirmed follows the vault to its new id later.
        let lock = rm_vault::writelock::writing_path(&f.path());
        fs::write(&lock, "kollege@pc2\n4242\n0\n").unwrap();
        assert_eq!(f.svc.vault_team_upgrade(true).unwrap_err().code, "vault.busy");
        let acked = |svc: &VaultService, id: &str| svc.session_get(id).unwrap().personal.insecure_ack;
        assert!(acked(&f.svc, &mine) && !acked(&f.svc, &moved));
        fs::remove_file(&lock).unwrap();
        f.svc.vault_save().unwrap();
        assert!(f.svc.team_id().unwrap().is_some());
        assert!(acked(&f.svc, &mine) && !acked(&f.svc, &moved));
        reopened(&mut f);
        assert!(acked(&f.svc, &mine) && !acked(&f.svc, &moved));
    }

    #[test]
    fn a_colleagues_team_upgrade_keeps_the_own_confirmation() {
        for open in [true, false] {
            let mut f = unlocked();
            let id = f.svc.session_save(input("t", Protocol::Telnet, keep(AuthKind::None))).unwrap();
            f.svc.session_ack_insecure(&id, &address_of(&f.svc, &id)).unwrap();
            let mut b = colleague(&f);
            if !open {
                f.svc.vault_lock();
            }
            assert_eq!(b.vault_save().unwrap_err().code, "vault.upgrade_question");
            b.vault_team_upgrade(true).unwrap();
            match open {
                true => f.take_over(),
                false => drop(f.svc.vault_open(&f.path(), "master").unwrap()),
            }
            assert!(f.svc.team_id().unwrap().is_some(), "open {open}");
            assert!(f.svc.check_insecure_ack(&id, None).is_ok(), "open {open}");
        }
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
}
