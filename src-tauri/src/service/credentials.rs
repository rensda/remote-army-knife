//! Central credentials.

use super::*;

impl VaultService {
    /// Username and auth a session connects with: a central entry is resolved here, in the
    /// core, at connect time. A missing entry means "no password" (the connect asks).
    pub(super) fn resolve(&self, s: &Session) -> (Option<String>, Auth) {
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
    pub(super) fn login_name(&self, s: &Session) -> Option<String> {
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
        let keep = self.sendable(self.with_tunnelled(users.map(|s| s.id)));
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
        let entry_for = |user: &str, pw: &str| data.credentials.iter().find(|c| c.username == user && c.password.expose() == pw);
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
        if let Some(existing) =
            data.credentials.iter().find(|c| c.username == username && c.password.expose() == password.expose()).map(|c| c.id)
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
        let entry = Credential {
            id: Uuid::new_v4(),
            name,
            username,
            password,
            notes: String::new(),
            modified_ms: now_ms(),
            modified_by: None,
        };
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;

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
    fn changing_the_credential_password_changes_every_session() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "root", Some("alt"))).unwrap());
        let a = session_via(&mut f, "a", Protocol::Ssh, &c);
        let b = session_via(&mut f, "b", Protocol::Rdp, &c);
        let mut edit = cred_input("A", "root", Some("neu"));
        edit.id = Some(c.clone());
        saved(f.svc.credential_save(edit).unwrap());
        assert!(
            matches!(&f.svc.connect_params(&a, 80, 24, false).unwrap().auth, Auth::Password { password } if password.expose() == "neu")
        );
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
        assert!(
            matches!(&f.svc.connect_params(&b, 80, 24, false).unwrap().auth, Auth::Password { password } if password.expose() == "neu")
        );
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
}
