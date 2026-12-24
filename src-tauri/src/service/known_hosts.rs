//! Known hosts and RDP certificates.

use super::*;

/// `k` as the question before it is deleted names it.
fn named(k: &KnownHost) -> KnownHostQuestion {
    KnownHostQuestion {
        id: k.id,
        kind: k.kind,
        host: k.host.clone(),
        port: k.port,
        algorithm: k.algorithm.clone(),
        fingerprint: k.fingerprint_sha256.clone(),
    }
}

impl VaultService {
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

    /// What the core's own question before [`Self::known_host_delete`] names of entry `id`.
    pub fn known_host_question(&self, id: &str) -> Res<KnownHostQuestion> {
        let id = parse_id(id)?;
        self.vault()?.data.known_hosts.iter().find(|k| k.id == id).map(named).ok_or_else(CommandError::invalid)
    }

    /// Deletes the known host the core's own question named (`shown`). The user takes back their
    /// trust in exactly this key: this PC forgets it, for sessions with and without a stored
    /// secret, so the next connection asks as at a first contact. Another key it trusted there
    /// stays: the entry may be one that a colleague put in its place. No such entry any more (the
    /// vault changed while the question was open, or another one was opened): `input.invalid`,
    /// nothing is deleted. Did a colleague change the entry in the file, but this PC has not taken
    /// that over yet, the save ends in a conflict: this PC forgets the key only once the delete is
    /// saved after all, so that their key is still asked about if the user takes theirs. The same
    /// goes for a delete that waits for a changed master password: the reopen may end in one.
    pub fn known_host_delete(&mut self, shown: &KnownHostQuestion) -> Res<()> {
        // The same key in another entry goes as well: it would still be trusted.
        let same = |k: &KnownHost| KnownHostQuestion { id: shown.id, ..named(k) } == *shown;
        if !self.vault()?.data.known_hosts.iter().any(|k| k.id == shown.id && same(k)) {
            return Err(CommandError::invalid());
        }
        let before = self.snapshot()?;
        self.vault_mut()?.data.known_hosts.retain(|k| !same(k));
        let result = self.commit(before);
        if self.vault()?.data.known_hosts.iter().any(same) {
            return result; // not saved and undone
        }
        // Gone in memory: saved, or waiting.
        if result.as_ref().is_err_and(|e| self.in_conflict(e, shown)) {
            self.deletes_in_conflict.push(shown.clone());
        } else if self.forget_key(shown) {
            let _ = self.settings.save(&self.data_dir);
        }
        result
    }

    /// Does the save that failed with `e` leave the user to decide about the entry `k`, or may
    /// it come to that?
    fn in_conflict(&self, e: &CommandError, k: &KnownHostQuestion) -> bool {
        let key = format!("{}:{}:{:?}", k.host.to_lowercase(), k.port, k.kind); // `MergeConflict::key`
        match e.code.as_str() {
            "vault.merge_conflict" => self.conflicts.iter().any(|c| c.kind == RecordKind::KnownHost && c.key == key),
            // Of a vault without `vault_id`: about the whole file.
            "vault.conflict" => true,
            // What a colleague changed shows only with the new password ([`Self::vault_reopen`]).
            "vault.password_changed" => true,
            _ => false,
        }
    }

    /// The vault was saved: this PC forgets the keys whose delete was in conflict until now,
    /// unless the user took the colleague's entry.
    pub(super) fn forget_deleted_keys(&mut self) {
        let mut changed = false;
        for k in std::mem::take(&mut self.deletes_in_conflict) {
            let there = |x: &KnownHost| (x.kind, &x.host, x.port) == (k.kind, &k.host, k.port);
            if self.vault().is_ok_and(|v| !v.data.known_hosts.iter().any(there)) {
                changed |= self.forget_key(&k);
            }
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// This PC forgets that it trusted the key `k` names, also where the vault lay before, or
    /// under an id it had: it may go back there. Returns whether anything changed (not saved yet).
    fn forget_key(&mut self, k: &KnownHostQuestion) -> bool {
        let (Ok(v), Some(names)) = (self.vault(), &self.mark_names) else { return false };
        let id = v.data.vault_id;
        let mut scopes: HashSet<String> = names.iter().flat_map(|n| self.settings.pin_scopes_of(id, n)).collect();
        // The file may have been opened by another path as well (a drive letter, a link), which
        // nothing ties to this one: the key goes there too. For another vault without `vault_id`
        // that trusts the same key at the same place, its list then counts alone until the next
        // connection there, as at a first contact.
        let by_path = self.settings.key_pins.keys().chain(self.settings.personal.keys());
        scopes.extend(by_path.filter(|s| s.starts_with('|')).cloned());
        let mut changed = false;
        for scope in scopes {
            changed |= self.settings.drop_key_pin(&scope, k.kind, &k.host, k.port, &k.fingerprint);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;

    #[test]
    fn rdp_cert_trust_replaces_old_entry() {
        let mut f = unlocked();
        f.svc.rdp_cert_trust("DC01", 3389, "SHA256:AA").unwrap();
        assert_eq!(f.svc.rdp_cert_check("dc01", 3389, "SHA256:AA").unwrap(), CertStatus::Trusted);
        f.svc.rdp_cert_trust("dc01", 3389, "SHA256:BB").unwrap();
        assert_eq!(f.svc.rdp_cert_known(None, "DC01", 3389).unwrap().shared.as_deref(), Some("SHA256:BB"));
        assert_eq!(f.svc.rdp_cert_known(None, "dc02", 3389).unwrap().shared, None);
        let rdp: Vec<_> = f.svc.known_hosts_raw().unwrap().into_iter().filter(|k| k.kind == TrustKind::RdpCert).collect();
        assert_eq!(rdp.len(), 1);
        assert_eq!(rdp[0].fingerprint_sha256, "SHA256:BB");
        assert_eq!(rdp[0].algorithm, "x509");
        // An SSH key on the same host:port is untouched.
        f.svc.known_host_trust("dc01", 3389, "ssh-ed25519", "SHA256:SSH").unwrap();
        f.svc.rdp_cert_trust("dc01", 3389, "SHA256:CC").unwrap();
        assert_eq!(f.svc.known_hosts_raw().unwrap().len(), 2);
    }

    #[test]
    fn trust_is_persisted_and_does_not_overwrite_changed_key() {
        use crate::hostkeys::HostKeyStatus;
        let mut f = unlocked();
        f.svc.known_host_trust("Web01", 22, "ssh-ed25519", "SHA256:a").unwrap();
        assert_eq!(f.svc.known_host_check("web01", 22, "ssh-ed25519", "SHA256:a").unwrap(), HostKeyStatus::Trusted);
        assert_eq!(f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:b").unwrap_err().code, "input.invalid");
        let list = f.svc.known_hosts_list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].host, "web01");
        assert_eq!(list[0].fingerprint, "SHA256:a");
        // persisted
        let p = f.vault_dir.join("main.rmvault");
        assert_eq!(UnlockedVault::open(&p, "master").unwrap().data.known_hosts.len(), 1);
        delete_known_host(&mut f.svc, &list[0].id).unwrap();
        assert!(f.svc.known_hosts_list().unwrap().is_empty());
    }

    #[test]
    fn known_host_question_names_the_entry() {
        let mut f = unlocked();
        f.svc.known_host_trust("Web01", 2222, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        let expected = KnownHostQuestion {
            id: sid(&id),
            kind: TrustKind::SshHostKey,
            host: "web01".into(),
            port: 2222,
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:a".into(),
        };
        assert_eq!(f.svc.known_host_question(&id).unwrap(), expected);
        assert_eq!(f.svc.known_host_question(&Uuid::new_v4().to_string()).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.known_host_question("kein-uuid").unwrap_err().code, "input.invalid");
    }

    /// A vault with keys of `a.example` and `b.example`, both also trusted by this PC. Returns
    /// a session at each, and the id of the entry of `a.example`.
    fn two_known() -> (Fixture, String, String, String) {
        let mut f = team();
        let mut session = |host: &str, fingerprint: &str| {
            let id = f.svc.session_save(at(input(host, Protocol::Ssh, keep(AuthKind::Agent)), host, "admin")).unwrap();
            f.svc.known_host_trust(host, 22, "ssh-ed25519", fingerprint).unwrap();
            f.svc.session_key_seen(&id, TrustKind::SshHostKey, host, 22, fingerprint).unwrap();
            id
        };
        let (a, b) = (session("a.example", "SHA256:a"), session("b.example", "SHA256:b"));
        let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
        (f, a, b, entry)
    }

    fn mine(f: &Fixture, session: &str) -> Option<String> {
        f.svc.connect_params(session, 80, 24, false).unwrap().confirmed_key
    }

    /// Somebody writes the known hosts of `f`'s vault with an own tool; this PC takes them over.
    fn known_hosts_written(f: &mut Fixture, change: impl FnOnce(&mut Vec<KnownHost>)) {
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        change(&mut file.data.known_hosts);
        file.save().unwrap();
        f.take_over();
    }

    #[test]
    fn an_entry_that_changed_while_the_question_was_open_is_not_deleted() {
        // The entry the question named is another host's by now, or holds another key.
        let changes: [fn(&mut Vec<KnownHost>); 2] = [
            |k| {
                let id = k.iter().find(|k| k.host == "a.example").unwrap().id;
                k.retain(|k| k.host != "a.example");
                k[0].id = id;
            },
            |k| k.iter_mut().find(|k| k.host == "a.example").unwrap().fingerprint_sha256 = "SHA256:neu".into(),
        ];
        for change in changes {
            let (mut f, a, b, entry) = two_known();
            let shown = f.svc.known_host_question(&entry).unwrap();
            assert_eq!(shown.host, "a.example");
            known_hosts_written(&mut f, change);
            let before = f.svc.known_hosts_raw().unwrap();
            assert_eq!(f.svc.known_host_delete(&shown).unwrap_err().code, "input.invalid");
            assert_eq!(f.svc.known_hosts_raw().unwrap(), before);
            assert_eq!(mine(&f, &a).as_deref(), Some("SHA256:a"));
            assert_eq!(mine(&f, &b).as_deref(), Some("SHA256:b"));
        }
    }

    #[test]
    fn only_the_entry_the_question_named_is_deleted() {
        // Another host's entry with the same id.
        let (mut f, a, b, entry) = two_known();
        known_hosts_written(&mut f, |k| {
            let id = k.iter().find(|k| k.host == "a.example").unwrap().id;
            k.iter_mut().for_each(|k| k.id = id);
        });
        let shown = f.svc.known_host_question(&entry).unwrap();
        f.svc.known_host_delete(&shown).unwrap();
        let (gone, stays) = if shown.host == "a.example" { (&a, &b) } else { (&b, &a) };
        assert_eq!(f.svc.known_hosts_raw().unwrap().len(), 1);
        assert_eq!(mine(&f, gone), None);
        assert!(mine(&f, stays).is_some());
    }

    #[test]
    fn the_same_key_in_another_entry_is_deleted_too() {
        let (mut f, a, b, entry) = two_known();
        known_hosts_written(&mut f, |k| {
            let twin = k.iter().find(|k| k.host == "a.example").unwrap();
            k.push(KnownHost { id: Uuid::new_v4(), ..twin.clone() });
        });
        delete_known_host(&mut f.svc, &entry).unwrap();
        assert_eq!(f.svc.known_hosts_raw().unwrap().iter().map(|k| k.host.as_str()).collect::<Vec<_>>(), ["b.example"]);
        assert_eq!((mine(&f, &a), mine(&f, &b).as_deref()), (None, Some("SHA256:b")));
    }

    #[test]
    fn a_vault_opened_while_the_question_was_open_keeps_its_entry() {
        // It holds the same key.
        let (mut other, ..) = two_known();
        other.svc.vault_lock();
        let (mut f, _, _, entry) = two_known();
        let shown = f.svc.known_host_question(&entry).unwrap();
        f.svc.vault_open(&other.path(), "master").unwrap();
        let before = f.svc.known_hosts_raw().unwrap();
        assert!(before.iter().any(|k| (&k.host, &k.fingerprint_sha256) == (&shown.host, &shown.fingerprint)));
        assert_eq!(f.svc.known_host_delete(&shown).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.known_hosts_raw().unwrap(), before);
    }

    /// Sessions of both kinds at `host.example` whose key `SHA256:a` this PC and the vault trust;
    /// with the session, and the kind and entry of its key.
    fn known_of_both_kinds() -> Vec<(Fixture, String, TrustKind, String)> {
        [(Protocol::Ssh, TrustKind::SshHostKey), (Protocol::Rdp, TrustKind::RdpCert)]
            .into_iter()
            .map(|(protocol, kind)| {
                let mut f = team();
                let id = f.svc.session_save(input("a", protocol, keep(AuthKind::None))).unwrap();
                let port = protocol.default_port();
                match kind {
                    TrustKind::SshHostKey => f.svc.known_host_trust("host.example", port, "ssh-ed25519", "SHA256:a").unwrap(),
                    TrustKind::RdpCert => f.svc.rdp_cert_trust("host.example", port, "SHA256:a").unwrap(),
                }
                f.svc.session_key_seen(&id, kind, "host.example", port, "SHA256:a").unwrap();
                let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
                (f, id, kind, entry)
            })
            .collect()
    }

    /// The key this PC trusts for `session`, of either kind.
    fn pinned(f: &Fixture, session: &str) -> Option<String> {
        f.svc.confirmed_fingerprint(f.svc.session(session).unwrap())
    }

    /// A colleague puts another key in place of every one in the file; this PC does not know yet.
    fn swapped_on_disk(f: &Fixture) {
        let mut b = kollege(f);
        let before = b.snapshot().unwrap();
        b.vault_mut().unwrap().data.known_hosts.iter_mut().for_each(|k| k.fingerprint_sha256 = "SHA256:evil".into());
        b.commit(before).unwrap();
    }

    #[test]
    fn a_delete_in_conflict_forgets_the_key_only_if_the_user_insists() {
        for (side, left) in [(rm_vault::Side::Theirs, Some("SHA256:a")), (rm_vault::Side::Mine, None)] {
            for (mut f, session, kind, entry) in known_of_both_kinds() {
                swapped_on_disk(&f);
                assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
                assert_eq!(pinned(&f, &session).as_deref(), Some("SHA256:a"), "{kind:?}: not decided yet");
                let c = f.svc.vault_conflicts();
                f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side }]).unwrap();
                // With theirs, the colleague's key is asked about; with the delete, it is a new host.
                assert_eq!(f.svc.known_hosts_raw().unwrap().len(), usize::from(left.is_some()));
                assert_eq!(pinned(&f, &session).as_deref(), left, "{kind:?} {side:?}");
                let on_disk = Settings::load(&f.data_dir).key_pins.values().any(|pins| !pins.is_empty());
                assert_eq!(on_disk, left.is_some());
            }
        }
    }

    #[test]
    fn a_delete_that_meets_a_changed_password_forgets_the_key_once_it_is_saved() {
        use rm_vault::Side;
        // Only the reopen tells whether the colleague changed the entry too (`side`: the answer).
        for (side, left) in [(Some(Side::Theirs), Some("SHA256:a")), (Some(Side::Mine), None), (None, None)] {
            for (mut f, session, kind, entry) in known_of_both_kinds() {
                if side.is_some() {
                    swapped_on_disk(&f);
                }
                kollege(&f).vault_change_password("master", "neu").unwrap();
                assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.password_changed");
                assert_eq!(pinned(&f, &session).as_deref(), Some("SHA256:a"), "{kind:?}: not saved yet");
                let reopened = f.svc.vault_reopen("neu");
                if let Some(side) = side {
                    assert_eq!(reopened.unwrap_err().code, "vault.merge_conflict");
                    assert_eq!(pinned(&f, &session).as_deref(), Some("SHA256:a"), "{kind:?}: not decided yet");
                    let c = f.svc.vault_conflicts();
                    f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side }]).unwrap();
                } else {
                    reopened.unwrap();
                }
                assert_eq!(f.svc.known_hosts_raw().unwrap().len(), usize::from(left.is_some()));
                assert_eq!(pinned(&f, &session).as_deref(), left, "{kind:?} {side:?}");
                if kind == TrustKind::RdpCert && left.is_some() {
                    let known = f.svc.rdp_cert_known(Some(&session), "host.example", 3389).unwrap();
                    let CertStatus::Changed { old_fingerprint, changed_by } = known.status("SHA256:evil") else {
                        panic!("the colleague's certificate is taken without a question")
                    };
                    assert_eq!((old_fingerprint.as_str(), changed_by.as_deref()), ("SHA256:a", Some("kollege@pc2")));
                }
            }
        }
    }

    #[test]
    fn a_delete_discarded_after_a_conflict_forgets_nothing() {
        for (mut f, session, kind, entry) in known_of_both_kinds() {
            swapped_on_disk(&f);
            assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
            f.svc.vault_reload("master").unwrap();
            // Later saves have nothing to do with it, also once the entry is gone.
            delete_known_host(&mut kollege(&f), &entry).unwrap();
            f.take_over();
            f.svc.session_save(ssh("b")).unwrap();
            assert_eq!(pinned(&f, &session).as_deref(), Some("SHA256:a"), "{kind:?}");
        }
    }

    #[test]
    fn a_delete_that_waits_forgets_the_key_at_once() {
        for (mut f, session, kind, entry) in known_of_both_kinds() {
            // A conflict about something else.
            let other = f.svc.session_save(ssh("web")).unwrap();
            kollege(&f).session_save(edited(ssh("von b"), &other)).unwrap();
            assert_eq!(f.svc.session_save(edited(ssh("von a"), &other)).unwrap_err().code, "vault.merge_conflict");
            assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
            assert_eq!(pinned(&f, &session), None, "{kind:?}");
        }
        for (mut f, session, kind, entry) in known_of_both_kinds() {
            std::fs::rename(f.path(), f.vault_dir.join("parked")).unwrap(); // USB stick pulled
            assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.missing");
            assert_eq!(pinned(&f, &session), None, "{kind:?}");
        }
    }

    #[test]
    fn a_delete_a_changed_personal_vault_does_not_take_forgets_nothing() {
        let mut f = unlocked();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:a").unwrap();
        f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:a").unwrap();
        let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        file.data.known_hosts[0].fingerprint_sha256 = "SHA256:evil".into();
        file.save().unwrap();
        assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.conflict");
        f.svc.vault_reload("master").unwrap();
        assert_eq!(f.svc.known_hosts_list().unwrap()[0].fingerprint, "SHA256:evil");
        assert_eq!(mine(&f, &web).as_deref(), Some("SHA256:a"));
    }

    #[cfg(unix)]
    #[test]
    fn a_deleted_known_host_is_forgotten_under_each_name_of_the_file() {
        // Without a `vault_id` the names are all a trusted key is kept under.
        let mut f = unlocked();
        let path = linked(&f);
        f.svc.vault_open(&path, "master").unwrap();
        f.svc.upgrade_declined = true;
        let web = f.svc.session_save(ssh("web")).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:a").unwrap();
        f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:a").unwrap();
        let key = |f: &Fixture| f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(key(&f).as_deref(), Some("SHA256:a"));
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut f.svc, &id).unwrap();
        assert_eq!(key(&f), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_known_host_deleted_by_another_path_stays_deleted() {
        // What happens to the file while it is open by its own path: nothing, the team upgrade,
        // another `vault_id`.
        type Step = fn(&mut Fixture);
        let steps: [(&str, bool, Step); 3] = [
            ("no vault_id", false, |_| ()),
            ("upgraded", false, |f| f.svc.vault_team_upgrade(true).unwrap()),
            ("another vault_id", true, |f| {
                let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
                file.data.vault_id = Some(Uuid::new_v4());
                file.save().unwrap();
                f.take_over();
            }),
        ];
        for (case, shared, step) in steps {
            for step_first in [false, true] {
                let mut f = if shared { team() } else { unlocked() };
                let path = linked(&f);
                f.svc.vault_open(&path, "master").unwrap();
                f.svc.upgrade_declined = true;
                let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
                f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:a").unwrap();
                f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:a").unwrap();
                f.svc.vault_lock();
                f.svc.vault_open(&f.path(), "master").unwrap();
                f.svc.upgrade_declined = true;
                assert_eq!(mine(&f, &web).as_deref(), Some("SHA256:a"), "{case}");
                let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
                if step_first {
                    step(&mut f);
                }
                delete_known_host(&mut f.svc, &id).unwrap();
                if !step_first {
                    step(&mut f);
                }
                f.svc.vault_lock();
                f.svc.vault_open(&path, "master").unwrap();
                assert_eq!(mine(&f, &web), None, "{case}, before the delete: {step_first}");
            }
        }
    }

    #[test]
    fn known_host_delete_after_lock_fails_cleanly() {
        // The vault locks while the native question is open: the delete must fail, not vanish.
        let mut f = unlocked();
        f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        let shown = f.svc.known_host_question(&id).unwrap();
        f.svc.vault_lock();
        assert_eq!(f.svc.known_host_delete(&shown).unwrap_err().code, "vault.locked");
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.known_hosts_list().unwrap().len(), 1, "the entry is still there");
    }
}
