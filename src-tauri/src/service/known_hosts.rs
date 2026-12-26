//! Known hosts and RDP certificates.

use super::*;

/// A known host deleted here that a save found in conflict ([`VaultService::known_host_delete`]).
pub(super) struct DeleteInConflict {
    shown: KnownHostQuestion,
    /// The [`merge_key`]s of the entries that were deleted.
    deleted: Vec<String>,
    /// The fingerprints of the entries that the delete left under these.
    left: Vec<String>,
}

/// Which record `k` is for a merge (`MergeConflict::key`).
fn merge_key(k: &KnownHost) -> String {
    format!("{}:{}:{:?}", k.host.to_lowercase(), k.port, k.kind)
}

impl VaultService {
    pub fn rdp_cert_check(&self, host: &str, port: u16, fingerprint: &str) -> Res<CertStatus> {
        Ok(hostkeys::check_cert(&self.vault()?.data.known_hosts, host, port, fingerprint))
    }

    /// After the user's yes for session `session_id` (`None`: a quick connect) to the question that went
    /// by `shown`. What the vault and this PC know may have changed until the connection got here: if
    /// the question would be another one by now, `input.invalid` and nothing is remembered. A connection
    /// comes here for the same yes again at every try to log in, and this PC trusts the certificate since
    /// the first, also where the vault could not be saved. So then only the vault's entry counts.
    pub fn rdp_cert_answered(
        &mut self,
        session_id: Option<&str>,
        host: &str,
        port: u16,
        fingerprint: &str,
        shown: &hostkeys::KnownCert,
    ) -> Res<()> {
        let now = self.rdp_cert_known(session_id, host, port)?;
        let status = now.status(fingerprint);
        let trusted_since = now.confirmed.as_deref() == Some(fingerprint) && now.shared == shown.shared;
        // Without the session this PC trusts nothing for it, but the first yes put it into the vault.
        let saved_since = now.session_gone && now.shared.as_deref() == Some(fingerprint);
        if status != CertStatus::Trusted && status != shown.status(fingerprint) && !trusted_since && !saved_since {
            return Err(CommandError::invalid());
        }
        self.rdp_cert_trust(host, port, fingerprint)
    }

    /// Remember a certificate the user confirmed. Replaces the previous one for host:port,
    /// because Windows renews self-signed RDP certificates by itself (spec 7).
    pub fn rdp_cert_trust(&mut self, host: &str, port: u16, fingerprint: &str) -> Res<()> {
        let status = self.rdp_cert_check(host, port, fingerprint)?;
        self.trust_after_delete(TrustKind::RdpCert, host, port, fingerprint);
        if status == CertStatus::Trusted {
            return Ok(());
        }
        let host = hostkeys::normalize_host(host);
        let before = self.snapshot()?;
        let known = &mut self.vault_mut()?.data.known_hosts;
        known.retain(|k| !hostkeys::is_entry_of(k, TrustKind::RdpCert, &host, port));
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
        let status = self.known_host_check(host, port, algorithm, fingerprint)?;
        self.trust_after_delete(TrustKind::SshHostKey, host, port, fingerprint);
        match status {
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

    /// After the user's yes for session `session_id` (`None`: a quick connect): remembers the key,
    /// unless it differs by now from the one the vault or this PC knows. Returns what they made of it;
    /// `Changed` ends the connection. An error does not: the key is just not remembered.
    pub fn known_host_answered(
        &mut self,
        session_id: Option<&str>,
        host: &str,
        port: u16,
        algorithm: &str,
        fingerprint: &str,
    ) -> Res<HostKeyStatus> {
        let (status, _) = self.host_key_known(session_id, host, port, algorithm, fingerprint)?;
        if !matches!(status, HostKeyStatus::Changed { .. }) {
            self.known_host_trust(host, port, algorithm, fingerprint)?;
        }
        Ok(status)
    }

    pub fn known_hosts_list(&self) -> Res<Vec<KnownHostDto>> {
        let mut v: Vec<KnownHostDto> = self
            .vault()?
            .data
            .known_hosts
            .iter()
            .map(|k| KnownHostDto {
                id: k.id.to_string(),
                host: hostkeys::normalize_host(&k.host),
                port: k.port,
                kind: match k.kind {
                    TrustKind::SshHostKey => "ssh".into(),
                    TrustKind::RdpCert => "rdp".into(),
                },
                algorithm: k.algorithm.clone(),
                fingerprint: hostkeys::fingerprint_of(k),
                added_ms: k.added_ms,
            })
            .collect();
        v.sort_by(|a, b| (a.host.as_str(), a.port).cmp(&(b.host.as_str(), b.port)));
        Ok(v)
    }

    /// What the core's own question before [`Self::known_host_delete`] names of entry `id`.
    pub fn known_host_question(&self, id: &str) -> Res<KnownHostQuestion> {
        let id = parse_id(id)?;
        let entry = self.vault()?.data.known_hosts.iter().find(|k| k.id == id);
        entry.map(|k| self.named(k)).ok_or_else(CommandError::invalid)
    }

    /// `k` as the question before it is deleted names it: host and fingerprint as RAK compares them,
    /// so what the question shows is what goes, however the entry spells it. The key that stays may be of
    /// the other kind: nothing in the question shows that somebody changed the kind of the entry.
    fn named(&self, k: &KnownHost) -> KnownHostQuestion {
        let (host, fingerprint) = (hostkeys::normalize_host(&k.host), hostkeys::fingerprint_of(k));
        let other = if k.kind == TrustKind::RdpCert { TrustKind::SshHostKey } else { TrustKind::RdpCert };
        let stays = match self.trusted_at(k.kind, &host, k.port) {
            Some(mine) => Some(mine).filter(|mine| *mine != fingerprint),
            None => self.trusted_at(other, &host, k.port),
        };
        KnownHostQuestion { id: k.id, kind: k.kind, host, port: k.port, algorithm: k.algorithm.clone(), fingerprint, stays }
    }

    /// Deletes the known host the core's own question named (`shown`). The user takes back their
    /// trust in exactly this key: this PC forgets it, for sessions with and without a stored
    /// secret, so the next connection asks as at a first contact, also about a key that another
    /// entry holds for this server, now or later ([`Self::asks_again`]). Another key it trusted
    /// there stays: the entry may be one that a colleague put in its place. Then only a quick connect
    /// asks ([`Self::quick_connect_asks`]). No such entry any more (the vault changed while the
    /// question was open, or another one was opened): `input.invalid`,
    /// nothing is deleted. Did a colleague change the entry in the file, but this PC has not taken
    /// that over yet, the save ends in a conflict: this PC forgets the key only once the delete is
    /// saved after all, so that their key is still asked about if the user takes theirs. The same
    /// goes for a delete that waits for a changed master password: the reopen may end in one.
    pub fn known_host_delete(&mut self, shown: &KnownHostQuestion) -> Res<()> {
        let known = &self.vault()?.data.known_hosts;
        if !known.iter().any(|k| k.id == shown.id && self.named(k) == *shown) {
            return Err(CommandError::invalid());
        }
        // The same key in another entry goes as well, in whatever spelling: it would still be trusted.
        // A fingerprint is one of a type of key, too, so it does not matter what the entry calls it.
        let same = |k: &KnownHost| {
            hostkeys::is_entry_of(k, shown.kind, &shown.host, shown.port) && hostkeys::fingerprint_of(k) == shown.fingerprint
        };
        let deleted: Vec<String> = known.iter().filter(|k| same(k)).map(merge_key).collect();
        let before = self.snapshot()?;
        self.vault_mut()?.data.known_hosts.retain(|k| !same(k));
        let result = self.commit(before);
        if result.is_err() && self.vault()?.data.known_hosts.iter().any(same) {
            return result; // not saved and undone
        }
        // Deleted: saved, or waiting. The save may have brought in the same key in a colleague's entry
        // that this PC had not seen yet: it is asked about like that of any other entry.
        if result.as_ref().is_err_and(|e| self.in_conflict(e, &deleted)) {
            let left = self.known_as(&deleted);
            self.deletes_in_conflict.push(DeleteInConflict { shown: shown.clone(), deleted, left });
        } else if self.forget_key(shown) {
            let _ = self.settings.save(&self.data_dir);
        }
        result
    }

    /// Does the save that failed with `e` leave the user to decide about one of the entries with the
    /// `keys` of a merge, or may it come to that?
    fn in_conflict(&self, e: &CommandError, keys: &[String]) -> bool {
        match e.code.as_str() {
            "vault.merge_conflict" => self.conflicts.iter().any(|c| c.kind == RecordKind::KnownHost && keys.contains(&c.key)),
            // Of a vault without `vault_id`: about the whole file.
            "vault.conflict" => true,
            // What a colleague changed shows only with the new password ([`Self::vault_reopen`]).
            "vault.password_changed" => true,
            _ => false,
        }
    }

    /// The fingerprints of the vault's entries with these [`merge_key`]s.
    fn known_as(&self, keys: &[String]) -> Vec<String> {
        let known = self.vault().map(|v| v.data.known_hosts.iter()).unwrap_or_default();
        known.filter(|k| keys.contains(&merge_key(k))).map(hostkeys::fingerprint_of).collect()
    }

    /// The vault was saved: this PC forgets the keys whose delete was in conflict until now,
    /// unless the user took the colleague's entry. That is one the delete had not left there. An
    /// entry of the same server that is another one for the merge was no part of the user's choice.
    pub(super) fn forget_deleted_keys(&mut self) {
        let mut changed = false;
        for d in std::mem::take(&mut self.deletes_in_conflict) {
            if self.known_as(&d.deleted).iter().all(|fingerprint| d.left.contains(fingerprint)) {
                changed |= self.forget_key(&d.shown);
            }
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// The user trusts `fingerprint` at `host:port`, after RAK's own question. Where they deleted
    /// the known key before, this PC remembers this one from now on, also after a quick connect,
    /// and whatever becomes of the entry in the vault: it is asked about once.
    fn trust_after_delete(&mut self, kind: TrustKind, host: &str, port: u16, fingerprint: &str) {
        let host = hostkeys::normalize_host(host);
        let mut changed = self.asks_again(kind, &host, port).is_some() && self.pin_key(kind, &host, port, fingerprint);
        changed |= self.quick_connect_answered(kind, &host, port);
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// This PC forgets that it trusted the key `k` names, also where the vault lay before, or
    /// under an id it had: it may go back there. It asks about any key there until the user trusts
    /// one ([`Self::asks_again`]); if it trusts another one at this server, only a quick connect
    /// does ([`Self::quick_connect_asks`]). Returns whether anything changed (not saved yet).
    fn forget_key(&mut self, k: &KnownHostQuestion) -> bool {
        let mine = self.kept_key(k.kind, &k.host, k.port).map(KeptKey::fingerprints).unwrap_or_default();
        let trusts_another = !mine.is_empty() && !mine.contains(&k.fingerprint.as_str());
        let (Ok(v), Some(names)) = (self.vault(), &self.mark_names) else { return false };
        let id = v.data.vault_id;
        let mut scopes: HashSet<String> = names.iter().flat_map(|n| self.settings.pin_scopes_of(id, n)).collect();
        let mut changed = false;
        // Another vault that lay at one of these paths, too, keeps the other key it trusts there.
        let here = self.pin_scopes();
        let is_another = |kept: KeptKey| kept.fingerprints().iter().any(|fingerprint| *fingerprint != k.fingerprint);
        let of_another = |s: &String| !here.contains(s) && self.settings.kept_key(s, k.kind, &k.host, k.port).is_some_and(is_another);
        let ask: Vec<String> = scopes.iter().filter(|s| trusts_another || !of_another(s)).cloned().collect();
        for scope in &ask {
            changed |= match trusts_another {
                true => self.settings.set_quick_connect_asks(scope, k.kind, &k.host, k.port, true),
                false => self.settings.ask_key_again(scope, k.kind, &k.host, k.port),
            };
        }
        // The file may have been opened by another path as well (a drive letter, a link), which
        // nothing ties to this one: the key goes there too. Another vault without `vault_id` that
        // trusts the same key at the same place then asks once as well. One with a `vault_id` of its
        // own that nothing ties to this one keeps the key: it is another vault for sure.
        let trusts_it = |id: &String| self.settings.key_pin(id, k.kind, &k.host, k.port) == Some(k.fingerprint.as_str());
        let of_a_vault_apart = |path: &str| {
            let ids = self.settings.baseline_scopes_at(crate::settings::path_of(path));
            ids.iter().any(|id| !id.starts_with('|') && !scopes.contains(id) && trusts_it(id))
        };
        let by_path = self.settings.key_pins.keys().chain(self.settings.personal.keys());
        let by_path: Vec<String> = by_path.filter(|s| s.starts_with('|') && !of_a_vault_apart(s)).cloned().collect();
        scopes.extend(by_path);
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
            stays: None,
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

    /// Like [`known_of_both_kinds`], with fingerprints as a server shows them.
    fn known_with_real_fingerprints(auth: impl Fn() -> AuthInput) -> [(Fixture, String, TrustKind, &'static str, String); 2] {
        const PUBLIC: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ/9QOeGVFhSWwJZ4o+0bA/hsRrUDw33xjJpl/XKkEfm";
        let ssh = hostkeys::fingerprint(&russh::keys::PublicKey::from_openssh(PUBLIC).unwrap());
        let cert = crate::rdp::cert::fingerprint(b"certificate");
        let of = |protocol, kind, algorithm, fingerprint: String| {
            let mut f = team();
            let id = f.svc.session_save(input("a", protocol, auth())).unwrap();
            trusted_by_the_user(&mut f, &id, kind, algorithm, &fingerprint);
            (f, id, kind, algorithm, fingerprint)
        };
        [of(Protocol::Ssh, TrustKind::SshHostKey, "ssh-ed25519", ssh), of(Protocol::Rdp, TrustKind::RdpCert, "x509", cert)]
    }

    type Respell = fn(&mut Vec<KnownHost>);
    /// A colleague spells the entry of a host in another way, or adds it once more like that.
    const SPELLINGS: [(&str, Respell); 7] = [
        ("hidden character in the host", |k| k[0].host = "host.\u{200B}example".into()),
        ("capitals", |k| k[0].host = "HOST.example".into()),
        ("blanks around the host", |k| k[0].host = "\u{3000}host.example ".into()),
        ("hidden character in the fingerprint", |k| k[0].fingerprint_sha256.push('\u{200B}')),
        ("blank before the fingerprint", |k| k[0].fingerprint_sha256.insert(0, ' ')),
        ("hidden character in the algorithm", |k| k[0].algorithm.push('\u{FEFF}')),
        ("twins", |k| {
            let twin = |host: &str| KnownHost { id: Uuid::new_v4(), host: host.into(), ..k[0].clone() };
            let twins = [twin("host.example\u{200B}"), KnownHost { algorithm: "rsa".into(), ..twin("Host.example") }];
            k.extend(twins);
        }),
    ];

    #[test]
    fn a_deleted_key_is_forgotten_however_its_entry_is_spelled() {
        for (how, respell) in SPELLINGS {
            for stored in [false, true] {
                let auth = || if stored { pw("pw1") } else { keep(AuthKind::None) };
                for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(auth) {
                    let case = format!("{how}, {kind:?}, stored password: {stored}");
                    let genuine = f.svc.known_host_question(&f.svc.known_hosts_list().unwrap()[0].id).unwrap();
                    known_hosts_written(&mut f, respell);
                    // It is the entry of this host all the same, for quick connects too.
                    for session in [Some(id.as_str()), None] {
                        assert_eq!(verdict(&f, session, kind, algorithm, &key), "trusted", "{case}, {session:?}");
                        assert_eq!(verdict(&f, session, kind, algorithm, "SHA256:evil"), "changed", "{case}, {session:?}");
                    }
                    // The question names what is deleted, and so does the page.
                    let entry = f.svc.known_hosts_list().unwrap().pop().unwrap();
                    assert_eq!((entry.host.as_str(), &entry.fingerprint), ("host.example", &key), "{case}");
                    let shown = f.svc.known_host_question(&entry.id).unwrap();
                    let algorithm_shown = shown.algorithm.clone();
                    assert_eq!(shown, KnownHostQuestion { id: shown.id, algorithm: algorithm_shown, ..genuine }, "{case}");
                    f.svc.known_host_delete(&shown).unwrap();
                    assert!(f.svc.known_hosts_raw().unwrap().is_empty(), "{case}");
                    for again in [false, true] {
                        if again {
                            reopened(&mut f);
                        }
                        for session in [Some(id.as_str()), None] {
                            assert_eq!(verdict(&f, session, kind, algorithm, &key), "asked", "{case}, {session:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_respelled_entry_is_trusted_and_replaced_like_any_other() {
        for (how, respell) in SPELLINGS {
            for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(|| keep(AuthKind::None)) {
                known_hosts_written(&mut f, respell);
                let entries = f.svc.known_hosts_raw().unwrap();
                trusted_by_the_user(&mut f, &id, kind, algorithm, &key);
                assert_eq!(f.svc.known_hosts_raw().unwrap(), entries, "{how}: known already");
                if kind == TrustKind::SshHostKey {
                    let another = f.svc.known_host_trust("host.example", 22, algorithm, "SHA256:new");
                    assert_eq!(another.unwrap_err().code, "input.invalid", "{how}");
                    continue;
                }
                f.svc.rdp_cert_trust("host.example", 3389, "SHA256:NEW").unwrap();
                let left: Vec<_> = f.svc.known_hosts_raw().unwrap().into_iter().map(|k| k.fingerprint_sha256).collect();
                assert_eq!(left, ["SHA256:NEW"], "{how}");
            }
        }
    }

    #[test]
    fn a_respelled_entry_deleted_in_conflict_is_forgotten_only_if_the_user_insists() {
        for (side, left) in [(rm_vault::Side::Theirs, "changed"), (rm_vault::Side::Mine, "asked")] {
            for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(|| keep(AuthKind::None)) {
                known_hosts_written(&mut f, |k| k[0].host = "HOST.example\u{200B}".into());
                swapped_on_disk(&f);
                let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
                assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
                assert_eq!(pinned(&f, &id), Some(key.clone()), "{kind:?}: not decided yet");
                let c = f.svc.vault_conflicts();
                f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side }]).unwrap();
                assert_eq!(verdict(&f, Some(&id), kind, algorithm, &key), left, "{kind:?} {side:?}");
            }
        }
    }

    /// A colleague writes the known hosts in the file; this PC does not know yet.
    fn written_on_disk(f: &Fixture, change: impl FnOnce(&mut Vec<KnownHost>)) {
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        change(&mut file.data.known_hosts);
        file.save().unwrap();
    }

    #[test]
    fn a_deleted_key_is_forgotten_although_the_save_brings_in_a_twin_of_its_entry() {
        type Write = fn(&mut Vec<KnownHost>);
        // The twin alone, or the entry itself was changed as well, so that the user has to decide.
        let twin: Write = |k| k.push(KnownHost { id: Uuid::new_v4(), host: "host.example\u{200B}".into(), ..k[0].clone() });
        let conflict: Write = |k| {
            let twin = |fingerprint_sha256: String, host: &str| KnownHost {
                id: Uuid::new_v4(),
                host: host.into(),
                fingerprint_sha256,
                ..k[0].clone()
            };
            let twins = [twin(k[0].fingerprint_sha256.clone(), "\u{200B}host.example"), twin("SHA256:evil".into(), "host.example ")];
            k.extend(twins);
            k[0].fingerprint_sha256 = "SHA256:evil".into();
        };
        for (write, twins) in [(twin, 1), (conflict, 2)] {
            for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(|| keep(AuthKind::None)) {
                written_on_disk(&f, write);
                let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
                let deleted = delete_known_host(&mut f.svc, &entry);
                if let [c] = &f.svc.vault_conflicts()[..] {
                    assert_eq!(deleted.unwrap_err().code, "vault.merge_conflict");
                    let pick = PickDto { kind: c.kind, key: c.key.clone(), side: rm_vault::Side::Mine };
                    f.svc.vault_resolve(vec![pick]).unwrap();
                } else {
                    deleted.unwrap();
                }
                assert_eq!(f.svc.known_hosts_raw().unwrap().len(), twins, "{kind:?}");
                for session in [Some(id.as_str()), None] {
                    let status = verdict(&f, session, kind, algorithm, &key);
                    assert_eq!(status, "asked", "{kind:?}, {twins} twins, {session:?}");
                }
            }
        }
    }

    #[test]
    fn the_question_before_a_delete_names_a_key_of_the_other_kind_that_stays_trusted() {
        for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(|| keep(AuthKind::None)) {
            known_hosts_written(&mut f, |k| {
                k[0].kind = if kind == TrustKind::RdpCert { TrustKind::SshHostKey } else { TrustKind::RdpCert };
            });
            let shown = f.svc.known_host_question(&f.svc.known_hosts_list().unwrap()[0].id).unwrap();
            assert_eq!(shown.stays.as_ref(), Some(&key), "{kind:?}");
            f.svc.known_host_delete(&shown).unwrap();
            assert_eq!(verdict(&f, Some(&id), kind, algorithm, &key), "trusted", "{kind:?}, as the question said");
            assert_eq!(verdict(&f, None, kind, algorithm, &key), "asked", "{kind:?}");
        }
    }

    #[test]
    fn the_question_before_a_delete_names_another_key_that_stays_trusted() {
        for (mut f, id, kind, algorithm, key) in known_with_real_fingerprints(|| keep(AuthKind::None)) {
            // Text that only reads like the fingerprint, or one that is another by one letter.
            let other_end = if key.ends_with('0') { "1" } else { "0" };
            for text in [key.replacen('A', "\u{410}", 1), format!("{}{other_end}", &key[..key.len() - 1])] {
                known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = text.clone());
                let shown = f.svc.known_host_question(&f.svc.known_hosts_list().unwrap()[0].id).unwrap();
                assert_eq!((&shown.fingerprint, shown.stays.as_ref()), (&text, Some(&key)), "{kind:?}");
                // It is what the user agrees to: this PC must not have trusted another one meanwhile.
                f.svc.pin_key(kind, "host.example", if kind == TrustKind::RdpCert { 3389 } else { 22 }, &text);
                assert_eq!(f.svc.known_host_delete(&shown).unwrap_err().code, "input.invalid");
                f.svc.pin_key(kind, "host.example", if kind == TrustKind::RdpCert { 3389 } else { 22 }, &key);
                f.svc.known_host_delete(&shown).unwrap();
                assert_eq!(verdict(&f, Some(&id), kind, algorithm, &key), "trusted", "{kind:?}, as the question said");
                planted(&mut f, false, algorithm, &key);
            }
        }
    }

    #[test]
    fn an_answer_counts_only_while_the_question_would_be_the_same() {
        let mut f = team();
        let mut save = |name: &str, protocol| f.svc.session_save(input(name, protocol, keep(AuthKind::None))).unwrap();
        let (ssh, rdp) = (save("ssh", Protocol::Ssh), save("rdp", Protocol::Rdp));
        let changed = |old: &str| HostKeyStatus::Changed { old_fingerprint: old.into(), changed_by: None };
        // While the question is open, another tab trusts the real key: for a session and a quick connect.
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:real").unwrap();
        for session in [Some(ssh.as_str()), None] {
            let mut yes = |fp: &str| f.svc.known_host_answered(session, "Host.example", 22, "ssh-ed25519", fp).unwrap();
            assert_eq!(yes("SHA256:evil"), changed("SHA256:real"), "{session:?}");
            assert_eq!(yes("SHA256:real"), HostKeyStatus::Trusted, "{session:?}");
        }
        assert_eq!(f.svc.known_hosts_raw().unwrap().len(), 1);
        // The session is gone, or another vault was opened: its list trusts nothing for it, but still refuses.
        let gone = Uuid::new_v4().to_string();
        let known = |f: &Fixture, fp: &str| f.svc.host_key_known(Some(&gone), "host.example", 22, "ssh-ed25519", fp).unwrap();
        assert_eq!(known(&f, "SHA256:real"), (HostKeyStatus::Unknown { other_algorithms_known: false }, false));
        assert_eq!(known(&f, "SHA256:evil").0, changed("SHA256:real"));

        // RDP: a yes to the first contact does not replace the certificate trusted meanwhile, one to the
        // question about that does.
        let first = f.svc.rdp_cert_known(Some(&rdp), "host.example", 3389).unwrap();
        let yes = |f: &mut Fixture, id: &str, fp: &str, shown| {
            f.svc.rdp_cert_answered(Some(id), "host.example", 3389, fp, shown).map_err(|e| e.code)
        };
        yes(&mut f, &rdp, "SHA256:REAL", &first).unwrap();
        // Nor if the session is gone by then: the question names the vault's certificate all the same.
        for id in [&rdp, &gone] {
            assert_eq!(yes(&mut f, id, "SHA256:EVIL", &first).unwrap_err(), "input.invalid");
            let known = f.svc.rdp_cert_known(Some(id), "host.example", 3389).unwrap();
            let not_in_vault = CertStatus::NotInVault { in_vault: "SHA256:REAL".into(), changed_by: None };
            assert_eq!(known.status("SHA256:EVIL"), not_in_vault);
        }
        yes(&mut f, &rdp, "SHA256:REAL", &first).unwrap();
        let second = f.svc.rdp_cert_known(Some(&rdp), "host.example", 3389).unwrap();
        yes(&mut f, &rdp, "SHA256:RENEWED", &second).unwrap();
        assert_eq!(certificates(&f), ["SHA256:RENEWED"]);
        // The session was deleted during the question: the same yes counts at the second login too.
        let third = f.svc.rdp_cert_known(Some(&gone), "host.example", 3389).unwrap();
        for _ in 0..2 {
            yes(&mut f, &gone, "SHA256:NEWER", &third).unwrap();
        }
        assert_eq!(certificates(&f), ["SHA256:NEWER"]);
        // Not for a session that is still there: this PC trusts another one for it.
        let first = f.svc.rdp_cert_known(None, "other.example", 3389).unwrap();
        trusted_by_the_user(&mut f, &rdp, TrustKind::RdpCert, "x509", "SHA256:MINE");
        known_hosts_written(&mut f, |k| {
            k.iter_mut().filter(|k| k.kind == TrustKind::RdpCert).for_each(|k| k.fingerprint_sha256 = "SHA256:THEIRS".into())
        });
        assert_eq!(yes(&mut f, &rdp, "SHA256:THEIRS", &first).unwrap_err(), "input.invalid");

        // A locked vault says nothing about the key: only saving it fails.
        f.svc.vault_lock();
        let late = f.svc.known_host_answered(Some(&ssh), "host.example", 22, "ssh-ed25519", "SHA256:x").unwrap_err();
        assert_eq!(late.code, "vault.locked");
        assert_eq!(yes(&mut f, &rdp, "SHA256:X", &first).unwrap_err(), "vault.locked");
    }

    /// The fingerprints of the certificates in the vault.
    fn certificates(f: &Fixture) -> Vec<String> {
        let known = f.svc.known_hosts_raw().unwrap().into_iter();
        known.filter(|k| k.kind == TrustKind::RdpCert).map(|k| k.fingerprint_sha256).collect()
    }

    #[test]
    fn a_yes_counts_for_every_login_of_its_connection_unless_the_vault_changes() {
        // The server renewed its certificate, and the save after the user's yes fails and is undone.
        let mut f = team();
        let rdp = f.svc.session_save(input("rdp", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        trusted_by_the_user(&mut f, &rdp, TrustKind::RdpCert, "x509", "SHA256:OLD");
        let shown = f.svc.rdp_cert_known(Some(&rdp), "host.example", 3389).unwrap();
        assert!(matches!(shown.status("SHA256:NEW"), CertStatus::Changed { .. }));
        let bak = rm_vault::store::bak_path(&f.path());
        let _ = std::fs::remove_file(&bak);
        std::fs::create_dir_all(bak.join("in the way")).unwrap();
        let answered =
            |f: &mut Fixture| f.svc.rdp_cert_answered(Some(&rdp), "host.example", 3389, "SHA256:NEW", &shown).map_err(|e| e.code);
        assert_eq!(answered(&mut f), Err("vault.io".into()));
        assert_eq!(certificates(&f), ["SHA256:OLD"]);
        // The connection goes on, so this PC trusts it, and comes back with the password.
        f.svc.session_key_seen(&rdp, TrustKind::RdpCert, "host.example", 3389, "SHA256:NEW").unwrap();
        assert_eq!(answered(&mut f), Err("vault.io".into()), "the same yes, still not saved");
        std::fs::remove_dir_all(&bak).unwrap();
        // One that a colleague put there since was not in the question.
        known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:THEIRS".into());
        assert_eq!(answered(&mut f), Err("input.invalid".into()));
        assert_eq!(certificates(&f), ["SHA256:THEIRS"]);
        known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:OLD".into());
        answered(&mut f).unwrap();
        assert_eq!(certificates(&f), ["SHA256:NEW"]);
        answered(&mut f).unwrap();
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
                let on_disk = std::fs::read_to_string(f.data_dir.join("settings.json")).unwrap();
                assert_eq!(on_disk.contains("SHA256:a"), left.is_some());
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
                let asks = f.svc.asks_again(TrustKind::SshHostKey, "host.example", 22);
                assert_eq!(asks, Some(vec![]), "{case}, before the delete: {step_first}");
            }
        }
    }

    /// Somebody writes another key for the server of the first entry into the vault (`first`: in
    /// front of the others).
    fn planted(f: &mut Fixture, first: bool, algorithm: &str, fingerprint: &str) {
        let port = f.svc.session_get(&f.svc.tree().unwrap().sessions[0].id).unwrap().summary.port;
        let kind = if port == 3389 { TrustKind::RdpCert } else { TrustKind::SshHostKey };
        known_hosts_written(f, |k| {
            let at = if first { 0 } else { k.len() };
            let entry = KnownHost {
                id: Uuid::new_v4(),
                host: "host.example".into(),
                port,
                kind,
                algorithm: algorithm.into(),
                fingerprint_sha256: fingerprint.into(),
                added_ms: 0,
                modified_by: Some("kollege@pc2".into()),
            };
            k.insert(at, entry);
        });
    }

    #[test]
    fn a_deleted_key_does_not_hand_its_trust_to_another_entry_of_the_host() {
        let of_ssh = [(Protocol::Ssh, "ssh-ed25519"), (Protocol::Ssh, "ecdsa-sha2-nistp256"), (Protocol::Rdp, "x509")];
        // The other entry is in the vault before the delete (in front of the genuine one, or behind
        // it), or gets there afterwards.
        for (when, first) in [("before", true), ("before", false), ("after", false)] {
            for (protocol, algorithm) in of_ssh {
                for auth in [keep(AuthKind::None), pw("pw1")] {
                    let case = format!("{protocol:?} {algorithm} {:?}, {when} the delete, in front: {first}", auth.kind);
                    let mut f = team();
                    let id = f.svc.session_save(input("a", protocol, auth)).unwrap();
                    let (kind, own) = match protocol {
                        Protocol::Rdp => (TrustKind::RdpCert, "x509"),
                        _ => (TrustKind::SshHostKey, "ssh-ed25519"),
                    };
                    trusted_by_the_user(&mut f, &id, kind, own, "SHA256:a");
                    if when == "before" {
                        planted(&mut f, first, algorithm, "SHA256:evil");
                        assert_eq!(verdict(&f, Some(&id), kind, algorithm, "SHA256:evil"), "changed", "{case}");
                    }
                    let entry = f.svc.known_hosts_list().unwrap().into_iter().find(|k| k.fingerprint == "SHA256:a").unwrap().id;
                    delete_known_host(&mut f.svc, &entry).unwrap();
                    if when == "after" {
                        planted(&mut f, first, algorithm, "SHA256:evil");
                    }
                    reopened(&mut f);
                    // Asked, and in a way the user can answer; a quick connect asks as well.
                    for session in [Some(id.as_str()), None] {
                        assert_eq!(verdict(&f, session, kind, algorithm, "SHA256:evil"), "asked", "{case}, {session:?}");
                    }
                    // A yes counts for good, and only for this key.
                    trusted_by_the_user(&mut f, &id, kind, algorithm, "SHA256:evil");
                    reopened(&mut f);
                    for session in [Some(id.as_str()), None] {
                        assert_eq!(verdict(&f, session, kind, algorithm, "SHA256:evil"), "trusted", "{case}, {session:?}");
                    }
                    known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:third".into());
                    assert_eq!(verdict(&f, Some(&id), kind, algorithm, "SHA256:third"), "changed", "{case}");
                }
            }
        }
    }

    #[test]
    fn a_yes_to_a_quick_connect_after_a_delete_counts_for_good() {
        for (mut f, id, kind, entry) in known_of_both_kinds() {
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            planted(&mut f, false, &algorithm, "SHA256:evil");
            delete_known_host(&mut f.svc, &entry).unwrap();
            match kind {
                TrustKind::SshHostKey => f.svc.known_host_trust("Host.Example", 22, &algorithm, "SHA256:evil").unwrap(),
                TrustKind::RdpCert => f.svc.rdp_cert_trust("Host.Example", 3389, "SHA256:evil").unwrap(),
            }
            for session in [Some(id.as_str()), None] {
                assert_eq!(verdict(&f, session, kind, &algorithm, "SHA256:evil"), "trusted", "{kind:?}, {session:?}");
            }
        }
    }

    #[test]
    fn a_quick_connect_asks_after_a_delete_also_where_this_pc_trusts_another_key() {
        // A quick connect goes by the vault's list alone, whatever this PC trusts there.
        for yes_in in ["a quick connect", "a session"] {
            for (mut f, id, kind, _) in known_of_both_kinds() {
                let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
                let port = if kind == TrustKind::RdpCert { 3389 } else { 22 };
                // The user deletes the entry a colleague put in place of theirs, then there is another.
                known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:b".into());
                let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
                delete_known_host(&mut f.svc, &entry).unwrap();
                planted(&mut f, false, &algorithm, "SHA256:evil");
                // A session that connects to the genuine server says nothing about the vault's list.
                f.svc.session_key_seen(&id, kind, "host.example", port, "SHA256:a").unwrap();
                f.svc.vault_lock();
                let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
                file.data.vault_id = Some(Uuid::new_v4());
                file.save().unwrap();
                f.svc.vault_open(&f.path(), "master").unwrap();
                let of = |f: &Fixture, session| verdict(f, session, kind, &algorithm, "SHA256:evil");
                assert_eq!((of(&f, None), of(&f, Some(&id))), ("asked", "changed"), "{kind:?}");
                // Until the user trusts one. A yes to a quick connect changes nothing for the sessions.
                let later = if yes_in == "a quick connect" {
                    match kind {
                        TrustKind::SshHostKey => f.svc.known_host_trust("Host.Example", port, &algorithm, "SHA256:evil").unwrap(),
                        TrustKind::RdpCert => f.svc.rdp_cert_trust("Host.Example", port, "SHA256:evil").unwrap(),
                    }
                    "changed"
                } else {
                    match kind {
                        TrustKind::SshHostKey => {
                            let shown = f.svc.session_trust_key_question(&id, "SHA256:evil").unwrap();
                            f.svc.session_trust_key(&id, "SHA256:evil", &shown).unwrap();
                        }
                        TrustKind::RdpCert => trusted_by_the_user(&mut f, &id, kind, &algorithm, "SHA256:evil"),
                    }
                    "trusted"
                };
                reopened(&mut f);
                assert_eq!((of(&f, None), of(&f, Some(&id))), ("trusted", later), "{kind:?}, a yes in {yes_in}");
            }
        }
    }

    #[test]
    fn a_delete_leaves_the_key_another_vault_trusts_there() {
        // The first vault was moved to an archive, and a new one made in its place: both know the
        // server, with different keys. Of the new one this PC may know several (`unsure`).
        let cases = known_of_both_kinds().into_iter().zip([false; 2]).chain(known_of_both_kinds().into_iter().zip([true; 2]));
        for ((mut f, _, kind, entry), unsure) in cases {
            let protocol = if kind == TrustKind::RdpCert { Protocol::Rdp } else { Protocol::Ssh };
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            let archive = f.vault_dir.join("archive.rmvault");
            f.svc.vault_lock();
            std::fs::rename(f.path(), &archive).unwrap();
            f.svc.vault_create(&f.path(), "master").unwrap();
            let id = f.svc.session_save(input("b", protocol, pw("pw1"))).unwrap();
            trusted_by_the_user(&mut f, &id, kind, &algorithm, "SHA256:b");
            for scope in f.svc.pin_scopes().iter().filter(|_| unsure) {
                f.svc.settings.set_key_pin(scope, kind, "host.example", protocol.default_port(), "ask SHA256:b SHA256:c");
            }
            f.svc.vault_open(&archive, "master").unwrap();
            delete_known_host(&mut f.svc, &entry).unwrap();
            f.svc.vault_open(&f.path(), "master").unwrap();
            for session in [Some(id.as_str()), None] {
                let expected = if unsure { "asked" } else { "trusted" };
                assert_eq!(verdict(&f, session, kind, &algorithm, "SHA256:b"), expected, "{kind:?}, {session:?}");
            }
            // Nor does a colleague's swap pass for a first contact there.
            known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:evil".into());
            assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), "changed", "{kind:?}");
        }
    }

    #[test]
    fn a_delete_leaves_a_vault_alone_that_never_had_to_do_with_this_one() {
        // Both trust the same key. The other one got the team upgrade on this PC, or was made where
        // an earlier one had been.
        for upgraded in [true, false] {
            for (mut f, _, kind, entry) in known_of_both_kinds() {
                let protocol = if kind == TrustKind::RdpCert { Protocol::Rdp } else { Protocol::Ssh };
                let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
                let other = f.vault_dir.join("other.rmvault");
                f.svc.vault_lock();
                if upgraded {
                    UnlockedVault::create(&other, "master", KdfParams::MIN).unwrap();
                    f.svc.vault_open(&other, "master").unwrap();
                    f.svc.vault_save().unwrap_err();
                    f.svc.vault_team_upgrade(true).unwrap();
                } else {
                    f.svc.vault_create(&other, "master").unwrap();
                    f.svc.vault_lock();
                    std::fs::rename(&other, f.vault_dir.join("earlier.rmvault")).unwrap();
                    f.svc.vault_create(&other, "master").unwrap();
                }
                let id = f.svc.session_save(input("b", protocol, keep(AuthKind::None))).unwrap();
                trusted_by_the_user(&mut f, &id, kind, &algorithm, "SHA256:a");
                f.svc.vault_open(&f.path(), "master").unwrap();
                delete_known_host(&mut f.svc, &entry).unwrap();
                f.svc.vault_open(&other, "master").unwrap();
                let case = format!("{kind:?}, upgraded: {upgraded}");
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:a"), "trusted", "{case}");
                known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:evil".into());
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), "changed", "{case}");
            }
        }
    }

    #[test]
    fn a_deleted_key_of_a_jump_does_not_hand_its_trust_to_another_entry() {
        let mut f = team();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = f.svc.session_save(v).unwrap();
        trusted_by_the_user(&mut f, &jump, TrustKind::SshHostKey, "ssh-ed25519", "SHA256:a");
        let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut f.svc, &entry).unwrap();
        let tunnel = |f: &Fixture| f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap();
        assert_eq!((tunnel(&f).confirmed_key, tunnel(&f).ask_again), (None, Some(vec![])));
        trusted_by_the_user(&mut f, &jump, TrustKind::SshHostKey, "ssh-ed25519", "SHA256:b");
        assert_eq!((tunnel(&f).confirmed_key.as_deref(), tunnel(&f).ask_again), (Some("SHA256:b"), None));
    }

    #[test]
    fn a_key_deleted_before_this_pc_met_it_is_asked_about_too() {
        for protocol in [Protocol::Ssh, Protocol::Rdp] {
            let mut f = team();
            let id = f.svc.session_save(input("a", protocol, pw("pw1"))).unwrap();
            let (kind, algorithm) = match protocol {
                Protocol::Rdp => (TrustKind::RdpCert, "x509"),
                _ => (TrustKind::SshHostKey, "ssh-ed25519"),
            };
            planted(&mut f, false, algorithm, "SHA256:evil");
            assert_eq!(verdict(&f, Some(&id), kind, algorithm, "SHA256:evil"), "trusted", "the vault's list decides");
            known_hosts_written(&mut f, |k| {
                k.push(KnownHost { fingerprint_sha256: "SHA256:a".into(), id: Uuid::new_v4(), ..k[0].clone() })
            });
            let entry = f.svc.known_hosts_list().unwrap().into_iter().find(|k| k.fingerprint == "SHA256:a").unwrap().id;
            delete_known_host(&mut f.svc, &entry).unwrap();
            assert_eq!(verdict(&f, Some(&id), kind, algorithm, "SHA256:evil"), "asked", "{protocol:?}");
        }
    }

    #[test]
    fn a_connection_from_before_the_delete_does_not_bring_the_trust_back() {
        for (mut f, id, kind, entry) in known_of_both_kinds() {
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            planted(&mut f, false, &algorithm, "SHA256:evil");
            delete_known_host(&mut f.svc, &entry).unwrap();
            // It was checked against the list of before, and is told only now.
            let port = if kind == TrustKind::RdpCert { 3389 } else { 22 };
            for fingerprint in ["SHA256:a", "SHA256:evil"] {
                f.svc.session_key_seen(&id, kind, "host.example", port, fingerprint).unwrap();
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), "asked", "{kind:?} {fingerprint}");
            }
        }
    }

    #[test]
    fn a_deleted_key_is_asked_about_at_every_path_and_id_of_the_vault() {
        let id_written = |f: &Fixture, id| {
            let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
            file.data.vault_id = id;
            file.save().unwrap();
        };
        for what in ["moved", "another id", "another id while open", "no id"] {
            for (mut f, id, kind, entry) in known_of_both_kinds() {
                let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
                planted(&mut f, false, &algorithm, "SHA256:evil");
                delete_known_host(&mut f.svc, &entry).unwrap();
                let mut path = f.path();
                if what == "another id while open" {
                    id_written(&f, Some(Uuid::new_v4()));
                    f.take_over();
                } else {
                    f.svc.vault_lock();
                    match what {
                        "moved" => {
                            path = f.vault_dir.join("moved.rmvault");
                            std::fs::rename(f.path(), &path).unwrap();
                        }
                        "another id" => id_written(&f, Some(Uuid::new_v4())),
                        _ => id_written(&f, None),
                    }
                    f.svc.vault_open(&path, "master").unwrap();
                }
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), "asked", "{kind:?}: {what}");
            }
        }
    }

    #[test]
    fn a_deleted_key_is_asked_about_also_where_a_session_still_holds_an_older_one() {
        for (mut f, a, kind, _) in known_of_both_kinds() {
            let protocol = f.svc.session_get(&a).unwrap().summary.protocol;
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            // `b` met only the first key, `c` the new one as well.
            let mut session = |name: &str| {
                let id = f.svc.session_save(input(name, protocol, pw("pw1"))).unwrap();
                f.svc.session_key_seen(&id, kind, "host.example", protocol.default_port(), "SHA256:a").unwrap();
                id
            };
            let (b, c) = (session("b"), session("c"));
            new_key_accepted(&mut f, &c, kind, "SHA256:new");
            let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
            delete_known_host(&mut f.svc, &entry).unwrap();
            planted(&mut f, false, &algorithm, "SHA256:a");
            for session in [&a, &b, &c] {
                assert_eq!(verdict(&f, Some(session), kind, &algorithm, "SHA256:a"), "asked", "{kind:?}");
            }
        }
    }

    #[test]
    fn a_key_whose_delete_was_not_saved_is_not_asked_about() {
        use rm_vault::Side;
        // In conflict until the user decides: theirs, or the delete after all.
        for (side, later) in [(Side::Theirs, "changed"), (Side::Mine, "asked")] {
            for (mut f, id, kind, entry) in known_of_both_kinds() {
                let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
                swapped_on_disk(&f);
                assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:a"), "trusted", "{kind:?}: not decided yet");
                let c = f.svc.vault_conflicts();
                f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side }]).unwrap();
                if side == Side::Mine {
                    planted(&mut f, false, &algorithm, "SHA256:evil");
                }
                assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), later, "{kind:?} {side:?}");
            }
        }
    }

    #[test]
    fn a_key_deleted_while_the_file_was_gone_is_asked_about_whatever_a_colleague_did() {
        for (mut f, id, kind, entry) in known_of_both_kinds() {
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            let parked = f.vault_dir.join("parked");
            std::fs::rename(f.path(), &parked).unwrap(); // USB stick pulled
            assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.missing");
            std::fs::rename(&parked, f.path()).unwrap();
            swapped_on_disk(&f);
            assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.merge_conflict");
            let c = f.svc.vault_conflicts();
            f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side: rm_vault::Side::Theirs }]).unwrap();
            assert_eq!(verdict(&f, Some(&id), kind, &algorithm, "SHA256:evil"), "asked", "{kind:?}");
        }
    }

    #[test]
    fn a_delete_the_user_insists_on_counts_also_where_another_entry_of_the_host_stays() {
        // The key the colleague changed is the first one of the host in the file: a merge goes by it.
        let mut f = team();
        let id = f.svc.session_save(input("a", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        trusted_by_the_user(&mut f, &id, TrustKind::SshHostKey, "ssh-ed25519", "SHA256:a");
        planted(&mut f, false, "ecdsa-sha2-nistp256", "SHA256:evil");
        let mut b = kollege(&f);
        let before = b.snapshot().unwrap();
        b.vault_mut().unwrap().data.known_hosts[0].fingerprint_sha256 = "SHA256:theirs".into();
        b.commit(before).unwrap();
        let entry = f.svc.known_hosts_list().unwrap().into_iter().find(|k| k.fingerprint == "SHA256:a").unwrap().id;
        assert_eq!(delete_known_host(&mut f.svc, &entry).unwrap_err().code, "vault.merge_conflict");
        let c = f.svc.vault_conflicts();
        f.svc.vault_resolve(vec![PickDto { kind: c[0].kind, key: c[0].key.clone(), side: rm_vault::Side::Mine }]).unwrap();
        let left: Vec<_> = f.svc.known_hosts_raw().unwrap().into_iter().map(|k| k.fingerprint_sha256).collect();
        assert_eq!(left, ["SHA256:evil"]);
        assert_eq!(pinned(&f, &id), None, "the deleted key");
        assert_eq!(verdict(&f, Some(&id), TrustKind::SshHostKey, "ecdsa-sha2-nistp256", "SHA256:evil"), "asked");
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
