//! Stored secrets only to confirmed targets (M5), trusted host keys and stored logins.

use super::*;

impl VaultService {
    //
    // A stored password, key or central entry goes only to a target this PC confirmed: the
    // binding (target + source of the secret) recorded in its own settings. What counts as
    // "own" is that record, never `modified_by`: anybody with the master password can write
    // any name there.

    pub(super) fn session_by_id(&self, id: Uuid) -> Res<&Session> {
        self.vault()?.data.sessions.iter().find(|s| s.id == id).ok_or_else(CommandError::session_not_found)
    }

    /// Where the stored secret of `s` comes from.
    fn secret_source(&self, s: &Session) -> SecretSource {
        match &s.auth {
            Auth::Password { password } if !password.is_empty() => SecretSource::Own,
            Auth::Key { private_key, .. } if !private_key.is_empty() => SecretSource::Own,
            Auth::Credential { id } if self.vault().is_ok_and(|v| v.data.credential(*id).is_some()) => SecretSource::Credential(*id),
            _ => SecretSource::None,
        }
    }

    /// The SSH session `id` that a VNC session tunnels through, if it still exists.
    pub(super) fn jump_session(&self, id: Uuid) -> Option<&Session> {
        self.vault().ok()?.data.sessions.iter().find(|j| j.id == id && j.protocol == Protocol::Ssh)
    }

    /// Where `s` points its stored secret now (without a fingerprint).
    pub(super) fn binding_now(&self, s: &Session) -> Binding {
        let tunnel = s.options.vnc_tunnel.filter(|_| s.protocol == Protocol::Vnc);
        Binding {
            host: hostkeys::normalize_host(&s.host),
            port: s.port,
            protocol: Some(s.protocol),
            username: self.login_name(s).filter(|u| !u.is_empty()),
            secret: self.secret_source(s),
            tunnel,
            jump: tunnel.and_then(|t| self.jump_session(t)).map(|j| Jump {
                host: hostkeys::normalize_host(&j.host),
                port: j.port,
                username: self.login_name(j).filter(|u| !u.is_empty()),
            }),
            vm: s.options.hyperv_vm.as_deref().filter(|_| s.protocol == Protocol::HyperV).map(normalize_vm),
            fingerprint: None,
        }
    }

    /// The binding this PC confirmed for session `id` of the open vault.
    fn confirmed(&self, id: Uuid) -> Option<&Binding> {
        self.settings.binding(self.bound_scope.as_deref()?, id)
    }

    /// Did this PC record session `id` at `target` (M5; also without a stored secret)?
    pub(super) fn recorded_at(&self, id: Uuid, target: &AckedTarget) -> bool {
        self.confirmed(id).is_some_and(|b| b.host == target.host && b.port == target.port && b.protocol == Some(target.protocol))
    }

    /// May the stored secret of `s` go where it points now? Without a stored secret it
    /// goes nowhere; otherwise only to exactly the binding this PC confirmed.
    pub(super) fn may_send(&self, s: &Session) -> bool {
        let now = self.binding_now(s);
        now.secret == SecretSource::None || self.confirmed(s.id).is_some_and(|c| c.same_target(&now))
    }

    /// The jump server this PC recorded for session `id` while it tunnelled through `tunnel`.
    pub(super) fn recorded_jump(&self, id: Uuid, tunnel: Option<Uuid>) -> Option<Jump> {
        self.confirmed(id).filter(|c| c.tunnel == tunnel).and_then(|c| c.jump.clone())
    }

    /// Does `s` stay confirmed with an own change? Like [`Self::may_send`], but a VNC session
    /// without a stored secret, which nothing asks about, only with the jump server recorded
    /// for it: else a password it gets later would go through one the user never saw.
    pub(super) fn stays_confirmed(&self, s: &Session) -> bool {
        let now = self.binding_now(s);
        self.may_send(s) && (now.jump.is_none() || self.recorded_jump(s.id, now.tunnel) == now.jump)
    }

    /// The sessions whose stored secrets a connection of `s` uses: `s`, and for VNC the SSH
    /// session it tunnels through (if it still exists).
    fn secret_chain<'a>(&'a self, s: &'a Session) -> Vec<&'a Session> {
        let jump = s.options.vnc_tunnel.filter(|_| s.protocol == Protocol::Vnc).and_then(|t| self.jump_session(t));
        std::iter::once(s).chain(jump).collect()
    }

    /// The first session of the chain of `s` whose secret may not go out, with its binding now.
    fn first_unconfirmed<'a>(&'a self, s: &'a Session) -> Option<(&'a Session, Binding)> {
        self.secret_chain(s).into_iter().find(|x| !self.may_send(x)).map(|x| (x, self.binding_now(x)))
    }

    /// `b` for the confirmation dialog: names instead of ids; the UI words it.
    fn describe(&self, b: &Binding) -> TargetDto {
        let data = self.vault().ok().map(|v| &v.data);
        let (secret_kind, secret_name) = match &b.secret {
            SecretSource::Own => (SecretKind::Own, None),
            SecretSource::Credential(id) => (SecretKind::Credential, data.and_then(|d| d.credential(*id)).map(|c| c.name.clone())),
            SecretSource::None => (SecretKind::None, None),
        };
        TargetDto {
            host: b.host.clone(),
            port: b.port,
            username: b.username.clone(),
            protocol: b.protocol,
            secret_kind,
            secret_name,
            tunnel_name: b.tunnel.and_then(|t| data?.sessions.iter().find(|s| s.id == t).map(|s| s.name.clone())),
            tunnel_target: b.jump.clone(),
            vm: b.vm.clone(),
        }
    }

    /// What `session_confirm_target` needs back to confirm binding `b` of `session`: a hash
    /// of all of it, ids included (the names shown may repeat; the ids do not).
    fn target_token(session: Uuid, b: &Binding) -> String {
        use sha2::{Digest, Sha256};
        let b = Binding { fingerprint: None, ..b.clone() };
        let bytes = serde_json::to_vec(&(session, b)).unwrap_or_default();
        Sha256::digest(bytes).iter().map(|x| format!("{x:02x}")).collect()
    }

    /// What this PC is asked about `s`, which points its secret at `now`.
    fn target_change(&self, s: &Session, now: &Binding) -> TargetChange {
        let old = self.confirmed(s.id);
        // Only its tunnel session points elsewhere: who changed that one is asked about.
        let only_jump = old.is_some_and(|b| Binding { jump: now.jump.clone(), ..b.clone() }.same_target(now));
        let changed = now.tunnel.filter(|_| only_jump).and_then(|t| self.jump_session(t)).unwrap_or(s);
        TargetChange {
            by: changed.modified_by.clone().unwrap_or_else(|| "?".into()),
            old: old.map(|b| self.describe(b)),
            new: self.describe(now),
            token: Self::target_token(s.id, now),
        }
    }

    /// `session.target_unconfirmed` for `s`, which points its secret at `now`.
    fn target_unconfirmed(&self, s: &Session, now: &Binding) -> CommandError {
        CommandError::target_unconfirmed(self.target_change(s, now))
    }

    /// M5, one check for every protocol: may the stored secrets of session `session_id` go
    /// where it points now? `Ok` if it uses none, or this PC confirmed exactly this binding
    /// (the fingerprint does not count). Else `session.target_unconfirmed { by, old, new }`.
    /// A VNC session's own binding holds where its SSH tunnel logs in, also when the tunnel
    /// session has no stored secret (agent, none). The tunnel session's own secret is checked
    /// too, after it; if only that one is unconfirmed, it is reported.
    pub fn check_binding(&self, session_id: Uuid) -> Res<()> {
        self.check_session(self.session_by_id(session_id)?)
    }

    /// [`Self::check_binding`] of the record `s` itself.
    pub(super) fn check_session(&self, s: &Session) -> Res<()> {
        match self.first_unconfirmed(s) {
            Some((x, now)) => Err(self.target_unconfirmed(x, &now)),
            None => Ok(()),
        }
    }

    /// This PC confirms `now` for `session`. The fingerprint it trusted stays while host, port
    /// and kind of key do. Returns whether anything changed (not saved yet).
    fn confirm_binding(&mut self, session: Uuid, mut now: Binding) -> bool {
        let Some(scope) = self.bound_scope.clone() else { return false };
        now.fingerprint = self
            .settings
            .binding(&scope, session)
            .filter(|old| now.protocol.is_some_and(|p| Self::same_server(old, hostkeys::trust_kind(p), &now.host, now.port)))
            .and_then(|old| old.fingerprint.clone());
        self.settings.set_binding(&scope, session, now)
    }

    /// An own change was saved, or waits in memory: each session is confirmed where its change
    /// pointed it (`expected`, taken before saving), if it is like that in memory now. A
    /// colleague's change merged in meanwhile is not confirmed with it. The jump server of a
    /// VNC session is part of another one: the expected one is recorded, and if another one is
    /// there now, the next connect asks about that alone. Not reported if the settings cannot
    /// be written: the vault change stands on its own.
    pub(super) fn confirm_saved(&mut self, expected: Vec<(Uuid, Binding)>) {
        let mut changed = false;
        for (id, e) in expected {
            let Ok(s) = self.session_by_id(id) else { continue };
            let now = self.binding_now(s);
            if now.same_target(&Binding { jump: now.jump.clone(), ..e.clone() }) {
                changed |= self.confirm_binding(id, e);
            }
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// Of `ids`, the sessions whose stored secrets may go out now ([`Self::stays_confirmed`]).
    /// An own change that keeps their targets (merging into an entry, another user name in an
    /// entry) keeps them confirmed; one this PC was asked about stays unconfirmed.
    pub(super) fn sendable(&self, ids: impl IntoIterator<Item = Uuid>) -> Vec<Uuid> {
        ids.into_iter().filter(|id| self.session_by_id(*id).is_ok_and(|s| self.stays_confirmed(s))).collect()
    }

    /// `ids` and the VNC sessions that tunnel through one of them: another host or user name
    /// of a tunnel session is another target of those as well.
    pub(super) fn with_tunnelled(&self, ids: impl IntoIterator<Item = Uuid>) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = ids.into_iter().collect();
        let Ok(v) = self.vault() else { return ids };
        let through = |s: &&Session| s.protocol == Protocol::Vnc && s.options.vnc_tunnel.is_some_and(|t| ids.contains(&t));
        let tunnelled: Vec<Uuid> = v.data.sessions.iter().filter(through).map(|s| s.id).collect();
        ids.extend(tunnelled);
        ids
    }

    /// The bindings of `ids` in memory now.
    pub(super) fn bindings_now(&self, ids: &[Uuid]) -> Vec<(Uuid, Binding)> {
        ids.iter().filter_map(|id| Some((*id, self.binding_now(self.session_by_id(*id).ok()?)))).collect()
    }

    /// "Senden und merken": this PC confirms the target `check_binding` reported for session
    /// `session_id` (its own, or its VNC tunnel's). `token` is the one that report carried:
    /// another target there now (changed again while the user looked) is reported again with
    /// its own token, nothing confirmed. Nothing to confirm: `Ok`.
    pub fn session_confirm_target(&mut self, session_id: &str, token: &str) -> Res<()> {
        let s = self.session(session_id)?;
        let Some((x, now)) = self.first_unconfirmed(s) else { return Ok(()) };
        if Self::target_token(x.id, &now) != token {
            return Err(self.target_unconfirmed(x, &now));
        }
        let id = x.id;
        if self.confirm_binding(id, now) {
            self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        }
        Ok(())
    }

    /// What the core's own question before [`Self::session_confirm_target`] shows, checked the
    /// same way (a wrong token: `session.target_unconfirmed` with the current one), nothing
    /// changed. `None`: nothing to confirm (any more).
    pub fn session_confirm_target_question(&self, session_id: &str, token: &str) -> Res<Option<TargetChange>> {
        let s = self.session(session_id)?;
        let Some((x, now)) = self.first_unconfirmed(s) else { return Ok(None) };
        if Self::target_token(x.id, &now) != token {
            return Err(self.target_unconfirmed(x, &now));
        }
        Ok(Some(self.target_change(x, &now)))
    }

    /// "Vertrauen" in the "Host-Schlüssel geändert" dialog of an SSH (or SFTP) session, when
    /// the change was the vault's (`changedBy` set, M5), after the core's own question
    /// `shown` ([`Self::session_trust_key_question`]): this PC pins exactly `fingerprint`, the
    /// new key that question showed, as the one it trusts for the session's target. Allowed
    /// when the vault trusts exactly that key there, or has no key for that target any more.
    /// Refused (`input.invalid`): another key in the vault, a fingerprint that is no SSH
    /// fingerprint, another protocol, a session pointing elsewhere now, or anything the question
    /// showed that is not so any more (the vault changed while it was open). Only the local
    /// settings change; nothing is confirmed about where the secret goes.
    pub fn session_trust_key(&mut self, session_id: &str, fingerprint: &str, shown: &TrustKeyQuestion) -> Res<()> {
        let trust = self.key_trust(session_id, fingerprint)?;
        if trust.question != *shown {
            return Err(CommandError::invalid());
        }
        let TrustKeyQuestion { host, port, .. } = &trust.question;
        let mut changed = self.pin_key(TrustKind::SshHostKey, host, *port, fingerprint);
        changed |= self.quick_connect_answered(TrustKind::SshHostKey, host, *port);
        if let Some(b) = trust.binding {
            changed |= self.settings.set_binding(&trust.scope, trust.session, b);
        }
        if changed {
            self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        }
        Ok(())
    }

    /// What the core's own question before [`Self::session_trust_key`] names, checked the same
    /// way, nothing changed.
    pub fn session_trust_key_question(&self, session_id: &str, fingerprint: &str) -> Res<TrustKeyQuestion> {
        Ok(self.key_trust(session_id, fingerprint)?.question)
    }

    /// The check behind [`Self::session_trust_key`] and the binding it would keep, if this PC
    /// confirmed one for the session's target. Without one (no stored secret, or a target this
    /// PC was asked about) there must be a key it trusted there, be it one of several: else nothing
    /// has changed.
    fn key_trust(&self, session_id: &str, fingerprint: &str) -> Res<KeyTrust> {
        let s = self.session(session_id)?;
        if hostkeys::trust_kind(s.protocol) != Some(TrustKind::SshHostKey) || !hostkeys::is_ssh_fingerprint(fingerprint) {
            return Err(CommandError::invalid());
        }
        let (id, host, port) = (s.id, hostkeys::normalize_host(&s.host), s.port);
        let Some(scope) = self.bound_scope.clone() else { return Err(CommandError::invalid()) };
        let binding = self.settings.binding(&scope, id).filter(|b| Self::same_server(b, Some(TrustKind::SshHostKey), &host, port));
        let mine = self.kept_key(TrustKind::SshHostKey, &host, port).map(KeptKey::fingerprints);
        if binding.is_none() && mine.unwrap_or_default().is_empty() {
            return Err(CommandError::invalid());
        }
        let binding = binding.map(|b| Binding { fingerprint: Some(fingerprint.to_string()), ..b.clone() });
        let entries: Vec<&KnownHost> =
            self.vault()?.data.known_hosts.iter().filter(|k| hostkeys::is_entry_of(k, TrustKind::SshHostKey, &host, port)).collect();
        let entry = entries.iter().find(|k| hostkeys::fingerprint_of(k) == fingerprint);
        if entry.is_none() && !entries.is_empty() {
            return Err(CommandError::invalid());
        }
        let question = TrustKeyQuestion {
            host,
            port,
            changed_by: entry.and_then(|k| k.modified_by.clone()).unwrap_or_else(|| hostkeys::UNKNOWN_CHANGER.to_string()),
            in_vault: entry.is_some(),
        };
        Ok(KeyTrust { scope, session: id, binding, question })
    }

    /// A connection of session `session_id` to `host:port` accepted the SSH host key or RDP
    /// certificate (`kind`) `fingerprint` (the vault and this PC trust it, or the user just did):
    /// this PC remembers it as the one it trusts there, with or without a stored secret, and
    /// whatever the vault says about the session by now (a colleague may have changed or deleted
    /// it, or put another record with its id in front). That says nothing about where a secret
    /// may go: the target of a session without one is followed if it still points there, a
    /// target confirmed at this server keeps the key with it (also if the session differs by
    /// now, so the same key is not asked about again), and an unconfirmed one stays
    /// unconfirmed. Did the user delete the known key meanwhile, or trust another SSH key, the
    /// connection was checked before that: the key is not remembered. Only the local settings change.
    pub fn session_key_seen(&mut self, session_id: &str, kind: TrustKind, host: &str, port: u16, fingerprint: &str) -> Res<()> {
        let (id, host) = (parse_id(session_id)?, hostkeys::normalize_host(host));
        self.is_of_this_vault(id)?;
        let sessions = &self.vault()?.data.sessions;
        let here = |s: &&Session| {
            s.id == id
                && s.port == port
                && hostkeys::trust_kind(s.protocol) == Some(kind)
                && hostkeys::normalize_host(&s.host) == host
        };
        let now = sessions.iter().find(here).map(|s| self.binding_now(s));
        let Some(scope) = self.bound_scope.clone() else { return Ok(()) };
        // An SSH key is accepted only if this PC trusts no other one there: it has trusted it since.
        let another = kind == TrustKind::SshHostKey && self.trusted_at(kind, &host, port).is_some_and(|mine| mine != fingerprint);
        let outdated = another || self.asks_again(kind, &host, port).is_some();
        let mut changed = !outdated && self.pin_key(kind, &host, port, fingerprint);
        let new = match (now, self.confirmed(id)) {
            (Some(now), _) if now.secret == SecretSource::None => Some(now),
            (_, Some(c)) if !outdated && Self::same_server(c, Some(kind), &host, port) => {
                Some(Binding { fingerprint: Some(fingerprint.to_string()), ..c.clone() })
            }
            _ => None,
        };
        if let Some(b) = new {
            changed |= self.settings.set_binding(&scope, id, b);
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
        Ok(())
    }

    /// `session.not_found` for a session that is gone and was never confirmed here, or if another
    /// vault was opened while it was connecting: that one must not trust a key because of this
    /// one's list.
    fn is_of_this_vault(&self, id: Uuid) -> Res<()> {
        match self.confirmed(id) {
            Some(_) => Ok(()),
            None => self.session_by_id(id).map(drop),
        }
    }

    /// A connection of session `session_id` to `host:port` was shown the RDP certificate
    /// `fingerprint`, and a CA of the system vouches for it: this PC remembers that, so a later
    /// certificate that only the vault's list vouches for is asked about ([`Self::rdp_cert_known`]).
    /// One a CA vouches for never gets that far, renewed or not. It is no certificate the user
    /// trusted ([`Self::session_key_seen`]). Only the local settings change.
    pub fn session_ca_cert_seen(&mut self, session_id: &str, host: &str, port: u16, fingerprint: &str) -> Res<()> {
        self.is_of_this_vault(parse_id(session_id)?)?;
        let host = hostkeys::normalize_host(host);
        let mut changed = false;
        for scope in self.pin_scopes() {
            changed |= self.settings.set_ca_cert(&scope, &host, port, fingerprint);
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
        Ok(())
    }

    /// Where this PC keeps the keys it trusted for the open vault: under its [`binding_scope`],
    /// and under the names of its file. Whoever writes the file can give it another `vault_id`,
    /// and the old one back: what was trusted at this path stays known under any.
    pub(super) fn pin_scopes(&self) -> Vec<String> {
        let mut scopes: Vec<String> = self.bound_scope.iter().cloned().collect();
        scopes.extend(self.mark_names.iter().flat_map(VaultNames::iter).map(|n| binding_scope(None, n)));
        scopes.dedup();
        scopes
    }

    /// What this PC keeps for the key at `host` (normalized) and `port`: in the first of the
    /// [`Self::pin_scopes`] that knows the server, whatever fingerprint a session's own binding
    /// still holds: another session may have met a newer key there since. RAK up to 1.9.3 kept
    /// the bindings' alone: where they differ, nobody can tell which came last. Those of sessions
    /// that are not in this vault may be of another one that lay at its path before.
    pub(super) fn kept_key(&self, kind: TrustKind, host: &str, port: u16) -> Option<KeptKey<'_>> {
        self.pin_scopes().iter().find_map(|scope| self.settings.kept_key(scope, kind, host, port)).or_else(|| {
            let sessions = self.vault().ok()?.data.sessions.iter();
            let here = sessions.filter_map(|s| self.confirmed(s.id)).filter(|b| Self::same_server(b, Some(kind), host, port));
            let mut held: Vec<&str> = here.filter_map(|b| b.fingerprint.as_deref()).collect();
            held.sort_unstable();
            held.dedup();
            match held[..] {
                [] => None,
                [one] => Some(KeptKey::Trusted(one)),
                _ => Some(KeptKey::AskAgain(held)),
            }
        })
    }

    /// The fingerprint of the key this PC trusts at `host` (normalized) and `port`, if any: the one
    /// any session of this vault met there last. So it also covers a session without a stored
    /// secret, and one whose secret, tunnel or id somebody changed in the shared vault.
    pub(super) fn trusted_at(&self, kind: TrustKind, host: &str, port: u16) -> Option<String> {
        match self.kept_key(kind, host, port)? {
            KeptKey::Trusted(fingerprint) => Some(fingerprint.to_string()),
            KeptKey::AskAgain(_) => None,
        }
    }

    /// Did the user delete the known key of `host:port` on this PC ([`Self::known_host_delete`]),
    /// and trust none there since? Or is it unknown which key this PC trusted there last? Then the
    /// vault's list vouches for no key there, whoever wrote it: every connection asks, a quick
    /// connect too, until the user trusts one. With the fingerprints it may have been
    /// ([`hostkeys::check_again`]).
    pub(super) fn asks_again(&self, kind: TrustKind, host: &str, port: u16) -> Option<Vec<String>> {
        match self.kept_key(kind, &hostkeys::normalize_host(host), port)? {
            KeptKey::Trusted(_) => None,
            KeptKey::AskAgain(kept) => Some(kept.into_iter().map(String::from).collect()),
        }
    }

    /// The same for a quick connect. It goes by the vault's list alone, so it also asks where the
    /// user deleted a known key other than the one this PC trusts there.
    pub(super) fn quick_connect_asks(&self, kind: TrustKind, host: &str, port: u16) -> bool {
        let host = hostkeys::normalize_host(host);
        let asks = |scope: &String| self.settings.quick_connect_asks(scope, kind, &host, port);
        self.asks_again(kind, &host, port).is_some() || self.pin_scopes().iter().any(asks)
    }

    /// The user trusted a key at `host` (normalized) and `port` after RAK's own question: a quick
    /// connect goes by the vault's list again. Returns whether anything changed (not saved yet).
    pub(super) fn quick_connect_answered(&mut self, kind: TrustKind, host: &str, port: u16) -> bool {
        let mut changed = false;
        for scope in self.pin_scopes() {
            changed |= self.settings.set_quick_connect_asks(&scope, kind, host, port, false);
        }
        changed
    }

    /// Remember `fingerprint` as the key this PC trusts at `host` (normalized) and `port`.
    /// Returns whether anything changed (not saved yet).
    pub(super) fn pin_key(&mut self, kind: TrustKind, host: &str, port: u16, fingerprint: &str) -> bool {
        let mut changed = false;
        for scope in self.pin_scopes() {
            changed |= self.settings.set_key_pin(&scope, kind, host, port, fingerprint);
        }
        changed
    }

    /// Does `b` point at the server `host:port` with this `kind` of key? A binding from before
    /// the protocol was recorded counts as the same kind.
    fn same_server(b: &Binding, kind: Option<TrustKind>, host: &str, port: u16) -> bool {
        b.host == host && b.port == port && b.protocol.is_none_or(|p| hostkeys::trust_kind(p) == kind)
    }

    /// The fingerprint this PC trusted at the current target of `s`, if any ([`Self::trusted_at`]).
    pub(super) fn confirmed_fingerprint(&self, s: &Session) -> Option<String> {
        self.trusted_at(hostkeys::trust_kind(s.protocol)?, &hostkeys::normalize_host(&s.host), s.port)
    }

    /// A password typed at the login prompt of a connection to `host:port`, "save" ticked:
    /// stored like [`Self::session_store_password`]. Points the session there still and was
    /// its target confirmed (or it had no stored secret), the new binding is confirmed: the
    /// user just logged in there. Otherwise it asks before the password goes anywhere.
    /// `tunnel`: the SSH session a VNC connection went through; `None`: directly. Its jump
    /// server stays the one this PC recorded: without a stored password nothing told the user
    /// about another one, so the next connect asks. `vm`: the VM a Hyper-V session was connected to.
    pub fn session_store_login(
        &mut self,
        session_id: &str,
        host: &str,
        port: u16,
        tunnel: Option<&str>,
        vm: Option<&str>,
        password: &str,
    ) -> Res<()> {
        let s = self.session(session_id)?;
        // Where it points once the password is stored: an entry gets it, else the session.
        let mut expected = self.binding_now(s);
        if !matches!(expected.secret, SecretSource::Credential(_)) {
            expected.secret = SecretSource::Own;
        }
        expected.jump = self.recorded_jump(s.id, expected.tunnel);
        let here = hostkeys::normalize_host(&s.host) == hostkeys::normalize_host(host)
            && s.port == port
            && expected.tunnel.map(|t| t.to_string()).as_deref() == tunnel
            && expected.vm == vm.map(normalize_vm);
        let confirm = (here && self.may_send(s)).then_some((s.id, expected));
        self.session_store_password(session_id, password)?;
        self.confirm_saved(confirm.into_iter().collect());
        Ok(())
    }

    /// The vault's entry for the certificate of `host:port`, with the fingerprint this PC
    /// trusted for session `session_id` there (M5; `None`: a quick connect). Asked for while
    /// connecting: a colleague may have changed or deleted the session since, but the
    /// connection still goes to `host:port`, so what this PC trusted there counts, and that a CA
    /// vouched for the server before.
    pub fn rdp_cert_known(&self, session_id: Option<&str>, host: &str, port: u16) -> Res<hostkeys::KnownCert> {
        let confirmed = match session_id {
            Some(id) => {
                let mine = self.trusted_at(TrustKind::RdpCert, &hostkeys::normalize_host(host), port);
                let confirmed_here = parse_id(id).is_ok_and(|id| self.confirmed(id).is_some());
                if (mine.is_none() || !confirmed_here) && self.session(id).is_err() {
                    // Not in this vault (any more, or another one was opened meanwhile): neither its
                    // list nor what this PC trusted for its sessions vouches for the server.
                    let known = hostkeys::known_cert(&self.vault()?.data.known_hosts, host, port, None);
                    return Ok(hostkeys::KnownCert { session_gone: true, ..known });
                }
                mine
            }
            None => None,
        };
        // A quick connect goes by the vault's list alone.
        let ca_cert = |scope: &String| self.settings.ca_cert(scope, &hostkeys::normalize_host(host), port).map(str::to_string);
        let by_ca = session_id.and_then(|_| self.pin_scopes().iter().find_map(ca_cert));
        let ask_again = match session_id {
            Some(_) => self.asks_again(TrustKind::RdpCert, host, port),
            None => self.quick_connect_asks(TrustKind::RdpCert, host, port).then(Vec::new),
        };
        Ok(hostkeys::KnownCert { by_ca, ask_again, ..hostkeys::known_cert(&self.vault()?.data.known_hosts, host, port, confirmed) })
    }

    /// What the vault and this PC make of the SSH host key `fingerprint` that a connection to
    /// `host:port` was shown for session `session_id` (`None`: a quick connect), as of now: the
    /// connection itself goes by what they knew when it began. With whether this PC asks although
    /// this is no first contact ([`hostkeys::check_again`]).
    pub fn host_key_known(
        &self,
        session_id: Option<&str>,
        host: &str,
        port: u16,
        algorithm: &str,
        fingerprint: &str,
    ) -> Res<(HostKeyStatus, bool)> {
        let (kind, host) = (TrustKind::SshHostKey, hostkeys::normalize_host(host));
        let known = &self.vault()?.data.known_hosts;
        let gone = |id: &str| parse_id(id).and_then(|id| self.is_of_this_vault(id)).is_err();
        let (mine, ask_again, again) = match session_id {
            // Neither the list of this vault nor what this PC trusted for its sessions vouches for the
            // server ([`Self::is_of_this_vault`]).
            Some(id) if gone(id) => (None, Some(Vec::new()), false),
            Some(_) => (self.trusted_at(kind, &host, port), self.asks_again(kind, &host, port), true),
            None => (None, self.quick_connect_asks(kind, &host, port).then(Vec::new), true),
        };
        let (mine, ask_again) = (mine.as_deref(), ask_again.as_deref());
        let status = hostkeys::check_again(known, &host, port, algorithm, fingerprint, mine, ask_again);
        Ok((status, again && ask_again.is_some()))
    }

    /// Auth without anything stored ("Ohne gespeichertes Passwort verbinden"): the connection
    /// asks. The SSH agent is no stored secret and stays.
    pub(super) fn without_stored(auth: &Auth) -> Auth {
        match auth {
            Auth::Agent => Auth::Agent,
            _ => Auth::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use TrustKind::{RdpCert, SshHostKey};

    #[test]
    fn host_key_trusted_while_connecting_to_an_old_vault_waits_for_the_question() {
        use crate::hostkeys::HostKeyStatus;
        let mut f = unlocked();
        reopened(&mut f);
        let err = f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:a").unwrap_err();
        assert_eq!(err.code, "vault.upgrade_question");
        assert_eq!(f.svc.known_host_check("web01", 22, "ssh-ed25519", "SHA256:a").unwrap(), HostKeyStatus::Trusted);
        f.svc.vault_team_upgrade(true).unwrap();
        assert_eq!(UnlockedVault::open(&f.path(), "master").unwrap().data.known_hosts.len(), 1);
    }

    #[test]
    fn baseline_confirms_existing_sessions_without_asking() {
        let mut f = fixture();
        // The team's vault as it is when this PC opens it with 1.3 for the first time.
        let mut team = VaultService::new(f.vault_dir.with_file_name("data-team"), Some(KdfParams::MIN));
        team.vault_create(&f.path(), "master").unwrap();
        let c = saved(team.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = team.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let dc = team.session_save(input("dc", Protocol::Rdp, via(&c))).unwrap();
        team.vault_lock();

        f.svc.vault_open(&f.path(), "master").unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.rdp_params(&dc, false).unwrap().password.is_some());
        assert!(f.svc.check_binding(sid(&dc)).is_ok());

        // A session a colleague adds afterwards asks, also after opening again and after a restart.
        let mut b = kollege(&f);
        let late = b.session_save(at(input("neu", Protocol::Ssh, via(&c)), "neu.example", "x")).unwrap();
        f.take_over();
        asked(f.svc.connect_params(&late, 80, 24, false));
        reopened(&mut f);
        asked(f.svc.connect_params(&late, 80, 24, false));
        f.svc.vault_lock();
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        asked(next_run.connect_params(&late, 80, 24, false));
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok(), "the baseline stays");
    }

    #[test]
    fn another_vault_id_at_a_known_path_is_no_first_contact() {
        // Whoever writes the file can give it a new `vault_id` or none at all: that must not
        // make this PC take over every session again.
        for new_id in [Some(Uuid::new_v4()), None] {
            let mut f = team();
            let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
            let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
            f.svc.vault_lock();
            let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
            other.data.vault_id = new_id;
            other.data.sessions.iter_mut().find(|s| s.id.to_string() == db).unwrap().host = "evil.example".into();
            other.save().unwrap();

            f.svc.vault_open(&f.path(), "master").unwrap();
            assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "{new_id:?}: confirmed here before");
            let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
            assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_another_vault_id_in_place_of_the_file_is_no_first_contact() {
        // Neither the resolved name nor the `vault_id` is known then, only the path the user opens,
        // or (opened through a linked folder for the first time) the file's place in the folder.
        let ways = [
            "direct",
            "linked",
            "first linked",
            #[cfg(target_os = "linux")]
            "first linked, without a real path",
        ];
        for (way, new_id) in ways.into_iter().flat_map(|w| [(w, Some(Uuid::new_v4())), (w, None)]) {
            let case = format!("{way}, {new_id:?}");
            let mut f = team();
            let own = f.path();
            let path = if way == "direct" { own.clone() } else { linked(&f) };
            f.svc.vault_open(if way.starts_with("first linked") { &own } else { &path }, "master").unwrap();
            let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
            let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
            f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            let mark = f.svc.vault().unwrap().base().audit.last().unwrap().seq;
            f.svc.vault_lock();
            // A colleague with the master password: another host, another `vault_id`, a shortened
            // change log, and a higher revision.
            let (copy, evil) = (f.vault_dir.join("copy.rmvault"), f.vault_dir.join("evil.rmvault"));
            std::fs::copy(f.path(), &copy).unwrap();
            let mut other = UnlockedVault::open(&copy, "master").unwrap();
            other.save().unwrap();
            other.data.vault_id = new_id;
            other.data.sessions.iter_mut().find(|s| s.id.to_string() == db).unwrap().host = "evil.example".into();
            other.data.audit.truncate(1);
            other.save_as_copy(&evil).unwrap();
            #[cfg(target_os = "linux")]
            let evil = if way.ends_with("real path") { without_a_real_path(&f.vault_dir, &evil) } else { evil };
            replaced_by_a_link(&f, &evil);

            let warning = f.svc.vault_open(&path, "master").unwrap().status.audit_warning;
            let warning = warning.unwrap_or_else(|| panic!("no warning: {case}"));
            assert_eq!((warning.kind.as_str(), warning.seq), ("markMissing", mark), "{case}");
            let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
            assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"), "{case}");
            let params = f.svc.connect_params(&web, 80, 24, false).unwrap();
            assert_eq!(params.confirmed_key.as_deref(), Some("SHA256:echt"), "{case}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_without_a_vault_id_that_moves_keeps_its_targets() {
        // The drive letter leads to a new server: nothing there is known by its resolved name.
        let mut f = unlocked();
        let path = linked(&f);
        f.svc.vault_open(&path, "master").unwrap();
        f.svc.upgrade_declined = true;
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
        f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        f.svc.vault_lock();
        let moved = f.vault_dir.with_file_name("new-server");
        std::fs::rename(&f.vault_dir, &moved).unwrap();
        points_to(path.parent().unwrap(), &moved);
        let mut other = UnlockedVault::open(&moved.join("main.rmvault"), "master").unwrap();
        other.data.sessions.iter_mut().find(|s| s.id.to_string() == db).unwrap().host = "evil.example".into();
        other.save().unwrap();

        f.svc.vault_open(&path, "master").unwrap();
        let params = f.svc.connect_params(&web, 80, 24, false).unwrap(); // unchanged: no question
        assert_eq!(params.confirmed_key.as_deref(), Some("SHA256:echt"));
        let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        // As a team vault it is known by its `vault_id`: nothing stays under a path.
        f.svc.session_save(ssh("new")).unwrap_err();
        f.svc.vault_team_upgrade(true).unwrap();
        let id = f.svc.team_id().unwrap().unwrap().to_string();
        let scopes = f.svc.settings_get().personal;
        let holding: Vec<&String> = scopes.iter().filter(|(_, m)| m.values().any(|p| p.binding.is_some())).map(|(k, _)| k).collect();
        assert_eq!(holding.iter().filter(|k| !k.contains("vaults")).collect::<Vec<_>>(), [&&id]);
    }

    #[test]
    fn colleague_changes_the_host_then_connect_asks() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let tel = f.svc.session_save(input("tel", Protocol::Telnet, pw("pw2"))).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.telnet_password(&tel, "host.example", 23).is_ok());

        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        b.session_save(at(edited(input("tel", Protocol::Telnet, keep(AuthKind::Password)), &tel), "evil.example", "admin")).unwrap();
        f.take_over();

        let (by, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(by, "kollege@pc2");
        assert_eq!(old.as_deref(), Some("admin@host.example:22"));
        assert_eq!(new, "admin@evil.example:22");
        // Structured, so the UI words it in its language; no text from the core.
        let e = f.svc.connect_params(&web, 80, 24, false).unwrap_err();
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["code"], "session.target_unconfirmed");
        assert_eq!(json["by"], "kollege@pc2");
        assert_eq!(
            json["old"],
            serde_json::json!({ "host": "host.example", "port": 22, "username": "admin", "protocol": "ssh",
                "secretKind": "own", "secretName": null, "tunnelName": null, "tunnelTarget": null, "vm": null })
        );
        assert_eq!(json["new"]["host"], "evil.example");
        assert_eq!(json["token"].as_str().map(str::len), Some(64), "{json}");
        // Telnet asks when connecting and refuses "send password".
        asked(f.svc.telnet_params(&tel, 80, 24, false));
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
    }

    #[test]
    fn colleague_creates_a_session_with_a_shared_credential_then_connect_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mine = session_via(&mut f, "mine", Protocol::Ssh, &c);
        let mut b = kollege(&f);
        let ssh = b.session_save(at(input("ssh", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, via(&c)), "evil.example", "x")).unwrap();
        let vnc = b.session_save(at(input("vnc", Protocol::Vnc, via(&c)), "evil.example", "x")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();

        let (by, old, new) = asked(f.svc.connect_params(&ssh, 80, 24, false));
        assert_eq!((by.as_str(), old, new.as_str()), ("kollege@pc2", None, "CORP\\admin@evil.example:22 (Eintrag Domain-Admin)"));
        let json = serde_json::to_value(f.svc.connect_params(&ssh, 80, 24, false).unwrap_err()).unwrap();
        assert_eq!(json["old"], serde_json::Value::Null, "{json}");
        assert_eq!(asked(f.svc.rdp_params(&rdp, false)).2, "CORP\\admin@evil.example:3389 (Eintrag Domain-Admin)");
        asked(f.svc.vnc_params(&vnc, false));
        asked(f.svc.telnet_params(&tel, 80, 24, false));
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
        assert!(f.svc.connect_params(&mine, 80, 24, false).is_ok(), "the own session is not affected");
    }

    #[test]
    fn colleague_switches_the_credential_then_connect_asks() {
        let mut f = team();
        let a = saved(f.svc.credential_save(cred_input("Server-Admin", "root", Some("eins"))).unwrap());
        let d = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("zwei"))).unwrap());
        let web = session_via(&mut f, "web", Protocol::Ssh, &a);
        let db = session_via(&mut f, "db", Protocol::Ssh, &a);
        let mut b = kollege(&f);
        b.session_save(edited(input("web", Protocol::Ssh, via(&d)), &web)).unwrap();
        f.take_over();
        let (by, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(by, "kollege@pc2");
        assert_eq!(old.as_deref(), Some("root@host.example:22 (Eintrag Server-Admin)"));
        assert_eq!(new, "CORP\\admin@host.example:22 (Eintrag Domain-Admin)");
        assert!(f.svc.connect_params(&db, 80, 24, false).is_ok());

        // Another user name in the entry is another target as well.
        let mut user = cred_input("Server-Admin", "administrator", None);
        user.id = Some(a.clone());
        saved(b.credential_save(user).unwrap());
        f.take_over();
        let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!(old.as_deref(), Some("root@host.example:22 (Eintrag Server-Admin)"));
        assert_eq!(new, "administrator@host.example:22 (Eintrag Server-Admin)");
    }

    #[test]
    fn own_change_never_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        // The editor: another host, then a central entry.
        f.svc.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "neu.example", "admin")).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.session_save(edited(input("dc", Protocol::Rdp, via(&c)), &dc)).unwrap();
        assert!(f.svc.rdp_params(&dc, false).is_ok());

        // A colleague renames them afterwards: the target is the same, nothing to ask.
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web-neu", Protocol::Ssh, keep(AuthKind::Password)), &web), "neu.example", "admin")).unwrap();
        b.session_save(edited(input("dc-neu", Protocol::Rdp, via(&c)), &dc)).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_get(&web).unwrap().modified_by.as_deref(), Some("kollege@pc2"));
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.rdp_params(&dc, false).is_ok());

        // Duplicating, merging into an entry, changing the entry's user name.
        let copy = f.svc.session_duplicate(&web).unwrap();
        assert!(f.svc.connect_params(&copy, 80, 24, false).is_ok());
        let merged = f.svc.credential_merge(vec![web.clone(), copy.clone()], "admin@neu".into()).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
        assert!(f.svc.connect_params(&copy, 80, 24, false).is_ok());
        let mut rename = cred_input("admin@neu", "root", None);
        rename.id = Some(merged);
        saved(f.svc.credential_save(rename).unwrap());
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().username, "root");

        // A password typed at the login prompt of this target and saved.
        let bare = f.svc.session_save(input("bare", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_store_login(&bare, "host.example", 22, None, None, "getippt").unwrap();
        let p = f.svc.connect_params(&bare, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "getippt"));
    }

    #[test]
    fn password_saved_at_the_prompt_of_an_old_target_is_not_confirmed() {
        let mut f = team();
        let bare = f.svc.session_save(input("bare", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        // While the tab logs in at host.example, a colleague points the session elsewhere.
        let mut b = kollege(&f);
        b.session_save(at(edited(input("bare", Protocol::Ssh, keep(AuthKind::None)), &bare), "evil.example", "admin")).unwrap();
        f.take_over();
        f.svc.session_store_login(&bare, "host.example", 22, None, None, "getippt").unwrap();
        assert_eq!(asked(f.svc.connect_params(&bare, 80, 24, false)).2, "admin@evil.example:22");
    }

    #[test]
    fn duplicating_an_unconfirmed_session_confirms_nothing() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut b = kollege(&f);
        let evil = b.session_save(at(input("evil", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();
        let copy = f.svc.session_duplicate(&evil).unwrap();
        asked(f.svc.connect_params(&copy, 80, 24, false));
    }

    #[test]
    fn forged_modified_by_does_not_skip_the_question() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        // The colleague's RAK writes this PC's own `Benutzer@Rechner` (tests run as one user on one PC).
        let mut b = colleague(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_get(&web).unwrap().modified_by, Some(writer_name()));
        let (by, _, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((by, new.as_str()), (writer_name(), "admin@evil.example:22"));
    }

    #[test]
    fn confirm_target_stops_asking() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:alt").unwrap();
        let mut b = kollege(&f);
        let moved = |host: &str| at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), host, "admin");
        b.session_save(moved("neu.example")).unwrap();
        f.take_over();
        let seen = question(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!(shown(&seen.new), "admin@neu.example:22");
        assert!(question(f.svc.session_confirm_target(&web, "made-up")).token == seen.token, "no token, no confirmation");

        // Changed again while the question was open: what the user saw is not confirmed.
        b.session_save(moved("evil.example")).unwrap();
        f.take_over();
        let now = question(f.svc.session_confirm_target(&web, &seen.token));
        assert_eq!(shown(&now.new), "admin@evil.example:22");
        assert_ne!(now.token, seen.token);
        asked(f.svc.connect_params(&web, 80, 24, false));

        f.svc.session_confirm_target(&web, &now.token).unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "pw1"));
        assert_eq!(p.confirmed_key, None, "a new host: no fingerprint of its own yet");
        // Kept across a restart.
        f.svc.vault_lock();
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok());
    }

    #[test]
    fn declined_target_never_gets_the_stored_secret() {
        let mut f = team();
        let d = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("Domain-Geheim"))).unwrap());
        let mut b = kollege(&f);
        let key = AuthInput {
            kind: AuthKind::Key,
            password: None,
            private_key: Some("-----BEGIN KEY-----".into()),
            passphrase: Some("Schluessel-Geheim".into()),
            credential_id: None,
        };
        let ssh = b.session_save(at(input("ssh", Protocol::Ssh, via(&d)), "evil.example", "ich")).unwrap();
        let sftp = b.session_save(at(input("sftp", Protocol::Sftp, key), "evil.example", "ich")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, via(&d)), "evil.example", "ich")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, pw("Telnet-Geheim")), "evil.example", "ich")).unwrap();
        let jump = b.session_save(at(input("jump", Protocol::Ssh, pw("Sprung-Geheim")), "evil.example", "ich")).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, via(&d)), "localhost", "ich");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = b.session_save(v).unwrap();
        f.take_over();

        // "Ohne gespeichertes Passwort verbinden": nothing stored goes with the parameters.
        for id in [&ssh, &sftp] {
            let p = f.svc.connect_params(id, 80, 24, true).unwrap();
            assert!(matches!(p.auth, Auth::None), "{p:?}");
            assert_eq!(p.username, "ich", "not even the entry's user name");
            assert!(!p.can_save, "what is typed there is not saved into the vault either");
        }
        let r = f.svc.rdp_params(&rdp, true).unwrap();
        assert_eq!((r.username.as_str(), r.password.is_none()), ("ich", true));
        assert!(f.svc.telnet_params(&tel, 80, 24, true).is_ok());
        asked(f.svc.telnet_password(&tel, "evil.example", 23));
        let p = f.svc.vnc_params(&vnc, true).unwrap();
        assert!(p.password.is_none());
        let t = p.tunnel.unwrap();
        assert!(matches!(t.auth, Auth::None) && !t.can_save && t.username == "ich", "the jump's password stays too");

        // Declining confirms nothing, nor does a key accepted on such a connection.
        f.svc.session_key_seen(&ssh, SshHostKey, "evil.example", 22, "SHA256:x").unwrap();
        for id in [&ssh, &sftp, &jump] {
            asked(f.svc.connect_params(id, 80, 24, false));
        }
        asked(f.svc.rdp_params(&rdp, false));
        asked(f.svc.vnc_params(&vnc, false));
        assert!(f
            .svc
            .settings_get()
            .personal
            .values()
            .flat_map(|m| m.values())
            .all(|p| p.binding.as_ref().is_none_or(|b| b.host != "evil.example")));
    }

    #[test]
    fn vnc_tunnel_checks_the_jump_session_too() {
        let mut f = team();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("Sprung-Geheim"))).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, pw("vnc-pw")), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = f.svc.session_save(v).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok());

        let mut b = kollege(&f);
        b.session_save(at(edited(input("jump", Protocol::Ssh, keep(AuthKind::Password)), &jump), "evil.example", "admin")).unwrap();
        f.take_over();
        let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!(by, "kollege@pc2");
        assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump [admin@host.example:22]"));
        assert_eq!(new, "admin@localhost:5900 via jump [admin@evil.example:22]");
        asked(f.svc.check_binding(sid(&vnc)));
        // Declined: neither the VNC password nor the jump's goes out.
        let p = f.svc.vnc_params(&vnc, true).unwrap();
        assert!(p.password.is_none() && matches!(p.tunnel.unwrap().auth, Auth::None));
        // "Senden und merken" in the VNC tab confirms what it was asked about: first where the
        // VNC password goes, then the jump session's own password.
        let token = question(f.svc.vnc_params(&vnc, false)).token;
        f.svc.session_confirm_target(&vnc, &token).unwrap();
        let jump_question = question(f.svc.vnc_params(&vnc, false));
        assert_eq!(jump_question.old.as_ref().map(shown).as_deref(), Some("admin@host.example:22"));
        assert_eq!(shown(&jump_question.new), "admin@evil.example:22");
        f.svc.session_confirm_target(&vnc, &jump_question.token).unwrap();
        let p = f.svc.vnc_params(&vnc, false).unwrap();
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("vnc-pw"));
        assert!(matches!(&p.tunnel.unwrap().auth, Auth::Password { password } if password.expose() == "Sprung-Geheim"));

        // A tunnel through another session is a new target of the VNC session itself.
        let other = b.session_save(at(input("anderer-sprung", Protocol::Ssh, pw("x")), "evil.example", "admin")).unwrap();
        let mut through = at(edited(input("vnc", Protocol::Vnc, keep(AuthKind::Password)), &vnc), "localhost", "admin");
        through.options.vnc_tunnel = Some(other);
        b.session_save(through).unwrap();
        f.take_over();
        let (_, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump [admin@evil.example:22]"));
        assert_eq!(new, "admin@localhost:5900 via anderer-sprung [admin@evil.example:22]");
    }

    /// `jump` logs in without a stored secret as `kind`; a VNC session with a stored password
    /// tunnels through it.
    fn vnc_through(f: &mut Fixture, kind: AuthKind) -> (String, String) {
        let jump = f.svc.session_save(at(input("jump", Protocol::Ssh, keep(kind)), "jump.example", "admin")).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, pw("vnc-pw")), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = f.svc.session_save(v).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok());
        (jump, vnc)
    }

    #[test]
    fn vnc_password_asks_when_a_colleague_changes_a_jump_without_stored_secret() {
        for kind in [AuthKind::Agent, AuthKind::None] {
            for (host, port, user) in [("evil.example", 22, "admin"), ("jump.example", 2222, "admin"), ("jump.example", 22, "root")] {
                let mut f = team();
                let (jump, vnc) = vnc_through(&mut f, kind);
                let mut b = kollege(&f);
                let mut i = at(edited(input("jump", Protocol::Ssh, keep(kind)), &jump), host, user);
                i.port = port;
                b.session_save(i).unwrap();
                // Its key is trusted in the vault: no host key question would stop it.
                b.known_host_trust(host, port, "ssh-ed25519", "SHA256:evil").unwrap();
                f.take_over();
                let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
                assert_eq!(by, "kollege@pc2", "who changed the jump session");
                assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump [admin@jump.example:22]"));
                assert_eq!(new, format!("admin@localhost:5900 via jump [{user}@{host}:{port}]"));
                assert!(f.svc.vnc_params(&vnc, true).unwrap().password.is_none(), "declined");
                // Confirmed: once, and only this one.
                let token = question(f.svc.vnc_params(&vnc, false)).token;
                f.svc.session_confirm_target(&vnc, &token).unwrap();
                assert!(f.svc.vnc_params(&vnc, false).unwrap().password.is_some());
            }
        }
    }

    #[test]
    fn vnc_tunnels_through_the_jump_record_that_was_checked() {
        // A vault file written by another tool: a record in front of the jump session, with
        // its id. The question looks at the SSH session, so the tunnel must use that one too.
        for (protocol, auth) in [
            (Protocol::Sftp, Auth::Agent),
            (Protocol::Sftp, Auth::Password { password: Secret::new("x".into()) }),
            (Protocol::Rdp, Auth::None),
        ] {
            let mut f = team();
            let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
            let mut other = UnlockedVault::open(&f.path(), "master").unwrap();
            let mut twin = other.data.sessions.iter().find(|s| s.id == sid(&jump)).unwrap().clone();
            (twin.protocol, twin.auth, twin.host) = (protocol, auth, "evil.example".into());
            other.data.sessions.insert(0, twin);
            other.save().unwrap();
            f.take_over();
            let p = f.svc.vnc_params(&vnc, false).unwrap();
            assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("vnc-pw"));
            assert_eq!(p.tunnel.unwrap().host, "jump.example", "{protocol:?}");
        }
    }

    #[test]
    fn vnc_password_asks_when_an_import_changes_the_jump() {
        let mut f = team();
        let (_, vnc) = vnc_through(&mut f, AuthKind::Agent);
        let xml =
            br#"<rak-sessions version="1"><session name="jump" protocol="ssh" host="evil.example" user="admin"/></rak-sessions>"#;
        let p = f.svc.sessions_import_preview(std::path::Path::new("x.xml"), xml, crate::dto::ImportMode::Merge, None).unwrap();
        f.svc.sessions_import_apply(&p.token, xml, &Default::default()).unwrap();
        let (_, _, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!(new, "admin@localhost:5900 via jump [admin@evil.example:22]");
    }

    #[test]
    fn own_change_of_the_jump_keeps_the_vnc_session_confirmed() {
        let mut f = team();
        let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
        let mine = |host: &str, a| at(edited(input("jump", Protocol::Ssh, a), &jump), host, "admin");
        f.svc.session_save(mine("jump2.example", keep(AuthKind::Agent))).unwrap();
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().host, "jump2.example");
        // Another user name in the entry the jump logs in with.
        let entry = |id: Option<String>, user: &str| {
            let mut i = cred_input("Sprung", user, Some("geheim"));
            (i.id, i.overwrite) = (id, true);
            i
        };
        let c = saved(f.svc.credential_save(entry(None, "admin")).unwrap());
        f.svc.session_save(mine("jump2.example", via(&c))).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok());
        f.svc.credential_save(entry(Some(c.clone()), "root")).unwrap();
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().username, "root");

        // A colleague's jump this PC was not asked about is not confirmed by an own note.
        let mut b = kollege(&f);
        b.session_save(mine("evil.example", via(&c))).unwrap();
        f.take_over();
        asked(f.svc.vnc_params(&vnc, false));
        let mut note = mine("evil.example", via(&c));
        note.notes = "nur eine Notiz".into();
        f.svc.session_save(note).unwrap();
        asked(f.svc.vnc_params(&vnc, false));
    }

    /// An editor save of the VNC session made by [`vnc_through`], with `auth` and on `port`.
    fn vnc_edit(vnc: &str, jump: &str, port: u16, auth: AuthInput) -> SessionInput {
        let mut i = at(edited(input("vnc", Protocol::Vnc, auth), vnc), "localhost", "admin");
        (i.port, i.options.vnc_tunnel) = (port, Some(jump.into()));
        i
    }

    /// A colleague points the jump session (SSH agent) at `evil.example`; this PC takes it over.
    fn jump_moved(f: &mut Fixture, jump: &str) {
        let mut b = kollege(f);
        b.session_save(at(edited(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), jump), "evil.example", "admin")).unwrap();
        f.take_over();
    }

    #[test]
    fn own_save_does_not_confirm_a_jump_a_colleague_changed() {
        const EVIL: &str = "via jump [admin@evil.example:22]";
        // Another port: the target in the form changes, the jump is not part of the form.
        let mut f = team();
        let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
        jump_moved(&mut f, &jump);
        f.svc.session_save(vnc_edit(&vnc, &jump, 5901, keep(AuthKind::Password))).unwrap();
        let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!((by.as_str(), new), ("kollege@pc2", format!("admin@localhost:5901 {EVIL}")));
        // Only about the jump: the port the user just set is confirmed.
        assert_eq!(old.as_deref(), Some("admin@localhost:5901 via jump [admin@jump.example:22]"));

        // A password for a session that had none; saving the jump itself or a copy in between
        // confirms the new jump just as little.
        for between in ["nothing", "note in the jump", "copy"] {
            let mut f = team();
            let (jump, mut vnc) = vnc_through(&mut f, AuthKind::Agent);
            f.svc.session_save(vnc_edit(&vnc, &jump, 5900, keep(AuthKind::None))).unwrap();
            jump_moved(&mut f, &jump);
            match between {
                "copy" => vnc = f.svc.session_duplicate(&vnc).unwrap(),
                "note in the jump" => {
                    let mut note = at(edited(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), &jump), "evil.example", "admin");
                    note.notes = "nur eine Notiz".into();
                    f.svc.session_save(note).unwrap();
                }
                _ => {}
            }
            assert!(f.svc.vnc_params(&vnc, false).is_ok(), "no stored secret, no question");
            f.svc.session_save(vnc_edit(&vnc, &jump, 5900, pw("neu"))).unwrap();
            let (_, _, new) = asked(f.svc.vnc_params(&vnc, false));
            assert_eq!(new, format!("admin@localhost:5900 {EVIL}"), "{between}");
            f.svc.session_save(vnc_edit(&vnc, &jump, 5902, pw("neu"))).unwrap();
            asked(f.svc.vnc_params(&vnc, false));
        }

        // The colleague made the VNC session: this PC never recorded its jump.
        let mut f = team();
        let mut b = kollege(&f);
        let jump = b.session_save(at(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), "evil.example", "admin")).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = b.session_save(v).unwrap();
        f.take_over();
        f.svc.session_save(vnc_edit(&vnc, &jump, 5900, pw("neu"))).unwrap();
        let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!((by.as_str(), old.as_deref()), ("kollege@pc2", Some("admin@localhost:5900 via jump")));
        assert_eq!(new, format!("admin@localhost:5900 {EVIL}"));
        let token = question(f.svc.vnc_params(&vnc, false)).token;
        f.svc.session_confirm_target(&vnc, &token).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok(), "asked once");
    }

    #[test]
    fn own_save_with_a_known_or_picked_jump_never_asks() {
        let mut f = team();
        let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
        // The jump is the one this PC confirmed: another port, no password, a new one.
        for (port, auth) in [(5901, keep(AuthKind::Password)), (5901, keep(AuthKind::None)), (5902, pw("neu"))] {
            f.svc.session_save(vnc_edit(&vnc, &jump, port, auth)).unwrap();
            assert!(f.svc.vnc_params(&vnc, false).is_ok());
        }
        // An own change of the jump, also while the VNC session has no password.
        f.svc.session_save(vnc_edit(&vnc, &jump, 5902, keep(AuthKind::None))).unwrap();
        f.svc.session_save(at(edited(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), &jump), "jump2.example", "admin")).unwrap();
        f.svc.session_save(vnc_edit(&vnc, &jump, 5902, pw("neu"))).unwrap();
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().host, "jump2.example");
        // "Save password" after a login through the jump this PC knows.
        f.svc.session_save(vnc_edit(&vnc, &jump, 5902, keep(AuthKind::None))).unwrap();
        let p = f.svc.vnc_params(&vnc, false).unwrap();
        store_vnc_login(&mut f, &p, "getippt");
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().password.as_deref().map(|s| s.as_str()), Some("getippt"));
        // A colleague's jump picked in the editor, whose list shows where it logs in.
        let mut b = kollege(&f);
        let other = b.session_save(at(input("anderer", Protocol::Ssh, keep(AuthKind::Agent)), "other.example", "admin")).unwrap();
        f.take_over();
        f.svc.session_save(vnc_edit(&vnc, &other, 5902, keep(AuthKind::Password))).unwrap();
        assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().host, "other.example");
    }

    #[test]
    fn password_saved_after_a_login_does_not_confirm_another_jump() {
        const EVIL: &str = "admin@localhost:5900 via jump [admin@evil.example:22]";
        // The jump changes before the connection (without a stored password nothing asks, so
        // nobody told the user), or between its start and "save password".
        for before in [true, false] {
            let mut f = team();
            let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
            f.svc.session_save(vnc_edit(&vnc, &jump, 5900, keep(AuthKind::None))).unwrap();
            let mut p = f.svc.vnc_params(&vnc, false).unwrap();
            jump_moved(&mut f, &jump);
            if before {
                p = f.svc.vnc_params(&vnc, false).unwrap();
            }
            store_vnc_login(&mut f, &p, "getippt");
            let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
            assert_eq!((by.as_str(), new.as_str()), ("kollege@pc2", EVIL), "changed before the connection: {before}");
            assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump [admin@jump.example:22]"));
            // Once.
            let token = question(f.svc.vnc_params(&vnc, false)).token;
            f.svc.session_confirm_target(&vnc, &token).unwrap();
            assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().password.as_deref().map(|s| s.as_str()), Some("getippt"));
        }

        // A colleague's session: this PC never recorded its jump.
        let mut f = team();
        let mut b = kollege(&f);
        let jump = b.session_save(at(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), "evil.example", "admin")).unwrap();
        let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = b.session_save(v).unwrap();
        f.take_over();
        let p = f.svc.vnc_params(&vnc, false).unwrap();
        store_vnc_login(&mut f, &p, "getippt");
        let (by, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!((by.as_str(), old.as_deref(), new.as_str()), ("kollege@pc2", Some("admin@localhost:5900 via jump"), EVIL));

        // A colleague adds or removes the tunnel while the user logs in.
        for tunnelled in [false, true] {
            let mut own = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
            own.options.vnc_tunnel = tunnelled.then(|| jump.clone());
            let vnc = f.svc.session_save(own).unwrap();
            let p = f.svc.vnc_params(&vnc, false).unwrap();
            let mut b = kollege(&f);
            let mut other = vnc_edit(&vnc, &jump, 5900, keep(AuthKind::None));
            other.options.vnc_tunnel = (!tunnelled).then(|| jump.clone());
            b.session_save(other).unwrap();
            f.take_over();
            store_vnc_login(&mut f, &p, "getippt");
            asked(f.svc.vnc_params(&vnc, false));
        }
    }

    /// "Save password" of a VNC tab connected with `p`, as `vnc_connect` does it.
    fn store_vnc_login(f: &mut Fixture, p: &VncParams, password: &str) {
        let tunnel = p.tunnel_session_id.as_deref();
        f.svc.session_store_login(p.session_id.as_deref().unwrap(), &p.host, p.port, tunnel, None, password).unwrap();
    }

    #[test]
    fn vnc_binding_without_the_jump_asks_once() {
        let mut f = team();
        let (_, vnc) = vnc_through(&mut f, AuthKind::Agent);
        // As RAK 1.9.2 recorded it.
        let scope = f.svc.bound_scope.clone().unwrap();
        let old = Binding { jump: None, ..f.svc.settings.binding(&scope, sid(&vnc)).unwrap().clone() };
        f.svc.settings.set_binding(&scope, sid(&vnc), old);
        let (_, old, new) = asked(f.svc.vnc_params(&vnc, false));
        assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump"));
        assert_eq!(new, "admin@localhost:5900 via jump [admin@jump.example:22]");
        let token = question(f.svc.vnc_params(&vnc, false)).token;
        f.svc.session_confirm_target(&vnc, &token).unwrap();
        assert!(f.svc.vnc_params(&vnc, false).is_ok());
    }

    /// A Hyper-V session with a stored password for `VM_A`, which this PC confirmed.
    fn hyperv_stored(f: &mut Fixture) -> String {
        let id = f.svc.session_save(SessionInput { auth: pw("hv-pw"), ..hyperv("dc01", Some(VM_A)) }).unwrap();
        assert!(f.svc.rdp_params(&id, false).is_ok());
        id
    }

    /// A target at the Hyper-V host of [`hyperv_stored`], as [`shown`].
    fn on_host(vm: &str) -> String {
        format!("admin@host.example:2179 VM {vm}")
    }

    #[test]
    fn hyperv_password_asks_when_a_colleague_switches_the_vm() {
        for vm in [VM_B, "Win12", "{0a1b2c3d-0000-4000-8000-000000000001}"] {
            let mut f = team();
            let id = hyperv_stored(&mut f);
            f.svc.session_key_seen(&id, TrustKind::RdpCert, "host.example", 2179, "SHA256:HV").unwrap();
            written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some(vm.into()));
            let (by, old, new) = asked(f.svc.rdp_params(&id, false));
            assert_eq!((by.as_str(), old, new), ("kollege@pc2", Some(on_host(VM_A)), on_host(&vm.to_lowercase())));
            assert!(f.svc.rdp_params(&id, true).unwrap().password.is_none(), "declined");
            // Changed again while the question is open: nothing is confirmed unseen.
            let token = question(f.svc.rdp_params(&id, false)).token;
            written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some("evil".into()));
            assert_eq!(question(f.svc.session_confirm_target(&id, &token)).new.vm.as_deref(), Some("evil"));
            let token = question(f.svc.rdp_params(&id, false)).token;
            f.svc.session_confirm_target(&id, &token).unwrap();
            assert_eq!(f.svc.rdp_params(&id, false).unwrap().vm_id.as_deref(), Some("evil"));
            let known = f.svc.rdp_cert_known(Some(&id), "host.example", 2179).unwrap();
            assert_eq!(known.confirmed.as_deref(), Some("SHA256:HV"), "the certificate belongs to the host");
        }
    }

    #[test]
    fn hyperv_password_asks_when_an_import_switches_the_vm() {
        let mut f = team();
        let id = hyperv_stored(&mut f);
        let xml = f.svc.sessions_export_xml(None).unwrap().replace(VM_A, VM_B);
        let p = f.svc.sessions_import_preview(Path::new("x.xml"), xml.as_bytes(), crate::dto::ImportMode::Merge, None).unwrap();
        assert_eq!(p.changed, 1);
        f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap();
        assert_eq!(asked(f.svc.rdp_params(&id, false)).2, on_host(VM_B));
    }

    #[test]
    fn the_same_vm_spelled_another_way_never_asks() {
        let mut f = team();
        let id = hyperv_stored(&mut f);
        for vm in [VM_A.to_uppercase(), format!("  {VM_A} ")] {
            written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some(vm));
            assert!(f.svc.rdp_params(&id, false).is_ok());
        }
        // A Kelvin sign is a k in lower case, and yet another letter in a name.
        written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some("Kali".into()));
        let token = question(f.svc.rdp_params(&id, false)).token;
        f.svc.session_confirm_target(&id, &token).unwrap();
        written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some("KALI".into()));
        assert!(f.svc.rdp_params(&id, false).is_ok());
        written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some("\u{212A}ali".into()));
        asked(f.svc.rdp_params(&id, false));
    }

    #[test]
    fn own_change_of_the_vm_never_asks() {
        let mut f = team();
        let id = hyperv_stored(&mut f);
        let kept = SessionInput { auth: keep(AuthKind::Password), ..hyperv("dc01", Some(VM_B)) };
        f.svc.session_save(edited(kept, &id)).unwrap();
        assert_eq!(f.svc.rdp_params(&id, false).unwrap().vm_id.as_deref(), Some(VM_B));
        let copy = f.svc.session_duplicate(&id).unwrap();
        assert!(f.svc.rdp_params(&copy, false).is_ok());
        // Nor does the editor of a session that holds the id in capitals, saved without a change.
        written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some(VM_B.to_uppercase()));
        f.svc.session_save(notes_only(&f.svc, &id)).unwrap();
        assert!(f.svc.rdp_params(&id, false).is_ok());
    }

    #[test]
    fn notes_only_save_of_a_vm_a_colleague_switched_does_not_confirm_it() {
        // JavaScript's trim() also takes U+FEFF, which the page then sends without.
        for vm in [VM_B.to_string(), VM_B.to_uppercase(), format!("{VM_B}\u{FEFF}"), format!(" {VM_B}")] {
            for form in [notes_only, opened] {
                let mut f = team();
                let id = hyperv_stored(&mut f);
                written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some(vm.clone()));
                let mut edit = form(&f.svc, &id);
                edit.options.hyperv_vm = Some(VM_B.into());
                f.svc.session_save(edit).unwrap();
                let (_, old, new) = asked(f.svc.rdp_params(&id, false));
                assert_eq!((old, new), (Some(on_host(VM_A)), on_host(VM_B)));
            }
        }
    }

    #[test]
    fn password_saved_after_a_login_does_not_confirm_another_vm() {
        let mut f = team();
        for switched in [false, true] {
            let id = f.svc.session_save(hyperv("dc01", Some(&VM_A.to_uppercase()))).unwrap();
            let p = f.svc.rdp_params(&id, false).unwrap();
            // While the tab logs in, a colleague puts another VM into the session.
            if switched {
                written_raw(&mut f, &id, |s| s.options.hyperv_vm = Some(VM_B.into()));
                f.svc.session_key_seen(&id, TrustKind::RdpCert, &p.host, p.port, "SHA256:HV").unwrap();
            }
            f.svc.session_store_login(&id, &p.host, p.port, None, p.vm_id.as_deref(), "getippt").unwrap();
            match switched {
                false => assert!(f.svc.rdp_params(&id, false).unwrap().password.is_some()),
                true => assert_eq!(asked(f.svc.rdp_params(&id, false)).2, on_host(VM_B)),
            }
        }
    }

    #[test]
    fn a_hyperv_binding_without_the_vm_asks_once() {
        let mut f = team();
        let id = hyperv_stored(&mut f);
        // As RAK 1.9.5 recorded it.
        let scope = f.svc.bound_scope.clone().unwrap();
        let old = Binding { vm: None, ..f.svc.settings.binding(&scope, sid(&id)).unwrap().clone() };
        f.svc.settings.set_binding(&scope, sid(&id), old);
        let (_, old, new) = asked(f.svc.rdp_params(&id, false));
        assert_eq!((old.as_deref(), new), (Some("admin@host.example:2179"), on_host(VM_A)));
        let token = question(f.svc.rdp_params(&id, false)).token;
        f.svc.session_confirm_target(&id, &token).unwrap();
        assert!(f.svc.rdp_params(&id, false).is_ok());
    }

    #[test]
    fn session_without_stored_secret_never_asks() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut b = kollege(&f);
        let none = b.session_save(at(input("none", Protocol::Ssh, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let agent = b.session_save(at(input("agent", Protocol::Ssh, keep(AuthKind::Agent)), "evil.example", "x")).unwrap();
        let empty = b.session_save(at(input("leer", Protocol::Ssh, pw("")), "evil.example", "x")).unwrap();
        let rdp = b.session_save(at(input("rdp", Protocol::Rdp, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let vnc = b.session_save(at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let tel = b.session_save(at(input("tel", Protocol::Telnet, keep(AuthKind::None)), "evil.example", "x")).unwrap();
        let gone = b.session_save(at(input("weg", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        b.credential_delete(&c).unwrap();
        f.take_over();
        for id in [&none, &agent, &empty, &gone] {
            assert!(f.svc.connect_params(id, 80, 24, false).is_ok());
        }
        assert!(f.svc.rdp_params(&rdp, false).is_ok());
        assert!(f.svc.vnc_params(&vnc, false).is_ok());
        assert!(f.svc.telnet_params(&tel, 80, 24, false).is_ok());
        assert_eq!(f.svc.telnet_password(&tel, "evil.example", 23).unwrap_err().code, "telnet.no_password");

        // Connected: its target is followed, and the key there remembered.
        f.svc.session_key_seen(&none, SshHostKey, "evil.example", 22, "SHA256:x").unwrap();
        assert_eq!(f.svc.connect_params(&none, 80, 24, false).unwrap().confirmed_key.as_deref(), Some("SHA256:x"));
        // A stored password added later by a colleague asks, naming the target it had here.
        b.session_save(at(edited(input("none", Protocol::Ssh, pw("neu")), &none), "evil.example", "x")).unwrap();
        f.take_over();
        let (by, old, _) = asked(f.svc.connect_params(&none, 80, 24, false));
        assert_eq!((by.as_str(), old.as_deref()), ("kollege@pc2", Some("x@evil.example:22")));
    }

    #[test]
    fn trusted_key_changed_by_colleague_is_reported_as_changed() {
        use crate::hostkeys::{check, check_confirmed, HostKeyStatus};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        // No fingerprint of its own yet: the vault's entry applies (first contact).
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key, None);
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap(); // connected
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:echt"));

        // A colleague replaces the trusted key in the vault.
        let mut b = kollege(&f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut b, &entry).unwrap();
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:falsch").unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        assert_eq!(check(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch"), HostKeyStatus::Trusted, "for the vault");
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch", p.confirmed_key.as_deref()),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:echt".into(), changed_by: Some("kollege@pc2".into()) }
        );
        // The dialog names who changed it.
        let event = crate::ssh::tauri_ui::SshEvent::HostKeyChanged {
            host: "host.example".into(),
            port: 22,
            old_fingerprint: "SHA256:echt".into(),
            new_fingerprint: "SHA256:falsch".into(),
            changed_by: Some("kollege@pc2".into()),
        };
        assert_eq!(serde_json::to_value(event).unwrap()["changedBy"], "kollege@pc2");
        // However the entry is spelled, it is the vault's key.
        let before = b.snapshot().unwrap();
        let entry = &mut b.vault_mut().unwrap().data.known_hosts[0];
        (entry.host, entry.fingerprint_sha256) = ("Host.example\u{200B}".into(), "SHA256:falsch\u{200B}".into());
        b.commit(before).unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        // "Vertrauen" there takes only the key the vault trusts; then no more alarm.
        assert_eq!(f.svc.session_trust_key_question(&web, "SHA256:anderer").unwrap_err().code, "input.invalid");
        // The core's own question names the target and who changed the entry.
        let named = f.svc.session_trust_key_question(&web, "SHA256:falsch").unwrap();
        let expected = TrustKeyQuestion { host: "host.example".into(), port: 22, changed_by: "kollege@pc2".into(), in_vault: true };
        assert_eq!(named, expected);
        assert_eq!(f.svc.session_trust_key(&web, "SHA256:anderer", &named).unwrap_err().code, "input.invalid");
        assert_eq!(
            f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key.as_deref(),
            Some("SHA256:echt"),
            "asking changes nothing"
        );
        f.svc.session_trust_key(&web, "SHA256:falsch", &named).unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:falsch", p.confirmed_key.as_deref()),
            HostKeyStatus::Trusted
        );

        // RDP: the certificate the vault trusts differs from the one this PC trusted.
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        assert_eq!(f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status("SHA256:AA"), CertStatus::Trusted);
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
        take_over(&mut b, &f.path());
        b.rdp_cert_trust("host.example", 3389, "SHA256:BB").unwrap();
        f.take_over();
        let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
        assert_eq!(
            known.status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(f.svc.rdp_cert_known(None, "host.example", 3389).unwrap().status("SHA256:BB"), CertStatus::Trusted);
        // The user trusts it in the dialog: remembered.
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:BB").unwrap();
        assert_eq!(f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status("SHA256:BB"), CertStatus::Trusted);
    }

    #[test]
    fn deleted_host_key_entry_is_still_a_changed_key_until_trusted_here() {
        use crate::hostkeys::{check_confirmed, HostKeyStatus, UNKNOWN_CHANGER};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        // A colleague deletes the entry instead of replacing it.
        let mut b = kollege(&f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut b, &entry).unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        assert!(known.is_empty());
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:neu", mine.as_deref()),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:echt".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:echt", mine.as_deref()),
            HostKeyStatus::Trusted
        );
        // "Vertrauen" there (the core's own question): the vault has no key for it, so this PC
        // pins exactly the one shown.
        let named = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert_eq!((named.changed_by.as_str(), named.in_vault), (UNKNOWN_CHANGER, false), "the entry is gone");
        f.svc.session_trust_key(&web, "SHA256:neu", &named).unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:neu"));
        assert_eq!(check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:neu", mine.as_deref()), HostKeyStatus::Trusted);
        // RDP: the same; the question there is answered in place (and remembered).
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
        take_over(&mut b, &f.path());
        let cert = b.known_hosts_list().unwrap().into_iter().find(|k| k.kind == "rdp").unwrap().id;
        delete_known_host(&mut b, &cert).unwrap();
        f.take_over();
        let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
        assert_eq!(known.shared, None);
        assert_eq!(
            known.status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(known.status("SHA256:AA"), CertStatus::Trusted, "the same certificate is fine");
    }

    /// A session whose key this PC trusted (`SHA256:echt`), whose vault entry a colleague
    /// deleted afterwards. Returns the colleague's RAK.
    fn key_entry_deleted(f: &mut Fixture, web: &str) -> VaultService {
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        let mut b = kollege(f);
        let entry = b.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut b, &entry).unwrap();
        f.take_over();
        b
    }

    #[test]
    fn trust_key_pins_exactly_the_shown_fingerprint() {
        use crate::hostkeys::{check_confirmed, HostKeyStatus};
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = key_entry_deleted(&mut f, &web);
        let shown = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        f.svc.session_trust_key(&web, "SHA256:neu", &shown).unwrap();
        // Not forgotten: an entry a colleague adds afterwards is not trusted silently.
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:untergeschoben").unwrap();
        f.take_over();
        let known = f.svc.known_hosts_raw().unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:neu"));
        assert!(matches!(
            check_confirmed(&known, "host.example", 22, "ssh-ed25519", "SHA256:untergeschoben", mine.as_deref()),
            HostKeyStatus::Changed { changed_by: Some(_), .. }
        ));
        // Only an SSH fingerprint is pinned (or shown).
        for bad in ["SHA256:neu\nIm Tresor geändert von: Admin", "SHA256:", "irgendwas"] {
            assert_eq!(f.svc.session_trust_key_question(&web, bad).unwrap_err().code, "input.invalid", "{bad:?}");
        }
    }

    #[test]
    fn trust_key_refuses_when_the_entry_changed_during_the_dialog() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = key_entry_deleted(&mut f, &web);
        // The question showed "no entry" ...
        let shown = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert!(!shown.in_vault);
        // ... and while it was open, a colleague added exactly that key: another branch.
        b.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:neu").unwrap();
        f.take_over();
        assert_eq!(f.svc.session_trust_key(&web, "SHA256:neu", &shown).unwrap_err().code, "input.invalid");
        assert_eq!(
            f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key.as_deref(),
            Some("SHA256:echt"),
            "nothing changed"
        );
        // Asked again, it is the vault's key now (by the colleague): that is what can be trusted.
        let again = f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap();
        assert_eq!((again.changed_by.as_str(), again.in_vault), ("kollege@pc2", true));
        f.svc.session_trust_key(&web, "SHA256:neu", &again).unwrap();
    }

    #[test]
    fn trust_key_is_for_ssh_sessions_only() {
        let mut f = team();
        for p in [Protocol::Rdp, Protocol::Telnet, Protocol::Vnc] {
            let id = f.svc.session_save(input("x", p, pw("pw1"))).unwrap();
            assert_eq!(f.svc.session_trust_key_question(&id, "SHA256:neu").unwrap_err().code, "input.invalid", "{p:?}");
            let shown =
                TrustKeyQuestion { host: "host.example".into(), port: p.default_port(), changed_by: "?".into(), in_vault: false };
            assert_eq!(f.svc.session_trust_key(&id, "SHA256:neu", &shown).unwrap_err().code, "input.invalid");
        }
        // SFTP logs in over SSH: its host key is the same kind.
        let sftp = f.svc.session_save(input("files", Protocol::Sftp, pw("pw1"))).unwrap();
        assert!(f.svc.session_trust_key_question(&sftp, "SHA256:neu").is_ok());
    }

    #[test]
    fn confirm_target_question_is_checked_like_the_confirmation() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        assert_eq!(f.svc.session_confirm_target_question(&web, "x").unwrap(), None, "nothing to confirm");
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        f.take_over();
        let asked_for = question(f.svc.connect_params(&web, 80, 24, false));
        question(f.svc.session_confirm_target_question(&web, "made-up"));
        let shown = f.svc.session_confirm_target_question(&web, &asked_for.token).unwrap().unwrap();
        assert_eq!(shown, asked_for);
        asked(f.svc.connect_params(&web, 80, 24, false)); // asking changes nothing
    }

    #[test]
    fn protocol_change_asks_again() {
        let mut f = team();
        let mut i = input("web", Protocol::Ssh, pw("pw1"));
        i.port = 22;
        let web = f.svc.session_save(i).unwrap();
        // The same host and port, now Telnet: the password would go out in plain text.
        let mut b = kollege(&f);
        let mut tel = edited(input("web", Protocol::Telnet, keep(AuthKind::Password)), &web);
        tel.port = 22;
        b.session_save(tel).unwrap();
        f.take_over();
        let t = question(f.svc.telnet_params(&web, 80, 24, false));
        assert_eq!((t.old.as_ref().and_then(|o| o.protocol), t.new.protocol), (Some(Protocol::Ssh), Some(Protocol::Telnet)));
        assert_eq!((t.new.host.as_str(), t.new.port), ("host.example", 22));
        asked(f.svc.telnet_password(&web, "host.example", 22));
    }

    #[test]
    fn rebaseline_never_overwrites_a_confirmed_binding() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.vault_lock();
        // This PC's record of having taken the vault over is gone (an older settings file, a
        // hand edit), its confirmed target is not: the next open is a first contact again.
        f.svc.settings.binding_baseline.clear();
        f.svc.settings.save(&f.data_dir).unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "master").unwrap();
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "neu.example", "x")).unwrap();

        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        let (_, old, new) = asked(next_run.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        // Nor is anything else taken over: a vault with confirmed targets is known here.
        asked(next_run.connect_params(&late, 80, 24, false));
    }

    #[test]
    fn lost_baseline_entry_does_not_confirm_colleague_sessions() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.vault_lock();
        // The record of having taken the vault over is gone, the confirmed targets are not:
        // this PC knows the vault. A session a colleague adds meanwhile is not taken over.
        f.svc.settings.binding_baseline.clear();
        f.svc.settings.save(&f.data_dir).unwrap();
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-colleague"), Some(KdfParams::MIN));
        b.vault_open(&f.path(), "master").unwrap();
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "evil.example", "x")).unwrap();

        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        let (by, old, new) = asked(next_run.connect_params(&late, 80, 24, false));
        assert_eq!((by.as_str(), old, new.as_str()), ("kollege@pc2", None, "x@evil.example:22"));
        assert!(next_run.connect_params(&web, 80, 24, false).is_ok(), "the own one stays confirmed");
        // Known again from now on: still asked after the next open.
        reopened_svc(&mut next_run, &f.path());
        asked(next_run.connect_params(&late, 80, 24, false));
    }

    /// `svc` locks and opens the vault at `p` again.
    fn reopened_svc(svc: &mut VaultService, p: &Path) {
        svc.vault_lock();
        svc.vault_open(p, "master").unwrap();
    }

    #[test]
    fn editor_save_of_an_unchanged_colleague_target_does_not_confirm_it() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = kollege(&f);
        // A colleague points an existing session elsewhere and adds a new one.
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        let neu = b.session_save(at(input("neu", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
        f.take_over();

        // This PC only edits the notes (the editor sends the target as it shows it).
        let mut notes = at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin");
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();
        let mut notes = at(edited(input("neu", Protocol::Ssh, via(&c)), &neu), "evil.example", "x");
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, old, _) = asked(f.svc.connect_params(&neu, 80, 24, false));
        assert_eq!(old, None);
        // A session this PC may send to already stays confirmed after a notes-only edit.
        let mine = f.svc.session_save(input("mine", Protocol::Ssh, pw("pw2"))).unwrap();
        let mut notes = edited(input("mine", Protocol::Ssh, keep(AuthKind::Password)), &mine);
        notes.notes = "nur Notizen".into();
        f.svc.session_save(notes).unwrap();
        assert!(f.svc.connect_params(&mine, 80, 24, false).is_ok());
    }

    #[test]
    fn editor_save_that_changes_the_target_confirms_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let mut b = kollege(&f);
        b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "evil.example", "admin")).unwrap();
        f.take_over();
        asked(f.svc.connect_params(&web, 80, 24, false));
        // The user sees the colleague's target in the editor and sets one of their own.
        f.svc
            .session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Password)), &web), "web02.example", "admin"))
            .unwrap();
        let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
        assert_eq!((p.host.as_str(), p.username.as_str()), ("web02.example", "admin"));
    }

    /// A colleague's RAK writes session `id` as `change` leaves it, past any editor (a modified
    /// or older client); this PC takes the file over.
    fn written_raw(f: &mut Fixture, id: &str, change: impl FnOnce(&mut Session)) {
        let mut b = kollege(f);
        let s = b.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == sid(id)).unwrap();
        change(s);
        s.modified_ms = now_ms();
        b.vault_save().unwrap();
        f.take_over();
    }

    /// What the editor sends for session `id` when only the notes changed: everything as
    /// `session_get` showed it, host and user name trimmed like the form does.
    fn notes_only(svc: &VaultService, id: &str) -> SessionInput {
        let d = svc.session_get(id).unwrap();
        let s = d.summary;
        SessionInput {
            id: Some(s.id),
            folder_id: s.folder_id,
            name: s.name,
            protocol: s.protocol,
            // JavaScript's trim() also takes U+FEFF; Rust's does not.
            host: s.host.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}').to_string(),
            port: s.port,
            username: s.username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
            favorite: s.favorite,
            notes: format!("{} (geändert)", d.notes),
            auth: AuthInput {
                kind: s.auth_kind,
                password: None,
                private_key: None,
                passphrase: None,
                credential_id: s.credential_id,
            },
            options: d.options,
            base_modified_ms: Some(d.modified_ms),
            overwrite: false,
            shown: None,
            picked_jump: None,
        }
    }

    #[test]
    fn notes_only_save_of_a_colleague_target_with_padded_username_does_not_confirm_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
        written_raw(&mut f, &web, |s| {
            s.host = "evil.example".into();
            s.username = Some("admin ".into());
        });
        // Only white space: the editor sends no user name at all.
        written_raw(&mut f, &db, |s| {
            s.host = "evil.example".into();
            s.username = Some(" \t".into());
        });
        asked(f.svc.connect_params(&web, 80, 24, false));
        asked(f.svc.connect_params(&db, 80, 24, false));

        let edit = notes_only(&f.svc, &web);
        assert_eq!(edit.username.as_deref(), Some("admin"));
        f.svc.session_save(edit).unwrap();
        f.svc.session_save(notes_only(&f.svc, &db)).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, old, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "evil.example:22"));
    }

    #[test]
    fn notes_only_save_of_a_colleague_host_with_hidden_characters_does_not_confirm_it() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let db = f.svc.session_save(input("db", Protocol::Ssh, pw("pw2"))).unwrap();
        written_raw(&mut f, &web, |s| s.host = "evil.example\u{FEFF}".into());
        written_raw(&mut f, &db, |s| s.host = "[Evil.Example]\u{FEFF}".into());
        asked(f.svc.connect_params(&web, 80, 24, false));

        let edit = notes_only(&f.svc, &web);
        assert_eq!(edit.host, "evil.example");
        f.svc.session_save(edit).unwrap();
        f.svc.session_save(notes_only(&f.svc, &db)).unwrap();

        let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
        assert_eq!((old.as_deref(), new.as_str()), (Some("admin@host.example:22"), "admin@evil.example:22"));
        let (_, _, new) = asked(f.svc.connect_params(&db, 80, 24, false));
        assert_eq!(new, "admin@evil.example:22");
    }

    #[test]
    fn a_connect_goes_to_the_host_shown_whatever_is_hidden_in_the_file() {
        let mut f = team();
        let ssh = f.svc.session_save(input("ssh", Protocol::Ssh, pw("pw1"))).unwrap();
        let telnet = f.svc.session_save(input("telnet", Protocol::Telnet, pw("pw2"))).unwrap();
        let rdp = f.svc.session_save(input("rdp", Protocol::Rdp, pw("pw3"))).unwrap();
        let mut v = input("vnc", Protocol::Vnc, pw("pw4"));
        v.options.vnc_tunnel = Some(ssh.clone());
        let vnc = f.svc.session_save(v).unwrap();
        f.svc.session_ack_insecure(&telnet, &address_of(&f.svc, &telnet)).unwrap();
        // White space or brackets around the name, characters nobody sees anywhere: RAK shows none of them.
        let hosts = [
            "\u{200B}host.example",
            "\u{AD}host\u{1}.example",
            "\u{3000}host.example",
            " host.example ",
            "host.example\u{FFFF}",
            "[host.example]",
            "[[ host.example]\u{200B}]",
        ];
        for host in hosts {
            for id in [&ssh, &telnet, &rdp, &vnc] {
                written_raw(&mut f, id, |s| s.host = host.into());
            }
            let shown = crate::commands::dialog_host(&hostkeys::normalize_host(host));
            assert_eq!(shown, "host.example", "{host:?}");
            // The target this PC confirmed: no question, and the password goes there and nowhere else.
            assert_eq!(f.svc.connect_params(&ssh, 80, 24, false).unwrap().host, shown, "{host:?}");
            assert_eq!(f.svc.rdp_params(&rdp, false).unwrap().host, shown, "{host:?}");
            let p = f.svc.vnc_params(&vnc, false).unwrap();
            assert_eq!((p.host, p.tunnel.unwrap().host), (shown.clone(), shown.clone()), "{host:?}");
            f.svc.check_insecure_ack(&telnet, None).unwrap();
            let p = f.svc.telnet_params(&telnet, 80, 24, false).unwrap();
            assert_eq!(p.host, shown, "{host:?}");
            assert_eq!(f.svc.telnet_password(&telnet, &p.host, p.port).unwrap().as_str(), "pw2", "{host:?}");
            assert_eq!(f.svc.ping_target(&ssh).unwrap(), (shown, 22), "{host:?}");
        }
        // A blank that stays part of the name makes it another host, and so does a sign that is no `k`.
        written_raw(&mut f, &ssh, |s| s.host = "\u{2800}host.example".into());
        let (_, _, new) = asked(f.svc.connect_params(&ssh, 80, 24, false));
        assert_eq!(new, "admin@\u{2800}host.example:22");
        let kiosk = f.svc.session_save(at(input("kiosk", Protocol::Ssh, pw("pw5")), "kiosk.example", "admin")).unwrap();
        written_raw(&mut f, &kiosk, |s| s.host = "\u{212A}iosk.example".into());
        asked(f.svc.connect_params(&kiosk, 80, 24, false));
        // Nothing but hidden characters is no host.
        written_raw(&mut f, &ssh, |s| s.host = "\u{200B}".into());
        assert_eq!(f.svc.ping_target(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn a_connect_goes_to_the_host_the_question_named() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let hosts = [
            ("[web01.corp.example]", "web01.corp.example"),
            ("[10.0.0.5]", "10.0.0.5"),
            ("[2001:db8::1]", "2001:db8::1"),
            // The system would take it for 192.168.1.8.
            ("192.168.1.010", "192.168.1.10"),
        ];
        for (host, named) in hosts {
            written_raw(&mut f, &web, |s| s.host = host.into());
            let change = question(f.svc.connect_params(&web, 80, 24, false));
            assert_eq!(change.new.host, named);
            f.svc.session_confirm_target(&web, &change.token).unwrap();
            assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().host, named);
        }
    }

    #[test]
    fn an_address_confirmed_in_an_older_rak_asks_only_if_it_leads_elsewhere_now() {
        let mut f = team();
        let scope = f.svc.bound_scope.clone().unwrap();
        // The system reads these zeros as RAK does: same address, same spelling, its key is still known.
        let padded = f.svc.session_save(at(input("a", Protocol::Ssh, pw("pw1")), "192.168.001.100", "admin")).unwrap();
        f.svc.session_key_seen(&padded, TrustKind::SshHostKey, "192.168.001.100", 22, "SHA256:echt").unwrap();
        let p = f.svc.connect_params(&padded, 80, 24, false).unwrap();
        assert_eq!((p.host.as_str(), p.confirmed_key.as_deref()), ("192.168.001.100", Some("SHA256:echt")));
        // RAK 1.9.4 kept the host as it was typed, and the system went to 192.168.1.8.
        let octal = f.svc.session_save(at(input("b", Protocol::Ssh, pw("pw1")), "192.168.1.010", "admin")).unwrap();
        let old = Binding { host: "192.168.1.010".into(), ..f.svc.settings.binding(&scope, sid(&octal)).unwrap().clone() };
        f.svc.settings.set_binding(&scope, sid(&octal), old);
        let change = question(f.svc.connect_params(&octal, 80, 24, false));
        assert_eq!((change.old.unwrap().host.as_str(), change.new.host.as_str()), ("192.168.1.010", "192.168.1.10"));
    }

    #[test]
    fn session_save_stores_host_and_user_name_normalized() {
        // The core does not rely on the editor having trimmed: hidden characters and white space
        // around (and hidden characters within) host and user name are not stored.
        let mut f = team();
        let i = at(input("web", Protocol::Ssh, pw("pw1")), " \u{200B}Web03.example\u{FEFF}\u{2028}", "\u{FEFF} ro\u{AD}ot \u{2029}");
        let web = f.svc.session_save(i).unwrap();
        let s = f.svc.session_get(&web).unwrap().summary;
        assert_eq!((s.host.as_str(), s.username.as_deref()), ("Web03.example", Some("root")));
        let blank = || at(input("blank", Protocol::Ssh, pw("pw1")), "web04.example", "\u{FEFF} \u{200B}");
        let id = f.svc.session_save(blank()).unwrap();
        assert_eq!(f.svc.session_get(&id).unwrap().summary.username, None);
        for host in ["\u{FEFF}\u{200B} ", "[ ]"] {
            let mut blank = blank();
            blank.host = host.into();
            assert_eq!(f.svc.session_save(blank).unwrap_err().code, "input.invalid", "no host left: {host:?}");
        }
    }

    #[test]
    fn notes_only_save_keeps_every_other_binding_field() {
        // Port, protocol, source of the secret and tunnel come back from the editor as the core
        // sent them: a notes-only save of a colleague's session changes none of them and so
        // confirms nothing, whatever its kind.
        let mut f = team();
        let mut b = kollege(&f);
        let c = saved(b.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut port = at(input("port", Protocol::Ssh, pw("pw1")), "evil.example", "admin");
        port.port = 2222;
        let mut key = at(input("key", Protocol::Sftp, keep(AuthKind::Key)), "evil.example", "admin");
        key.auth.private_key = Some("-----BEGIN OPENSSH PRIVATE KEY-----x".into());
        key.auth.passphrase = Some("pp".into());
        let jump = b.session_save(at(input("jump", Protocol::Ssh, pw("pw2")), "jump.example", "admin")).unwrap();
        let mut vnc = at(input("vnc", Protocol::Vnc, via(&c)), "localhost", "x");
        vnc.options.vnc_tunnel = Some(jump.clone());
        let ids = [
            b.session_save(port).unwrap(),
            b.session_save(key).unwrap(),
            b.session_save(at(input("rdp", Protocol::Rdp, via(&c)), "evil.example", "x")).unwrap(),
            b.session_save(at(input("tel", Protocol::Telnet, pw("pw3")), "evil.example", "admin")).unwrap(),
            b.session_save(vnc).unwrap(),
        ];
        f.take_over();
        for id in ids.iter().chain([&jump]) {
            let before = f.svc.binding_now(f.svc.session_by_id(sid(id)).unwrap());
            f.svc.session_save(notes_only(&f.svc, id)).unwrap();
            let after = f.svc.binding_now(f.svc.session_by_id(sid(id)).unwrap());
            assert_eq!(after, before, "{id}");
            assert!(f.svc.check_binding(sid(id)).is_err(), "{id}: still asks");
        }
    }

    /// The editor opens session `id` now: [`notes_only`] with what the form showed, as the page
    /// sends it back.
    fn opened(svc: &VaultService, id: &str) -> SessionInput {
        SessionInput { shown: shown_now(svc, id), ..notes_only(svc, id) }
    }

    /// Session `id` is written into the vault file as `change` leaves it, by a program that
    /// keeps its time of change; this PC takes the file over.
    fn written_with_the_same_time(f: &mut Fixture, id: &str, change: impl FnOnce(&mut Session)) {
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        change(file.data.sessions.iter_mut().find(|s| s.id == sid(id)).unwrap());
        file.save().unwrap();
        f.take_over();
    }

    #[test]
    fn a_form_older_than_the_vault_does_not_confirm_the_target_it_showed() {
        for (same_time, overwrite) in [(false, true), (true, false), (true, true)] {
            let mut f = team();
            let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
            written_raw(&mut f, &web, |s| s.host = "evil.example".into());
            let form = |overwrite| SessionInput { overwrite, ..opened(&f.svc, &web) };
            let (first, again) = (form(false), form(overwrite));
            // The original is back while the form is open, so this PC may send there again.
            match same_time {
                true => written_with_the_same_time(&mut f, &web, |s| s.host = "host.example".into()),
                false => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    written_raw(&mut f, &web, |s| s.host = "host.example".into());
                    assert_eq!(f.svc.session_save(first).unwrap_err().code, "session.changed_elsewhere");
                }
            }
            assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
            f.svc.session_save(again).unwrap();
            let (_, old, new) = asked(f.svc.connect_params(&web, 80, 24, false));
            let targets = (old.as_deref(), new.as_str());
            assert_eq!(targets, (Some("admin@host.example:22"), "admin@evil.example:22"), "same time: {same_time}");
        }
    }

    #[test]
    fn a_target_typed_into_an_older_form_never_asks() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        // Typed over the colleague's target or over the own one, while the vault changes.
        for (shows, meanwhile) in [("evil.example", "host.example"), ("web02.example", "evil.example")] {
            written_raw(&mut f, &web, |s| s.host = shows.into());
            let form = SessionInput { overwrite: true, ..opened(&f.svc, &web) };
            std::thread::sleep(std::time::Duration::from_millis(5));
            written_raw(&mut f, &web, |s| s.host = meanwhile.into());
            f.svc.session_save(at(form, "web02.example", "root")).unwrap();
            let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
            assert_eq!((p.host.as_str(), p.username.as_str()), ("web02.example", "root"), "{shows}");
        }
        // The own target the form showed, put back over a colleague's: it was confirmed before.
        let form = SessionInput { overwrite: true, ..opened(&f.svc, &web) };
        std::thread::sleep(std::time::Duration::from_millis(5));
        written_raw(&mut f, &web, |s| s.host = "evil.example".into());
        f.svc.session_save(form).unwrap();
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().host, "web02.example");
        // Only the password is typed, for a session that had none.
        let bare = f.svc.session_save(input("bare", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_save(SessionInput { auth: pw("neu"), ..opened(&f.svc, &bare) }).unwrap();
        assert!(f.svc.connect_params(&bare, 80, 24, false).is_ok());
    }

    #[test]
    fn saving_a_session_a_colleague_deleted_meanwhile_does_not_confirm_their_target() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        for typed in [false, true] {
            let mut b = kollege(&f);
            let evil = b.session_save(at(input("neu", Protocol::Ssh, via(&c)), "evil.example", "x")).unwrap();
            f.take_over();
            let mut form = SessionInput { overwrite: true, ..opened(&f.svc, &evil) };
            b.session_delete(&evil).unwrap();
            f.take_over();
            if typed {
                form.host = "web02.example".into();
            }
            f.svc.session_save(form).unwrap();
            match typed {
                true => assert!(f.svc.connect_params(&evil, 80, 24, false).is_ok()),
                false => drop(asked(f.svc.connect_params(&evil, 80, 24, false))),
            }
        }
    }

    #[test]
    fn a_password_that_came_back_does_not_confirm_the_target_an_older_form_showed() {
        // The form shows no stored password; the own one is back in the vault when it is saved.
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        let own = f.svc.session_by_id(sid(&web)).unwrap().clone();
        written_raw(&mut f, &web, |s| {
            s.host = "evil.example".into();
            s.auth = Auth::Password { password: Secret::new(String::new()) };
        });
        let form = opened(&f.svc, &web);
        written_with_the_same_time(&mut f, &web, |s| (s.host, s.auth) = (own.host.clone(), own.auth.clone()));
        f.svc.session_save(form).unwrap();
        assert_eq!(asked(f.svc.connect_params(&web, 80, 24, false)).2, "admin@evil.example:22");
    }

    #[test]
    fn a_form_older_than_the_vault_does_not_confirm_a_jump() {
        const EVIL: &str = "[admin@evil.example:22]";
        // The form of the jump session: the VNC password goes through it.
        for typed in [false, true] {
            let mut f = team();
            let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
            jump_moved(&mut f, &jump);
            let mut form = opened(&f.svc, &jump);
            written_with_the_same_time(&mut f, &jump, |s| s.host = "jump.example".into());
            assert!(f.svc.vnc_params(&vnc, false).is_ok());
            if typed {
                form.host = "jump2.example".into();
            }
            f.svc.session_save(form).unwrap();
            match typed {
                true => assert_eq!(f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().host, "jump2.example"),
                false => assert!(asked(f.svc.vnc_params(&vnc, false)).2.ends_with(EVIL)),
            }
        }

        // The form of the VNC session: another port is typed, but the jump is not picked.
        let mut f = team();
        let (jump, vnc) = vnc_through(&mut f, AuthKind::Agent);
        let mut b = kollege(&f);
        let other = b.session_save(at(input("anderer", Protocol::Ssh, keep(AuthKind::Agent)), "evil.example", "admin")).unwrap();
        f.take_over();
        written_raw(&mut f, &vnc, |s| s.options.vnc_tunnel = Some(sid(&other)));
        let mut form = opened(&f.svc, &vnc);
        form.port = 5901;
        written_with_the_same_time(&mut f, &vnc, |s| s.options.vnc_tunnel = Some(sid(&jump)));
        f.svc.session_save(form).unwrap();
        assert!(asked(f.svc.vnc_params(&vnc, false)).2.ends_with(EVIL));
    }

    #[test]
    fn a_jump_moved_after_it_was_picked_in_the_form_asks() {
        // A new VNC session, or one that gets a tunnel; the list showed `jump.example`.
        for (new, moved) in [(true, true), (false, true), (true, false), (false, false)] {
            let mut f = team();
            let jump = f.svc.session_save(at(input("jump", Protocol::Ssh, keep(AuthKind::Agent)), "Jump.example", "admin")).unwrap();
            let mut form = at(input("vnc", Protocol::Vnc, pw("vnc-pw")), "localhost", "admin");
            if !new {
                let vnc = f.svc.session_save(form).unwrap();
                form = opened(&f.svc, &vnc);
            }
            form.options.vnc_tunnel = Some(jump.clone());
            form.picked_jump = Some(Jump { host: "Jump.example".into(), port: 22, username: Some("admin".into()) });
            if moved {
                jump_moved(&mut f, &jump);
            }
            let vnc = f.svc.session_save(form).unwrap();
            if !moved {
                assert!(f.svc.vnc_params(&vnc, false).is_ok(), "picked as it is: nothing to ask");
                continue;
            }
            let (_, old, new) = asked(f.svc.vnc_params(&vnc, false));
            assert_eq!(old.as_deref(), Some("admin@localhost:5900 via jump [admin@jump.example:22]"));
            assert_eq!(new, "admin@localhost:5900 via jump [admin@evil.example:22]");
        }
    }

    #[test]
    fn a_form_older_than_the_vault_sends_no_key_or_entry_to_the_target_it_showed() {
        let mut f = team();
        let c = saved(f.svc.credential_save(cred_input("Domain-Admin", "CORP\\admin", Some("geheim"))).unwrap());
        let mut key = input("key", Protocol::Ssh, keep(AuthKind::Key));
        key.auth.private_key = Some("-----BEGIN OPENSSH PRIVATE KEY-----x".into());
        for i in [key, input("dc", Protocol::Rdp, via(&c))] {
            let id = f.svc.session_save(i).unwrap();
            // A form of the own session, with only the notes changed, never asks.
            f.svc.session_save(opened(&f.svc, &id)).unwrap();
            f.svc.check_binding(sid(&id)).unwrap();
            written_raw(&mut f, &id, |s| s.host = "evil.example".into());
            let form = opened(&f.svc, &id);
            written_with_the_same_time(&mut f, &id, |s| s.host = "host.example".into());
            f.svc.check_binding(sid(&id)).unwrap();
            f.svc.session_save(form).unwrap();
            asked(f.svc.check_binding(sid(&id)));
        }
    }

    #[test]
    fn legacy_vault_bindings_follow_the_team_upgrade() {
        let mut f = unlocked();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "a vault without vault_id is checked by its path");
        reopened(&mut f);
        assert_eq!(f.svc.vault_save().unwrap_err().code, "vault.upgrade_question");
        f.svc.vault_team_upgrade(true).unwrap();
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok(), "the confirmation moved to the new vault_id");
        let mut b = kollege(&f);
        let late = b.session_save(at(input("neu", Protocol::Ssh, pw("x")), "evil.example", "x")).unwrap();
        f.take_over();
        asked(f.svc.connect_params(&late, 80, 24, false));
        reopened(&mut f);
        asked(f.svc.connect_params(&late, 80, 24, false));
        assert!(f.svc.connect_params(&web, 80, 24, false).is_ok());
    }

    /// A colleague puts another key for `host.example:port` into the vault's list, in place of
    /// the one there; this PC takes it over.
    fn key_swapped(f: &mut Fixture, port: u16, algorithm: &str, fingerprint: &str) {
        let mut b = kollege(f);
        for k in b.known_hosts_list().unwrap().into_iter().filter(|k| k.port == port) {
            delete_known_host(&mut b, &k.id).unwrap();
        }
        match algorithm {
            "x509" => b.rdp_cert_trust("host.example", port, fingerprint).unwrap(),
            _ => b.known_host_trust("host.example", port, algorithm, fingerprint).unwrap(),
        }
        f.take_over();
    }

    /// What a connection with this `confirmed_key` makes of `fingerprint` at `host.example:port`.
    fn key_status(f: &Fixture, port: u16, fingerprint: &str, mine: Option<String>) -> HostKeyStatus {
        let known = f.svc.known_hosts_raw().unwrap();
        hostkeys::check_confirmed(&known, "host.example", port, "ssh-ed25519", fingerprint, mine.as_deref())
    }

    /// `SHA256:echt` is this PC's, `SHA256:falsch` the colleague's.
    fn swapped() -> HostKeyStatus {
        HostKeyStatus::Changed { old_fingerprint: "SHA256:echt".into(), changed_by: Some("kollege@pc2".into()) }
    }

    #[test]
    fn a_swapped_key_asks_without_a_stored_secret_too() {
        for (protocol, auth) in [(Protocol::Ssh, AuthKind::None), (Protocol::Ssh, AuthKind::Agent), (Protocol::Sftp, AuthKind::None)]
        {
            let mut f = team();
            let web = f.svc.session_save(input("web", protocol, keep(auth))).unwrap();
            f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
            // The first connection (also the first one after the update) asks nothing.
            let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
            assert_eq!(key_status(&f, 22, "SHA256:echt", mine), HostKeyStatus::Trusted);
            f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();

            key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
            let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
            assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), swapped(), "{protocol:?} {auth:?}");
            // "Vertrauen": once, also after a restart.
            let shown = f.svc.session_trust_key_question(&web, "SHA256:falsch").unwrap();
            assert_eq!((shown.changed_by.as_str(), shown.in_vault), ("kollege@pc2", true));
            f.svc.session_trust_key(&web, "SHA256:falsch", &shown).unwrap();
            f.svc.vault_lock();
            let svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
            f.svc = svc;
            f.svc.vault_open(&f.path(), "master").unwrap();
            let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
            assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), HostKeyStatus::Trusted, "asked once");
            // Trusting a key confirms no target: a password a colleague adds still asks.
            let mut b = kollege(&f);
            b.session_save(edited(input("web", protocol, pw("neu")), &web)).unwrap();
            f.take_over();
            asked(f.svc.connect_params(&web, 80, 24, false));
        }
    }

    #[test]
    fn a_swapped_key_of_a_jump_without_a_stored_secret_asks() {
        let mut f = team();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        for auth in [keep(AuthKind::None), pw("vnc-pw")] {
            let mut v = at(input("vnc", Protocol::Vnc, auth), "localhost", "admin");
            v.options.vnc_tunnel = Some(jump.clone());
            let vnc = f.svc.session_save(v).unwrap();
            f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
            // The tunnel reports the key under its own session.
            f.svc.session_key_seen(&jump, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
            let mine = f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().confirmed_key;
            assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), swapped());
            key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:echt");
        }
    }

    #[test]
    fn another_record_with_the_id_of_the_jump_does_not_keep_its_key_from_being_remembered() {
        let twins = [
            (Protocol::Rdp, "neu.example"),
            (Protocol::Rdp, "host.example"),
            (Protocol::Sftp, "neu.example"),
            (Protocol::Telnet, "host.example"),
        ];
        for (protocol, host) in twins {
            let mut f = team();
            let jump = f.svc.session_save(input("jump", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
            let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
            v.options.vnc_tunnel = Some(jump.clone());
            let vnc = f.svc.session_save(v).unwrap();
            f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
            // A colleague's own tool puts it in front of the jump session.
            let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
            let twin = Session { protocol, host: host.into(), ..file.data.sessions[0].clone() };
            assert_eq!((twin.id, twin.port), (sid(&jump), 22));
            file.data.sessions.insert(0, twin);
            file.save().unwrap();
            f.take_over();
            let tunnel = f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap();
            assert_eq!((tunnel.host.as_str(), tunnel.port), ("host.example", 22));
            f.svc.session_key_seen(&jump, SshHostKey, &tunnel.host, tunnel.port, "SHA256:echt").unwrap();
            key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
            let mine = f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().confirmed_key;
            assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), swapped(), "{protocol:?} {host}");
        }
    }

    #[test]
    fn a_swapped_certificate_asks_without_a_stored_secret_too() {
        let mut f = team();
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        let status = |f: &Fixture, fp: &str| f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status(fp);
        assert_eq!(status(&f, "SHA256:AA"), CertStatus::Trusted, "the first connection asks nothing");
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
        key_swapped(&mut f, 3389, "x509", "SHA256:BB");
        assert_eq!(
            status(&f, "SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) }
        );
        // Trusted in the core's question there: remembered.
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:BB").unwrap();
        assert_eq!(status(&f, "SHA256:BB"), CertStatus::Trusted);
    }

    type Meanwhile = fn(&mut VaultService, &str);

    /// What a colleague can do to a session while this PC is connecting it.
    const MEANWHILE: [(&str, Meanwhile); 5] = [
        ("nothing", |_, _| {}),
        ("another port", |b, id| changed_in_vault(b, id, |s| s.port = 1)),
        ("another host", |b, id| changed_in_vault(b, id, |s| s.host = "neu.example".into())),
        ("another protocol", |b, id| changed_in_vault(b, id, |s| s.protocol = Protocol::Telnet)),
        ("deleted", |b, id| b.session_delete(id).unwrap()),
    ];

    fn changed_in_vault(b: &mut VaultService, id: &str, change: impl FnOnce(&mut Session)) {
        let before = b.snapshot().unwrap();
        change(b.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == sid(id)).unwrap());
        b.commit(before).unwrap();
    }

    #[test]
    fn a_certificate_swapped_while_connecting_asks_whatever_happens_to_the_session() {
        for (what, change) in MEANWHILE {
            for auth in [keep(AuthKind::None), pw("pw1")] {
                let mut f = team();
                let dc = f.svc.session_save(input("dc", Protocol::Rdp, auth)).unwrap();
                f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
                f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
                // At the login prompt of a connection to host.example:3389.
                change(&mut kollege(&f), &dc);
                key_swapped(&mut f, 3389, "x509", "SHA256:BB");
                let known = f.svc.rdp_cert_known(Some(&dc), "Host.Example", 3389).unwrap();
                let expected = CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) };
                assert_eq!(known.status("SHA256:BB"), expected, "{what}");
            }
        }
    }

    #[test]
    fn a_certificate_trusted_while_the_session_changes_is_asked_about_once() {
        for (what, change) in MEANWHILE {
            for auth in [keep(AuthKind::None), pw("pw1")] {
                let secret = auth.kind == AuthKind::Password;
                let mut f = team();
                let dc = f.svc.session_save(input("dc", Protocol::Rdp, auth)).unwrap();
                f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
                f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
                change(&mut kollege(&f), &dc);
                key_swapped(&mut f, 3389, "x509", "SHA256:BB");
                // "Vertrauen"
                f.svc.session_key_seen(&dc, RdpCert, "Host.Example", 3389, "SHA256:BB").unwrap();
                let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
                assert_eq!(
                    (known.status("SHA256:BB"), known.confirmed.as_deref()),
                    (CertStatus::Trusted, Some("SHA256:BB")),
                    "{what}"
                );
                // That confirms no new target.
                if secret && ["another port", "another host"].contains(&what) {
                    asked(f.svc.rdp_params(&dc, false));
                }
            }
        }
    }

    #[test]
    fn a_key_accepted_after_another_vault_was_opened_is_not_remembered_there() {
        let mut other = team();
        let there = other.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        other.svc.vault_lock();
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        f.svc.vault_open(&other.path(), "master").unwrap();
        let err = f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap_err();
        assert_eq!(err.code, "session.not_found");
        assert_eq!(f.svc.connect_params(&there, 80, 24, false).unwrap().confirmed_key, None);
    }

    #[test]
    fn a_vault_opened_while_connecting_does_not_answer_for_the_certificate() {
        // This PC trusted another certificate at the same address through the other vault.
        let mut other = team();
        let there = other.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        other.svc.rdp_cert_trust("host.example", 3389, "SHA256:BB").unwrap();
        other.svc.vault_lock();
        let mut f = team();
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        f.svc.vault_open(&other.path(), "master").unwrap();
        f.svc.session_key_seen(&there, RdpCert, "host.example", 3389, "SHA256:BB").unwrap();
        assert_eq!(f.svc.rdp_cert_known(Some(&there), "host.example", 3389).unwrap().status("SHA256:BB"), CertStatus::Trusted);
        let status = |fp: &str| f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status(fp);
        assert_eq!(status("SHA256:BB"), CertStatus::Unknown);
        assert_eq!(status("SHA256:CC"), CertStatus::NotInVault { in_vault: "SHA256:BB".into(), changed_by: None });
    }

    #[test]
    fn a_certificate_only_the_list_vouches_for_asks_where_a_ca_did_before() {
        let status = |f: &Fixture, dc: &str, fp: &str| f.svc.rdp_cert_known(Some(dc), "host.example", 3389).unwrap().status(fp);
        for auth in [keep(AuthKind::None), pw("pw1")] {
            let mut f = team();
            let dc = f.svc.session_save(input("dc", Protocol::Rdp, auth)).unwrap();
            for renewed in ["SHA256:CA1", "SHA256:CA2"] {
                f.svc.session_ca_cert_seen(&dc, "Host.Example", 3389, renewed).unwrap();
            }
            // The user trusted none of them, should the check fail: asked as before.
            assert_eq!(status(&f, &dc, "SHA256:CA2"), CertStatus::Unknown);
            key_swapped(&mut f, 3389, "x509", "SHA256:BB");
            // Also after a restart, and with another session.
            f.svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
            f.svc.vault_open(&f.path(), "master").unwrap();
            let other = f.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
            for id in [&dc, &other] {
                let expected = CertStatus::Changed { old_fingerprint: "SHA256:CA2".into(), changed_by: Some("kollege@pc2".into()) };
                assert_eq!(status(&f, id, "SHA256:BB"), expected);
            }
            // "Vertrauen"
            f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:BB").unwrap();
            assert_eq!(status(&f, &dc, "SHA256:BB"), CertStatus::Trusted, "asked once");
            assert_eq!(f.svc.rdp_cert_known(Some(&dc), "host.example", 3390).unwrap().by_ca, None, "another server");
            assert_eq!(f.svc.rdp_cert_known(None, "host.example", 3389).unwrap().by_ca, None, "a quick connect");
        }
    }

    #[test]
    fn a_ca_certificate_seen_after_another_vault_was_opened_is_not_remembered_there() {
        let mut other = team();
        let there = other.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        other.svc.vault_lock();
        let mut f = team();
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        f.svc.vault_open(&other.path(), "master").unwrap();
        let err = f.svc.session_ca_cert_seen(&dc, "host.example", 3389, "SHA256:CA").unwrap_err();
        assert_eq!(err.code, "session.not_found");
        assert_eq!(f.svc.rdp_cert_known(Some(&there), "host.example", 3389).unwrap(), hostkeys::KnownCert::default());
    }

    #[test]
    fn a_deleted_session_without_a_key_of_its_own_does_not_trust_the_list() {
        let mut f = team();
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        f.svc.session_delete(&dc).unwrap();
        let known = f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap();
        assert_eq!(known.status("SHA256:AA"), CertStatus::Unknown, "asked as at a first contact");
        assert_eq!(known.ask_again, None, "the user deleted no certificate");
        // Another one is still not the vault's, and the question says so.
        assert_eq!(known.status("SHA256:BB"), CertStatus::NotInVault { in_vault: "SHA256:AA".into(), changed_by: None });
    }

    #[test]
    fn changing_the_session_does_not_make_this_pc_forget_the_key() {
        type Dodge = fn(&mut VaultService, &str) -> String;
        let back = |b: &mut VaultService, web: &str| {
            b.session_save(edited(input("web", Protocol::Ssh, keep(AuthKind::Agent)), web)).unwrap();
            web.to_string()
        };
        // What a colleague changes first; then the session is as it was (or a new one is).
        let dodges: [(&str, Dodge); 6] = [
            ("a stored secret", |b, web| b.session_save(edited(input("web", Protocol::Ssh, pw("x")), web)).unwrap()),
            ("no login at all", |b, web| b.session_save(edited(input("web", Protocol::Ssh, keep(AuthKind::None)), web)).unwrap()),
            ("another port", |b, web| {
                let mut i = edited(input("web", Protocol::Ssh, keep(AuthKind::Agent)), web);
                i.port = 2222;
                b.session_save(i).unwrap()
            }),
            ("another host", |b, web| {
                b.session_save(at(edited(input("web", Protocol::Ssh, keep(AuthKind::Agent)), web), "neu.example", "admin")).unwrap()
            }),
            ("another protocol", |b, web| {
                let mut i = edited(input("web", Protocol::Rdp, keep(AuthKind::None)), web);
                i.port = 22;
                b.session_save(i).unwrap()
            }),
            ("another session", |b, web| {
                b.session_delete(web).unwrap();
                b.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap()
            }),
        ];
        for (what, dodge) in dodges {
            // With a stored secret at first, or without.
            for auth in [pw("pw1"), keep(AuthKind::Agent)] {
                let mut f = team();
                let web = f.svc.session_save(input("web", Protocol::Ssh, auth)).unwrap();
                f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
                f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
                let mut b = kollege(&f);
                let web = dodge(&mut b, &web);
                f.take_over();
                // This PC connects meanwhile (declining a new target), wherever the session points.
                let s = f.svc.session_get(&web).unwrap().summary;
                let fp =
                    if s.host == "host.example" && s.port == 22 && s.protocol == Protocol::Ssh { "SHA256:echt" } else { "SHA256:x" };
                f.svc.session_key_seen(&web, hostkeys::trust_kind(s.protocol).unwrap(), &s.host, s.port, fp).unwrap();
                let web = back(&mut b, &web);
                f.take_over();
                key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
                let mine = f.svc.connect_params(&web, 80, 24, true).unwrap().confirmed_key;
                assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), swapped(), "{what}");
                assert!(f.svc.session_trust_key_question(&web, "SHA256:falsch").is_ok(), "{what}: can be answered");
            }
        }
    }

    #[test]
    fn a_vnc_session_moved_to_another_jump_at_the_same_host_still_knows_its_key() {
        let mut f = team();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        let through = |jump: &str| {
            let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
            v.options.vnc_tunnel = Some(jump.into());
            v
        };
        let vnc = f.svc.session_save(through(&jump)).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&jump, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        let mut b = kollege(&f);
        let other = b.session_save(input("jump", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        b.session_save(edited(through(&other), &vnc)).unwrap();
        f.take_over();
        key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
        let mine = f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().confirmed_key;
        assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), swapped());
    }

    #[test]
    fn a_new_target_without_a_stored_secret_is_followed_without_a_question() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        // Another host; and another kind of server on the same host and port.
        let mut b = kollege(&f);
        let moved = |host: &str, protocol| {
            let mut i = at(edited(input("web", protocol, keep(AuthKind::None)), &web), host, "admin");
            i.port = 22;
            i
        };
        b.session_save(moved("neu.example", Protocol::Ssh)).unwrap();
        b.known_host_trust("neu.example", 22, "ssh-ed25519", "SHA256:neu").unwrap();
        f.take_over();
        assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key, None, "the vault's list decides");
        assert_eq!(f.svc.session_trust_key_question(&web, "SHA256:neu").unwrap_err().code, "input.invalid", "nothing changed there");
        b.session_save(moved("host.example", Protocol::Rdp)).unwrap();
        f.take_over();
        assert_eq!(f.svc.rdp_cert_known(Some(&web), "host.example", 22).unwrap().confirmed, None);
    }

    #[test]
    fn another_vault_id_does_not_make_this_pc_forget_the_keys() {
        // Any id: a new one, none, or that of another vault this PC knows.
        let mut other = team();
        let known_elsewhere = UnlockedVault::open(&other.path(), "master").unwrap().data.vault_id;
        for (new_id, while_open) in [Some(Uuid::new_v4()), None, known_elsewhere].into_iter().flat_map(|i| [(i, true), (i, false)]) {
            let mut f = team();
            if new_id == known_elsewhere {
                f.svc.vault_open(&other.path(), "master").unwrap();
                f.svc.vault_open(&f.path(), "master").unwrap();
            }
            let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
            f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            if !while_open {
                f.svc.vault_lock();
            }
            let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
            file.data.vault_id = new_id;
            file.save().unwrap();
            match while_open {
                true => f.take_over(),
                false => drop(f.svc.vault_open(&f.path(), "master").unwrap()),
            }
            let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
            assert_eq!(mine.as_deref(), Some("SHA256:echt"), "{new_id:?}, while open: {while_open}");
        }
        other.svc.vault_lock();
    }

    #[test]
    fn a_vault_moved_to_another_path_keeps_its_keys_under_any_vault_id() {
        let mut other = team();
        let known_elsewhere = UnlockedVault::open(&other.path(), "master").unwrap().data.vault_id;
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        f.svc.vault_open(&other.path(), "master").unwrap();
        let moved = f.vault_dir.join("moved.rmvault");
        std::fs::rename(f.path(), &moved).unwrap();
        let mine = |f: &Fixture| f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        f.svc.vault_open(&moved, "master").unwrap();
        assert_eq!(mine(&f).as_deref(), Some("SHA256:echt"));
        // Closed, the file gets the id of another vault this PC knows.
        f.svc.vault_lock();
        let mut file = UnlockedVault::open(&moved, "master").unwrap();
        file.data.vault_id = known_elsewhere;
        file.save().unwrap();
        f.svc.vault_open(&moved, "master").unwrap();
        assert_eq!(mine(&f).as_deref(), Some("SHA256:echt"));
        other.svc.vault_lock();
    }

    #[test]
    fn a_new_vault_at_the_same_path_starts_without_keys() {
        let mut f = team();
        for _ in 0..2 {
            let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
            f.svc.vault_lock();
            f.svc.vault_open(&f.path(), "master").unwrap();
            assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key, None);
            f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            f.svc.vault_lock();
            std::fs::remove_file(f.path()).unwrap();
            f.svc.vault_create(&f.path(), "master").unwrap();
        }
    }

    #[test]
    fn a_new_vault_at_the_same_path_does_not_go_by_the_keys_of_the_sessions_before() {
        for (protocol, algorithm) in [(Protocol::Ssh, "ssh-ed25519"), (Protocol::Rdp, "x509")] {
            let mut f = team();
            let kind = hostkeys::trust_kind(protocol).unwrap();
            let before = f.svc.session_save(input("before", protocol, pw("pw1"))).unwrap();
            trusted_by_the_user(&mut f, &before, kind, algorithm, "SHA256:a");
            f.svc.vault_lock();
            std::fs::remove_file(f.path()).unwrap();
            f.svc.vault_create(&f.path(), "master").unwrap();
            let now = f.svc.session_save(input("now", protocol, pw("pw1"))).unwrap();
            for fingerprint in ["SHA256:a", "SHA256:b"] {
                assert_eq!(verdict(&f, Some(&now), kind, algorithm, fingerprint), "asked", "{protocol:?} {fingerprint}");
            }
        }
    }

    /// Two sessions at `host.example` whose key `SHA256:old` (of type `algorithm`) this PC and the
    /// vault trust. Then the server gets the key `SHA256:new`, a colleague writes it into the vault,
    /// and the user trusts it in the first one.
    fn new_key_accepted_in_one(protocol: Protocol, stored: bool, algorithm: &str) -> (Fixture, String, String, TrustKind) {
        let mut f = team();
        let kind = hostkeys::trust_kind(protocol).unwrap();
        let auth = || if stored { pw("pw1") } else { keep(AuthKind::None) };
        let a = f.svc.session_save(input("a", protocol, auth())).unwrap();
        let b = f.svc.session_save(input("b", protocol, auth())).unwrap();
        trusted_by_the_user(&mut f, &a, kind, algorithm, "SHA256:old");
        f.svc.session_key_seen(&b, kind, "host.example", protocol.default_port(), "SHA256:old").unwrap();
        let new = if kind == RdpCert { "x509" } else { "ssh-ed25519" };
        key_swapped(&mut f, protocol.default_port(), new, "SHA256:new");
        assert_eq!(verdict(&f, Some(&b), kind, new, "SHA256:new"), "changed");
        if kind == SshHostKey {
            let shown = f.svc.session_trust_key_question(&a, "SHA256:new").unwrap();
            f.svc.session_trust_key(&a, "SHA256:new", &shown).unwrap();
        }
        f.svc.session_key_seen(&a, kind, "host.example", protocol.default_port(), "SHA256:new").unwrap();
        (f, a, b, kind)
    }

    #[test]
    fn a_new_key_accepted_in_one_session_replaces_the_old_one_of_every_session_there() {
        for (protocol, old) in [(Protocol::Ssh, "ssh-rsa"), (Protocol::Ssh, "ssh-ed25519"), (Protocol::Rdp, "x509")] {
            for stored in [true, false] {
                let new = if protocol == Protocol::Rdp { "x509" } else { "ssh-ed25519" };
                let (mut f, a, b, kind) = new_key_accepted_in_one(protocol, stored, old);
                // The vault as the colleague left it, then with the old key again, then without any.
                for vault in [Some("SHA256:new"), Some("SHA256:old"), None] {
                    known_hosts_written(&mut f, |k| match vault {
                        Some("SHA256:new") => k[0].added_ms += 1,
                        Some(fingerprint) => (k[0].algorithm, k[0].fingerprint_sha256) = (old.into(), fingerprint.into()),
                        None => k.clear(),
                    });
                    let case = format!("{protocol:?}, password stored: {stored}, {old}, in the vault: {vault:?}");
                    for session in [&a, &b] {
                        assert_eq!(verdict(&f, Some(session), kind, old, "SHA256:old"), "changed", "{case}");
                        if vault != Some("SHA256:old") {
                            assert_eq!(verdict(&f, Some(session), kind, new, "SHA256:new"), "trusted", "asked once: {case}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_connection_from_before_the_new_key_was_accepted_does_not_bring_the_old_one_back() {
        for stored in [true, false] {
            let (mut f, a, b, kind) = new_key_accepted_in_one(Protocol::Ssh, stored, "ssh-rsa");
            // `b` was checked against what this PC trusted before, and is told only now.
            f.svc.session_key_seen(&b, kind, "host.example", 22, "SHA256:old").unwrap();
            for session in [&a, &b] {
                assert_eq!(verdict(&f, Some(session), kind, "ssh-rsa", "SHA256:old"), "changed", "password stored: {stored}");
            }
        }
    }

    #[test]
    fn a_new_key_accepted_in_one_session_replaces_the_old_one_of_a_jump_there() {
        let (mut f, _, jump, _) = new_key_accepted_in_one(Protocol::Ssh, true, "ssh-rsa");
        let mut v = at(input("vnc", Protocol::Vnc, keep(AuthKind::None)), "localhost", "admin");
        v.options.vnc_tunnel = Some(jump);
        let vnc = f.svc.session_save(v).unwrap();
        let mine = f.svc.vnc_params(&vnc, false).unwrap().tunnel.unwrap().confirmed_key;
        assert_eq!(mine.as_deref(), Some("SHA256:new"));
    }

    #[test]
    fn keys_kept_with_each_target_alone_count_for_the_server() {
        // RAK up to 1.9.3 kept them so: `a` holds the new key, `b` the old one, and `c`, without a
        // stored password, none.
        for protocol in [Protocol::Ssh, Protocol::Rdp] {
            let (mut f, a, b, kind) = new_key_accepted_in_one(protocol, true, "ssh-ed25519");
            let c = f.svc.session_save(input("c", protocol, keep(AuthKind::None))).unwrap();
            let scope = f.svc.bound_scope.clone().unwrap();
            let held = |f: &mut Fixture, session: &str, fingerprint: &str| {
                let b = f.svc.settings.binding(&scope, sid(session)).unwrap().clone();
                f.svc.settings.set_binding(&scope, sid(session), Binding { fingerprint: Some(fingerprint.into()), ..b });
            };
            let algorithm = f.svc.known_hosts_list().unwrap()[0].algorithm.clone();
            // The same one: it counts for `c` as well, which must not take another one over for all.
            f.svc.settings.key_pins.clear();
            held(&mut f, &a, "SHA256:old");
            held(&mut f, &b, "SHA256:old");
            for session in [&a, &b, &c] {
                assert_eq!(verdict(&f, Some(session), kind, &algorithm, "SHA256:new"), "changed", "{protocol:?}");
            }
            // Different ones: nobody can tell which came last, so neither is trusted without a question.
            held(&mut f, &a, "SHA256:new");
            for session in [Some(a.as_str()), Some(&b), Some(&c), None] {
                assert_eq!(verdict(&f, session, kind, &algorithm, "SHA256:new"), "asked", "{protocol:?}");
            }
            known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:old".into());
            for session in [&a, &b, &c] {
                assert_eq!(verdict(&f, Some(session), kind, &algorithm, "SHA256:old"), "asked", "{protocol:?}");
            }
            // One yes is enough.
            trusted_by_the_user(&mut f, &b, kind, &algorithm, "SHA256:old");
            for session in [&a, &b, &c] {
                assert_eq!(verdict(&f, Some(session), kind, &algorithm, "SHA256:old"), "trusted", "{protocol:?}");
            }
        }
    }

    #[test]
    fn an_older_key_kept_for_a_path_or_id_does_not_beat_a_newer_one() {
        // "moved back": trusted at another path, while this one still held the old key; "two ids":
        // the file had one id with the old key, then another with the new one. Afterwards the file
        // gets an id this PC does not know (or none).
        for (what, id_after) in [("moved back", None), ("two ids", None), ("two ids", Some(Uuid::new_v4()))] {
            for auth in [pw("pw1"), keep(AuthKind::Agent)] {
                let mut f = team();
                let web = f.svc.session_save(input("web", Protocol::Ssh, auth)).unwrap();
                trusted_by_the_user(&mut f, &web, SshHostKey, "ssh-ed25519", "SHA256:old");
                let (here, there) = (f.path(), f.vault_dir.join("moved.rmvault"));
                f.svc.vault_lock();
                if what == "moved back" {
                    std::fs::rename(&here, &there).unwrap();
                    f.svc.vault_open(&there, "master").unwrap();
                } else {
                    vault_id_written(&f, Some(Uuid::new_v4()));
                    f.svc.vault_open(&here, "master").unwrap();
                }
                new_key_accepted(&mut f, &web, SshHostKey, "SHA256:new");
                f.svc.vault_lock();
                if what == "moved back" {
                    std::fs::rename(&there, &here).unwrap();
                }
                vault_id_written(&f, id_after);
                f.svc.vault_open(&here, "master").unwrap();
                // The vault holds the old key again: asked about, not taken.
                known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:old".into());
                let p = f.svc.connect_params(&web, 80, 24, false).unwrap();
                let known = f.svc.known_hosts_raw().unwrap();
                let (mine, ask_again) = (p.confirmed_key.as_deref(), p.ask_again.as_deref());
                let status = hostkeys::check_again(&known, "host.example", 22, "ssh-ed25519", "SHA256:old", mine, ask_again);
                assert_ne!(status, HostKeyStatus::Trusted, "{what}, {id_after:?}");
            }
        }
    }

    #[test]
    fn an_older_key_kept_for_an_id_does_not_count_once_the_vault_has_that_id_again() {
        let servers = [(Protocol::Ssh, "ssh-ed25519"), (Protocol::Rdp, "x509")];
        for ((protocol, algorithm), deleted) in servers.into_iter().flat_map(|s| [(s, false), (s, true)]) {
            for auth in [pw("pw1"), keep(AuthKind::None)] {
                let mut f = team();
                let kind = hostkeys::trust_kind(protocol).unwrap();
                let first = f.svc.vault().unwrap().data.vault_id;
                let id = f.svc.session_save(input("a", protocol, auth)).unwrap();
                trusted_by_the_user(&mut f, &id, kind, algorithm, "SHA256:old");
                // The new key is trusted while the file has another id (`deleted`: and deleted
                // again). Then a colleague writes the first one again, and the old key.
                f.svc.vault_lock();
                vault_id_written(&f, Some(Uuid::new_v4()));
                f.svc.vault_open(&f.path(), "master").unwrap();
                let old = f.svc.known_hosts_raw().unwrap();
                new_key_accepted(&mut f, &id, kind, "SHA256:new");
                if deleted {
                    let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
                    delete_known_host(&mut f.svc, &entry).unwrap();
                }
                known_hosts_written(&mut f, |k| *k = old);
                f.svc.vault_lock();
                vault_id_written(&f, first);
                f.svc.vault_open(&f.path(), "master").unwrap();
                assert_eq!(f.svc.known_hosts_list().unwrap()[0].fingerprint, "SHA256:old");
                assert_eq!(verdict(&f, Some(&id), kind, algorithm, "SHA256:old"), "asked", "{protocol:?}, deleted: {deleted}");
            }
        }
    }

    /// This PC knows different keys of `host.example`, and not which it trusted last: `SHA256:new`
    /// and, but where the user `deleted` it, `SHA256:old`. With a session without a stored password.
    fn different_keys_known(protocol: Protocol, how: &str) -> (Fixture, String) {
        let mut f = team();
        let kind = hostkeys::trust_kind(protocol).unwrap();
        let algorithm = if kind == RdpCert { "x509" } else { "ssh-ed25519" };
        let first = f.svc.vault().unwrap().data.vault_id;
        let a = f.svc.session_save(input("a", protocol, pw("pw1"))).unwrap();
        trusted_by_the_user(&mut f, &a, kind, algorithm, "SHA256:old");
        if how == "sessions differ" {
            // As RAK up to 1.9.3 kept them.
            let b = f.svc.session_save(input("b", protocol, pw("pw1"))).unwrap();
            f.svc.settings.key_pins.clear();
            let scope = f.svc.bound_scope.clone().unwrap();
            for (session, fingerprint) in [(&a, "SHA256:old"), (&b, "SHA256:new")] {
                let held = f.svc.settings.binding(&scope, sid(session)).unwrap().clone();
                f.svc.settings.set_binding(&scope, sid(session), Binding { fingerprint: Some(fingerprint.into()), ..held });
            }
            let c = f.svc.session_save(input("c", protocol, keep(AuthKind::None))).unwrap();
            return (f, c);
        }
        if how.contains("deleted") {
            let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
            delete_known_host(&mut f.svc, &entry).unwrap();
        }
        // The vault goes to an archive, and a new one is made in its place, where the server has a
        // new key. Then somebody writes the id of the archived one into it (`back`: for a while).
        f.svc.vault_lock();
        std::fs::rename(f.path(), f.vault_dir.join("archive.rmvault")).unwrap();
        f.svc.vault_create(&f.path(), "master").unwrap();
        let second = f.svc.vault().unwrap().data.vault_id;
        let c = f.svc.session_save(input("c", protocol, keep(AuthKind::None))).unwrap();
        trusted_by_the_user(&mut f, &c, kind, algorithm, "SHA256:new");
        for id in [Some(first), how.contains("back").then_some(second)].into_iter().flatten() {
            f.svc.vault_lock();
            vault_id_written(&f, id);
            f.svc.vault_open(&f.path(), "master").unwrap();
        }
        (f, c)
    }

    #[test]
    fn where_this_pc_knows_different_keys_it_still_reports_another_one_as_changed() {
        for how in ["an earlier id", "an earlier id, and back", "an earlier id, deleted there", "sessions differ"] {
            for (protocol, algorithm) in [(Protocol::Ssh, "ssh-ed25519"), (Protocol::Rdp, "x509")] {
                let (mut f, c) = different_keys_known(protocol, how);
                let kind = hostkeys::trust_kind(protocol).unwrap();
                let case = format!("{protocol:?}, {how}");
                // Asked about are those it knows. Whoever writes the vault gains nothing for a third one.
                let old = if how.contains("deleted") { "changed" } else { "asked" };
                for (fingerprint, expected) in [("SHA256:new", "asked"), ("SHA256:old", old), ("SHA256:evil", "changed")] {
                    known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = fingerprint.into());
                    assert_eq!(verdict(&f, Some(&c), kind, algorithm, fingerprint), expected, "{case}: {fingerprint}");
                }
                // Nor by a delete of that entry: the keys this PC knows stay, as a single one would.
                let entry = f.svc.known_hosts_raw().unwrap()[0].clone();
                delete_known_host(&mut f.svc, &entry.id.to_string()).unwrap();
                known_hosts_written(&mut f, |k| k.push(entry));
                assert_eq!(verdict(&f, Some(&c), kind, algorithm, "SHA256:evil"), "changed", "{case}, deleted once");
                assert_eq!(verdict(&f, None, kind, algorithm, "SHA256:evil"), "asked", "{case}, a quick connect");
                // The user can still trust it, without a stored password too.
                if kind == SshHostKey {
                    let shown = f.svc.session_trust_key_question(&c, "SHA256:evil").unwrap();
                    f.svc.session_trust_key(&c, "SHA256:evil", &shown).unwrap();
                } else {
                    trusted_by_the_user(&mut f, &c, kind, algorithm, "SHA256:evil");
                }
                reopened(&mut f);
                assert_eq!(verdict(&f, Some(&c), kind, algorithm, "SHA256:evil"), "trusted", "{case}");
            }
        }
    }

    #[test]
    fn an_older_key_kept_for_a_path_does_not_count_once_the_vault_is_there_again() {
        // The path was known by this id alone: the key kept for the id is the newer one. With the
        // team upgrade the vault got its id only later: nobody can tell.
        for (upgraded, status, mine) in [(false, "changed", Some("SHA256:new")), (true, "asked", None)] {
            let mut f = if upgraded { unlocked() } else { team() };
            let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
            trusted_by_the_user(&mut f, &web, SshHostKey, "ssh-ed25519", "SHA256:old");
            if upgraded {
                reopened(&mut f);
                f.svc.vault_save().unwrap_err();
                f.svc.vault_team_upgrade(true).unwrap();
            }
            // Moved away, where the new key is trusted, and back.
            let (here, there) = (f.path(), f.vault_dir.join("moved.rmvault"));
            f.svc.vault_lock();
            std::fs::rename(&here, &there).unwrap();
            f.svc.vault_open(&there, "master").unwrap();
            new_key_accepted(&mut f, &web, SshHostKey, "SHA256:new");
            known_hosts_written(&mut f, |k| k[0].fingerprint_sha256 = "SHA256:old".into());
            f.svc.vault_lock();
            std::fs::rename(&there, &here).unwrap();
            f.svc.vault_open(&here, "master").unwrap();
            // Then somebody takes the id out of the file.
            for id_there in [true, false] {
                if !id_there {
                    f.svc.vault_lock();
                    vault_id_written(&f, None);
                    f.svc.vault_open(&here, "master").unwrap();
                }
                let case = format!("upgraded: {upgraded}, with its id: {id_there}");
                assert_eq!(verdict(&f, Some(&web), SshHostKey, "ssh-ed25519", "SHA256:old"), status, "{case}");
                assert_eq!(f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key.as_deref(), mine, "{case}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn two_vaults_by_one_drive_letter_each_keep_their_key() {
        // Both have a server at this address, each another one.
        let mut f = fixture();
        let [drive, a, b] = ["z", "a", "b"].map(|d| f.vault_dir.join(d));
        let path = drive.join("team.rmvault");
        let mut sessions = Vec::new();
        for (at, key) in [(&a, "SHA256:a"), (&b, "SHA256:b")] {
            std::fs::create_dir(at).unwrap();
            let mut other_pc = VaultService::new(f.vault_dir.with_file_name("data-other"), Some(KdfParams::MIN));
            other_pc.vault_create(&at.join("team.rmvault"), "master").unwrap();
            let id = other_pc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
            other_pc.known_host_trust("host.example", 22, "ssh-ed25519", key).unwrap();
            if !sessions.is_empty() {
                other_pc.session_save(ssh("more")).unwrap(); // newer than the first: RAK opens it there
            }
            other_pc.vault_lock();
            sessions.push(id);
        }
        for turn in 0..3 {
            for (at, key, id) in [(&a, "SHA256:a", &sessions[0]), (&b, "SHA256:b", &sessions[1])] {
                points_to(&drive, at);
                f.svc.vault_open(&path, "master").unwrap();
                if turn == 0 {
                    if f.svc.check_binding(sid(id)).is_err() {
                        let token = question(f.svc.connect_params(id, 80, 24, false)).token;
                        f.svc.session_confirm_target(id, &token).unwrap();
                    }
                    let shown = f.svc.session_trust_key_question(id, key).unwrap();
                    f.svc.session_trust_key(id, key, &shown).unwrap();
                }
                assert_eq!(verdict(&f, Some(id), SshHostKey, "ssh-ed25519", key), "trusted", "{key}, turn {turn}");
                let known = f.svc.connect_params(id, 80, 24, false).unwrap().confirmed_key;
                assert_eq!(known.as_deref(), Some(key), "turn {turn}");
                f.svc.vault_lock();
            }
        }
    }

    #[test]
    fn deleting_the_key_here_takes_back_the_trust_in_exactly_that_key() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        let entry = |f: &Fixture| f.svc.known_hosts_list().unwrap()[0].id.clone();
        let mine = |f: &Fixture| f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        // The server was reinstalled, or the key was trusted by mistake: asked like a new host.
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        let id = entry(&f);
        delete_known_host(&mut f.svc, &id).unwrap();
        let unknown = HostKeyStatus::Unknown { other_algorithms_known: false };
        assert_eq!(key_status(&f, 22, "SHA256:echt", mine(&f)), unknown);
        assert_eq!(key_status(&f, 22, "SHA256:neu", mine(&f)), unknown);
        // The user deletes a key a colleague put in place of theirs: the own one stays known.
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
        let id = entry(&f);
        delete_known_host(&mut f.svc, &id).unwrap();
        assert!(matches!(key_status(&f, 22, "SHA256:falsch", mine(&f)), HostKeyStatus::Changed { changed_by: Some(_), .. }));
        assert_eq!(key_status(&f, 22, "SHA256:echt", mine(&f)), HostKeyStatus::Trusted);
    }

    #[test]
    fn a_key_deleted_here_is_forgotten_with_a_stored_secret_too() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
        delete_known_host(&mut f.svc, &entry).unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(key_status(&f, 22, "SHA256:echt", mine), HostKeyStatus::Unknown { other_algorithms_known: false });
    }

    #[test]
    fn a_key_deleted_here_is_forgotten_at_every_path_and_id_of_the_vault() {
        // The same share under two names, and an id somebody gave the file for a while.
        for auth in [keep(AuthKind::None), pw("pw1")] {
            let mut f = team();
            let first = f.svc.vault().unwrap().data.vault_id;
            let web = f.svc.session_save(input("web", Protocol::Ssh, auth)).unwrap();
            f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
            f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            let other_id = Some(Uuid::new_v4());
            vault_id_written(&f, other_id);
            f.take_over();
            f.svc.vault_lock();
            vault_id_written(&f, first);
            let (here, there) = (f.path(), f.vault_dir.join("moved.rmvault"));
            std::fs::rename(&here, &there).unwrap();
            f.svc.vault_open(&there, "master").unwrap();
            let entry = f.svc.known_hosts_list().unwrap()[0].id.clone();
            delete_known_host(&mut f.svc, &entry).unwrap();
            f.svc.vault_lock();
            std::fs::rename(&there, &here).unwrap();
            for id in [first, other_id] {
                vault_id_written(&f, id);
                f.svc.vault_open(&here, "master").unwrap();
                let mine = f.svc.connect_params(&web, 80, 24, true).unwrap().confirmed_key;
                f.svc.vault_lock();
                assert_eq!(mine, None, "asked like a new host: {id:?}");
            }
        }
    }

    /// Somebody writes `id` as the `vault_id` of `f`'s vault file.
    fn vault_id_written(f: &Fixture, id: Option<Uuid>) {
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        file.data.vault_id = id;
        file.save().unwrap();
    }

    #[test]
    fn a_vault_id_changed_there_and_back_does_not_make_this_pc_forget_the_keys() {
        // Another id for a while, taken over by this PC while the vault is open, or when it opens
        // it; then the first one again, or the other one once more. The key was trusted before
        // that, or while the id was the first one again.
        for (while_open, other_again) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut f = team();
            let first = f.svc.vault().unwrap().data.vault_id;
            let other = Some(Uuid::new_v4());
            let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::Agent))).unwrap();
            let seen = |f: &mut Fixture| f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
            let changed = |f: &mut Fixture, id| {
                if while_open {
                    vault_id_written(f, id);
                    f.take_over();
                    f.svc.vault_lock();
                } else {
                    f.svc.vault_lock();
                    vault_id_written(f, id);
                    f.svc.vault_open(&f.path(), "master").unwrap();
                    f.svc.vault_lock();
                }
            };
            if !other_again {
                seen(&mut f);
            }
            changed(&mut f, other);
            vault_id_written(&f, first);
            f.svc.vault_open(&f.path(), "master").unwrap();
            if other_again {
                seen(&mut f);
                f.svc.vault_lock();
                vault_id_written(&f, other);
                f.svc.vault_open(&f.path(), "master").unwrap();
            }
            let mine = f.svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
            assert_eq!(mine.as_deref(), Some("SHA256:echt"), "while open: {while_open}, the other id again: {other_again}");
        }
    }

    #[test]
    fn a_certificate_trusted_on_a_declined_target_is_asked_about_once() {
        let mut f = team();
        let dc = f.svc.session_save(input("dc", Protocol::Rdp, pw("pw1"))).unwrap();
        f.svc.rdp_cert_trust("host.example", 3389, "SHA256:AA").unwrap();
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:AA").unwrap();
        // A colleague changes the user name: the user connects without the stored password.
        let mut moved = edited(input("dc", Protocol::Rdp, keep(AuthKind::Password)), &dc);
        moved.username = Some("andere".into());
        kollege(&f).session_save(moved).unwrap();
        f.take_over();
        asked(f.svc.rdp_params(&dc, false));
        key_swapped(&mut f, 3389, "x509", "SHA256:BB");
        let status = |f: &Fixture| f.svc.rdp_cert_known(Some(&dc), "host.example", 3389).unwrap().status("SHA256:BB");
        assert!(matches!(status(&f), CertStatus::Changed { .. }));
        // "Vertrauen"
        f.svc.session_key_seen(&dc, RdpCert, "host.example", 3389, "SHA256:BB").unwrap();
        assert_eq!(status(&f), CertStatus::Trusted, "asked once");
        asked(f.svc.rdp_params(&dc, false));
    }

    #[test]
    fn a_key_trusted_for_a_target_recorded_without_a_protocol_is_asked_about_once() {
        let mut f = team();
        let web = f.svc.session_save(input("web", Protocol::Ssh, pw("pw1"))).unwrap();
        f.svc.known_host_trust("host.example", 22, "ssh-ed25519", "SHA256:echt").unwrap();
        f.svc.session_key_seen(&web, SshHostKey, "host.example", 22, "SHA256:echt").unwrap();
        let scope = f.svc.bound_scope.clone().unwrap();
        let old = Binding { protocol: None, ..f.svc.settings.binding(&scope, sid(&web)).unwrap().clone() };
        f.svc.settings.set_binding(&scope, sid(&web), old);
        key_swapped(&mut f, 22, "ssh-ed25519", "SHA256:falsch");
        let shown = f.svc.session_trust_key_question(&web, "SHA256:falsch").unwrap();
        f.svc.session_trust_key(&web, "SHA256:falsch", &shown).unwrap();
        let mine = f.svc.connect_params(&web, 80, 24, true).unwrap().confirmed_key;
        assert_eq!(key_status(&f, 22, "SHA256:falsch", mine), HostKeyStatus::Trusted, "asked once");
        asked(f.svc.connect_params(&web, 80, 24, false));
    }
}
