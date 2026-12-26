//! Connection parameters for SSH, Telnet, Serial, Ping, RDP and VNC, and session recording.
//!
//! The host of a session passes [`hostkeys::connect_host`] here: whoever writes the vault file can put
//! hidden characters into it or brackets around it, and RAK's question shows it without them, so it
//! connects without them too. That of a quick connect as well: the UI shows every host that way.

use super::*;

impl VaultService {
    /// Connection parameters for a stored SSH session, with the connection's own copy of
    /// the credentials (spec 6.4). [`Self::check_binding`] first (M5). With
    /// `without_stored_secret` (the user declined the target): no stored password, key or
    /// entry, not even its user name, and nothing typed is saved.
    pub fn connect_params(&self, session_id: &str, cols: u16, rows: u16, without_stored_secret: bool) -> Res<ConnectParams> {
        self.connect_params_of(self.session(session_id)?, cols, rows, without_stored_secret)
    }

    /// [`Self::connect_params`] of the record `s` itself: a vault file written by another tool
    /// can hold two records with one id, and looking `s` up again could find the other one.
    fn connect_params_of(&self, s: &Session, cols: u16, rows: u16, without_stored_secret: bool) -> Res<ConnectParams> {
        if !matches!(s.protocol, Protocol::Ssh | Protocol::Sftp) {
            return Err(CommandError::invalid());
        }
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Self::without_stored(&s.auth))
        } else {
            self.check_session(s)?;
            self.resolve(s)
        };
        Ok(ConnectParams {
            host: hostkeys::connect_host(&s.host),
            port: s.port,
            username: username.filter(|u| !u.is_empty()).unwrap_or_else(os_user),
            auth,
            legacy: s.options.legacy_algorithms,
            charset: s.options.charset,
            cols,
            rows,
            // Only offer "save password" where it cannot replace a key or agent setup.
            can_save: !without_stored_secret && matches!(s.auth, Auth::Password { .. } | Auth::None | Auth::Credential { .. }),
            connect_timeout: crate::ssh::client::CONNECT_TIMEOUT,
            confirmed_key: self.confirmed_fingerprint(s),
            ask_again: self.asks_again(TrustKind::SshHostKey, &s.host, s.port),
        })
    }

    /// Parameters for a quick-connect target: no stored credentials, nothing to save.
    pub fn quick_params(&self, host: &str, port: u16, user: Option<String>, cols: u16, rows: u16) -> Res<ConnectParams> {
        self.vault()?;
        Ok(ConnectParams {
            host: hostkeys::connect_host(host),
            port,
            username: user.filter(|u| !u.is_empty()).unwrap_or_else(os_user),
            auth: Auth::None,
            legacy: false,
            charset: rm_vault::Charset::Utf8,
            cols,
            rows,
            can_save: false,
            connect_timeout: crate::ssh::client::CONNECT_TIMEOUT,
            confirmed_key: None,
            ask_again: self.quick_connect_asks(TrustKind::SshHostKey, host, port).then(Vec::new),
        })
    }

    /// Nothing is sent by itself (spec 7), but a session with a stored password is checked
    /// here already (M5), so the question comes before the tab is open. Declined
    /// (`without_stored_secret`): it connects, and "send password" stays refused.
    pub fn telnet_params(&self, session_id: &str, cols: u16, rows: u16, without_stored_secret: bool) -> Res<TelnetParams> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Telnet {
            return Err(CommandError::invalid());
        }
        if !without_stored_secret {
            self.check_binding(s.id)?;
        }
        Ok(TelnetParams {
            host: hostkeys::connect_host(&s.host),
            port: s.port,
            charset: s.options.charset,
            cols,
            rows,
            connect_timeout: crate::telnet::client::CONNECT_TIMEOUT,
        })
    }

    pub fn quick_telnet_params(&self, host: &str, port: u16, cols: u16, rows: u16) -> Res<TelnetParams> {
        self.vault()?;
        Ok(TelnetParams {
            host: hostkeys::connect_host(host),
            port,
            charset: rm_vault::Charset::Utf8,
            cols,
            rows,
            connect_timeout: crate::telnet::client::CONNECT_TIMEOUT,
        })
    }

    /// The stored password of a Telnet session, for an explicit "send password". `host` and
    /// `port` are those the tab is connected to: if the session was edited meanwhile, the
    /// (possibly new) password is refused instead of being typed to the old server. A target
    /// this PC has not confirmed is refused (`session.target_unconfirmed`, M5).
    pub fn telnet_password(&self, session_id: &str, host: &str, port: u16) -> Res<Zeroizing<String>> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Telnet {
            return Err(CommandError::invalid());
        }
        self.check_binding(s.id)?;
        if hostkeys::connect_host(&s.host) != host || s.port != port {
            return Err(CommandError::new("telnet.session_changed"));
        }
        typed_password(self.resolve(s).1, "telnet.no_password")
    }

    #[cfg(test)]
    pub(crate) fn set_port_lister(&mut self, f: fn() -> Vec<crate::serial::ports::PortInfo>) {
        self.port_lister = f;
    }

    pub fn serial_list_ports(&self) -> Vec<crate::serial::ports::PortInfo> {
        (self.port_lister)()
    }

    /// The (valid) serial session `session_id` of the open vault.
    fn serial_session(&self, session_id: &str) -> Res<&Session> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Serial {
            return Err(CommandError::invalid());
        }
        Ok(s)
    }

    /// Whether RAK may open `port` on this PC. On macOS and Linux a port name can be the path of
    /// anything, also of another terminal of the user, and the web page sends it: only a port
    /// the core approved ([`Self::serial_approve_port`]) counts. On Windows
    /// [`crate::settings::serial_port_ok`] lets only device names through, and there is no
    /// terminal among those.
    pub fn serial_port_approved(&self, port: &str) -> bool {
        cfg!(windows) || self.settings.approved_serial_ports.contains(port) || self.terminal_once.as_deref() == Some(port)
    }

    /// The system lists `port`, or the user said yes to the core's own question: every session
    /// of this PC may use it from now on (if the settings cannot be written, until RAK ends). A
    /// terminal only for the next connect, because its number goes to another program once it
    /// is closed.
    pub fn serial_approve_port(&mut self, port: &str) {
        if crate::serial::ports::is_terminal(Path::new(port)) {
            self.terminal_once = Some(port.to_string());
        } else if self.settings.approved_serial_ports.insert(port.to_string()) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// The port to approve before the serial session `session_id` can use `port` (`None`: its
    /// saved one, which an earlier version may have saved without asking). `None`: nothing to
    /// approve.
    pub fn serial_port_to_approve(&self, session_id: &str, port: Option<&str>) -> Res<Option<String>> {
        let id = self.serial_session(session_id)?.id;
        let saved = || self.bound_scope.as_deref().and_then(|scope| self.settings.serial_port(scope, id));
        let port = port.map(str::trim).or_else(saved).filter(|p| !p.is_empty());
        Ok(port.filter(|p| crate::settings::serial_port_ok(p) && !self.serial_port_approved(p)).map(str::to_string))
    }

    /// Remember this PC's port for a serial session (empty: forget it). Only the local
    /// settings are written, never the vault. A name that is no serial port of this PC (on
    /// Windows a network path, see [`crate::settings::serial_port_ok`]) or that is not
    /// [approved](Self::serial_port_approved) is `input.invalid`.
    pub fn serial_set_port(&mut self, session_id: &str, port: &str) -> Res<()> {
        let id = self.serial_session(session_id)?.id;
        // Empty forgets the port.
        let port = port.trim();
        if !port.is_empty() && !(crate::settings::serial_port_ok(port) && self.serial_port_approved(port)) {
            return Err(CommandError::invalid());
        }
        let scope = self.bound_scope.clone().ok_or_else(CommandError::invalid)?;
        self.settings.set_serial_port(&scope, id, port);
        self.settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))
    }

    /// This PC's port for a serial session, for the session editor (also while its adapter is
    /// unplugged); `None` until one is chosen.
    pub fn serial_get_port(&self, session_id: &str) -> Res<Option<String>> {
        let id = self.serial_session(session_id)?.id;
        Ok(self.bound_scope.as_deref().and_then(|scope| self.settings.serial_port(scope, id)).map(str::to_string))
    }

    /// Nothing leaves the PC, so there is no target to confirm. The port is this PC's own:
    /// none set, or one that is not [approved](Self::serial_port_approved), asks for one
    /// (`serial.port_needed`). An approved port is always tried, even when the OS list does not
    /// show it (adapters appear late); the connect reports `not_found`.
    pub fn serial_params(&mut self, session_id: &str) -> Res<crate::serial::client::SerialParams> {
        let s = self.serial_session(session_id)?;
        let port = self
            .bound_scope
            .as_deref()
            .and_then(|scope| self.settings.serial_port(scope, s.id))
            .filter(|p| self.serial_port_approved(p))
            .ok_or_else(|| CommandError::new("serial.port_needed"))?;
        let params = crate::serial::client::SerialParams {
            port: port.to_string(),
            line: s.options.serial.clone().unwrap_or_default(),
            charset: s.options.charset,
        };
        self.terminal_once.take_if(|t| *t == params.port);
        Ok(params)
    }

    /// The stored password of a serial session, for an explicit "send password". Like
    /// [`Self::telnet_password`] without the target check: the line has no network target.
    pub fn serial_password(&self, session_id: &str) -> Res<Zeroizing<String>> {
        let s = self.serial_session(session_id)?;
        typed_password(self.resolve(s).1, "serial.no_password")
    }

    /// Host and port a ping tab probes for session `session_id`. Nothing stored leaves, so
    /// no binding check. Not for serial sessions (no host) nor for a VNC session reached
    /// through an SSH tunnel (its host is only meaningful from the tunnel's end).
    pub fn ping_target(&self, session_id: &str) -> Res<(String, u16)> {
        let s = self.session(session_id)?;
        let tunnelled = s.protocol == Protocol::Vnc && s.options.vnc_tunnel.is_some();
        let host = hostkeys::connect_host(&s.host);
        if s.protocol == Protocol::Serial || tunnelled || host.is_empty() {
            return Err(CommandError::invalid());
        }
        Ok((host, s.port))
    }

    /// [`Self::check_binding`] first (M5); `without_stored_secret` as in [`Self::connect_params`].
    pub fn rdp_params(&self, session_id: &str, without_stored_secret: bool) -> Res<RdpParams> {
        let s = self.session(session_id)?;
        if !matches!(s.protocol, Protocol::Rdp | Protocol::HyperV) {
            return Err(CommandError::invalid());
        }
        // Before the check: a VM that RAK does not connect to is no other target to ask about.
        let vm_id = match s.protocol {
            Protocol::HyperV => {
                let vm = s.options.hyperv_vm.as_deref().and_then(connect_vm);
                Some(vm.ok_or_else(|| CommandError::new("rdp.hyperv_vm"))?.to_string())
            }
            _ => None,
        };
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Auth::None)
        } else {
            self.check_binding(s.id)?;
            self.resolve(s)
        };
        let password = match auth {
            Auth::Password { password } if !password.is_empty() => Some(Zeroizing::new(password.expose().to_string())),
            _ => None,
        };
        Ok(RdpParams {
            host: hostkeys::connect_host(&s.host),
            port: s.port,
            username: username.unwrap_or_default(),
            password,
            resolution: s.options.rdp_resolution,
            color_depth: s.options.rdp_color_depth,
            clipboard: s.options.rdp_clipboard,
            session_id: Some(s.id.to_string()),
            keyboard_layout: 0,
            vm_id,
        })
    }

    pub fn quick_rdp_params(&self, host: &str, port: u16, user: Option<String>) -> Res<RdpParams> {
        self.vault()?;
        let o = SessionOptions::default();
        Ok(RdpParams {
            host: hostkeys::connect_host(host),
            port,
            username: user.unwrap_or_default(),
            password: None,
            resolution: o.rdp_resolution,
            color_depth: o.rdp_color_depth,
            clipboard: o.rdp_clipboard,
            session_id: None,
            keyboard_layout: 0,
            vm_id: None,
        })
    }

    /// [`Self::check_binding`] first (M5): the VNC session and the SSH session it tunnels
    /// through. `without_stored_secret`: neither of them sends anything stored.
    pub fn vnc_params(&self, session_id: &str, without_stored_secret: bool) -> Res<VncParams> {
        let s = self.session(session_id)?;
        if s.protocol != Protocol::Vnc {
            return Err(CommandError::invalid());
        }
        // Before the check: a tunnel session that is gone is no other target to ask about.
        let jump = match s.options.vnc_tunnel {
            None => None,
            Some(t) => Some(self.jump_session(t).ok_or_else(|| CommandError::new("vnc.tunnel_session_missing"))?),
        };
        let (username, auth) = if without_stored_secret {
            (s.username.clone(), Auth::None)
        } else {
            self.check_binding(s.id)?;
            self.resolve(s)
        };
        let password = match &auth {
            Auth::Password { password } if !password.is_empty() => Some(Zeroizing::new(password.expose().to_string())),
            _ => None,
        };
        let (tunnel, tunnel_name) = match jump {
            None => (None, None),
            Some(jump) => {
                let ssh = self.connect_params_of(jump, 80, 24, without_stored_secret)?;
                (Some(ssh), Some(jump.name.clone()))
            }
        };
        Ok(VncParams {
            host: hostkeys::connect_host(&s.host),
            port: s.port,
            username: username.filter(|u| !u.is_empty()),
            password,
            quality: s.options.vnc_quality,
            view_only: s.options.vnc_view_only,
            clipboard: s.options.vnc_clipboard,
            tunnel,
            tunnel_name,
            tunnel_session_id: s.options.vnc_tunnel.map(|t| t.to_string()),
            session_id: Some(s.id.to_string()),
        })
    }

    pub fn quick_vnc_params(&self, host: &str, port: u16) -> Res<VncParams> {
        self.vault()?;
        let o = SessionOptions::default();
        Ok(VncParams {
            host: hostkeys::connect_host(host),
            port,
            username: None,
            password: None,
            quality: o.vnc_quality,
            view_only: o.vnc_view_only,
            clipboard: o.vnc_clipboard,
            tunnel: None,
            tunnel_name: None,
            tunnel_session_id: None,
            session_id: None,
        })
    }

    /// The session's own recording folder, if this PC allowed it
    /// ([`Self::session_log_dir_question`]) and it exists here (in a shared vault it may be a
    /// folder only a colleague has). `None` = the default folder. A network or device path is
    /// never looked at ([`local_log_dir`]).
    pub fn session_log_dir(&self, session_id: &str) -> Res<Option<PathBuf>> {
        let s = self.session(session_id)?;
        let allowed = own_log_dir(s).filter(|d| self.log_dir_answer(s.id, d) == Some(true));
        Ok(allowed.and_then(local_log_dir).filter(|d| d.is_dir()))
    }

    /// What this PC answered about recordings of session `id` going to `dir`, if anything.
    pub(super) fn log_dir_answer(&self, id: Uuid, dir: &str) -> Option<bool> {
        self.settings.log_folder_allowed(self.bound_scope.as_deref()?, id, dir)
    }

    /// The session's own recording folder comes from the vault, where a colleague may have set
    /// it: before a recording goes there, this PC asks once per session and folder. `None`:
    /// nothing to ask (none of its own, not on this PC, or answered). One set in the editor here is
    /// asked about as well: the page sends it.
    /// Unlike a connection target, a folder that was already in the vault when this PC first
    /// saw it is asked about as well: few sessions have one, the question interrupts nothing,
    /// and a folder a colleague set before would otherwise be taken over without a word.
    pub fn session_log_dir_question(&self, session_id: &str) -> Res<Option<LogDirQuestion>> {
        let s = self.session(session_id)?;
        let open = own_log_dir(s).filter(|d| self.log_dir_answer(s.id, d).is_none());
        Ok(open.filter(|d| local_log_dir(d).is_some_and(|p| p.is_dir())).map(|d| LogDirQuestion {
            session: s.id,
            name: s.name.clone(),
            dir: d.to_string(),
            changed_by: s.modified_by.clone().unwrap_or_else(|| "?".into()),
        }))
    }

    /// The user's answer to `asked`. Another folder there now (`input.invalid`): nothing is
    /// remembered, the next recording asks about that one. Only the local settings change.
    pub fn session_log_dir_answer(&mut self, asked: &LogDirQuestion, allowed: bool) -> Res<()> {
        if own_log_dir(self.session_by_id(asked.session)?) != Some(asked.dir.as_str()) {
            return Err(CommandError::invalid());
        }
        self.keep_log_dir_answer(asked.session, &asked.dir, Some(allowed));
        Ok(())
    }

    /// Remember (or, `None`, forget) the answer about `dir` for session `id`, if the session
    /// names that folder in memory now. Not reported if the settings cannot be written.
    pub(super) fn keep_log_dir_answer(&mut self, id: Uuid, dir: &str, allowed: Option<bool>) {
        let here = self.session_by_id(id).is_ok_and(|s| own_log_dir(s) == Some(dir));
        let Some(scope) = self.bound_scope.clone().filter(|_| here) else { return };
        let answer = allowed.map(|allowed| LogFolder { dir: dir.to_string(), allowed });
        if self.settings.set_log_folder(&scope, id, answer) {
            let _ = self.settings.save(&self.data_dir);
        }
    }

    /// Stored secrets of a session (its own or its central entry's): masked in recordings.
    pub fn session_log_secrets(&self, session_id: &str) -> Res<Vec<Zeroizing<String>>> {
        let s = self.session(session_id)?;
        let mut out = Vec::new();
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => out.push(Zeroizing::new(password.expose().to_string())),
            Auth::Key { passphrase: Some(p), .. } if !p.is_empty() => out.push(Zeroizing::new(p.expose().to_string())),
            _ => {}
        }
        Ok(out)
    }
}

/// The password in `auth` for "send password", which types it like the keyboard (`none`: the error
/// without one). With a line break or another control character in it, it would be more than one
/// line, and a colleague could put commands for the device behind the password. A tab ends no line.
/// RAK's password fields take no line break, so nobody stores one by pasting.
fn typed_password(auth: Auth, none: &str) -> Res<Zeroizing<String>> {
    match auth {
        Auth::Password { password } if password.expose().chars().any(|c| c.is_control() && c != '\t') => {
            Err(CommandError::new("credentials.password_control"))
        }
        Auth::Password { password } if !password.is_empty() => Ok(Zeroizing::new(password.expose().to_string())),
        _ => Err(CommandError::new(none)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    #[test]
    fn hyperv_params_use_port_2179_and_vm() {
        let mut f = unlocked();
        let id = f.svc.session_save(hyperv("vm", Some(VM_A))).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!((p.port, p.vm_id.as_deref()), (2179, Some(VM_A)));
        let rdp = f.svc.session_save(input("rdp", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.rdp_params(&rdp, false).unwrap().vm_id, None);
    }

    /// `vm` in the record of session `id`, as another program or an import may have written it:
    /// the editor takes an id only.
    fn with_vm(f: &mut Fixture, id: &str, vm: Option<&str>) {
        let id = parse_id(id).unwrap();
        let s = f.svc.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == id).unwrap();
        s.options.hyperv_vm = vm.map(String::from);
    }

    #[test]
    fn a_hyperv_vm_that_is_no_id_and_no_name_is_refused() {
        let mut f = unlocked();
        let bare = f.svc.session_save(hyperv("bare", Some(VM_A))).unwrap();
        let stored = f.svc.session_save(SessionInput { auth: pw("s3cret"), ..hyperv("stored", Some(VM_A)) }).unwrap();
        let enhanced = format!("{VM_A};EnhancedMode=1");
        let (long, wide) = ("x".repeat(101), "\u{1F5A5}".repeat(51));
        let huge = "a".repeat(65_535);
        let refused = [
            enhanced.as_str(),
            ";",
            "Win11\0",
            "Win\u{85}11",
            "Win11\r\n",
            "\tWin11",
            // Shown without them, it would read like another VM.
            "Win\u{200B}11",
            "\u{202E}11niW",
            &long,
            &wide,
            &huge,
            "",
            "  ",
        ];
        for vm in refused.into_iter().map(Some).chain([None]) {
            for id in [&bare, &stored] {
                with_vm(&mut f, id, vm);
                for without_stored_secret in [false, true] {
                    let shown = vm.map(|v| v.chars().take(60).collect::<String>());
                    let refused = f.svc.rdp_params(id, without_stored_secret).map(|p| p.vm_id).unwrap_err();
                    assert_eq!(refused.code, "rdp.hyperv_vm", "{shown:?}");
                }
            }
        }
    }

    #[test]
    fn a_hyperv_vm_named_by_an_import_still_connects() {
        let mut f = unlocked();
        let id = f.svc.session_save(hyperv("vm", Some(VM_A))).unwrap();
        let (upper, longest, wide) = (VM_A.to_uppercase(), "x".repeat(100), "\u{1F5A5}".repeat(50));
        for vm in ["Win11", "Win11 <Test>", "B\u{FC}ro, 2. Stock (neu)", &upper, &longest, &wide] {
            with_vm(&mut f, &id, Some(vm));
            assert_eq!(f.svc.rdp_params(&id, false).unwrap().vm_id.as_deref(), Some(vm), "as it is written");
        }
        with_vm(&mut f, &id, Some(" Win11 "));
        assert_eq!(f.svc.rdp_params(&id, false).unwrap().vm_id.as_deref(), Some("Win11"));
    }

    #[test]
    fn hyperv_params_apply_the_rdp_options() {
        let mut f = unlocked();
        let mut i = hyperv("vm", Some(VM_A));
        i.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 1280, height: 720 };
        i.options.rdp_color_depth = 16;
        i.options.rdp_clipboard = false;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!(p.resolution, rm_vault::RdpResolution::Fixed { width: 1280, height: 720 });
        assert_eq!((p.color_depth, p.clipboard), (16, false));
    }

    #[test]
    fn hyperv_cert_trust_is_per_host() {
        let mut f = unlocked();
        let a = f.svc.session_save(hyperv("a", Some(VM_A))).unwrap();
        let b = f.svc.session_save(hyperv("b", Some(VM_B))).unwrap();
        let pa = f.svc.rdp_params(&a, false).unwrap();
        let pb = f.svc.rdp_params(&b, false).unwrap();
        assert_eq!((pa.host.as_str(), pa.port), (pb.host.as_str(), pb.port));
        f.svc.rdp_cert_trust(&pa.host, pa.port, "SHA256:HV").unwrap();
        let known = f.svc.rdp_cert_known(Some(&b), &pb.host, pb.port).unwrap();
        assert_eq!(known.status("SHA256:HV"), CertStatus::Trusted, "second VM on the same host does not ask");
        // another port on the same host is another trust entry
        assert_ne!(f.svc.rdp_cert_known(None, &pa.host, 3389).unwrap().status("SHA256:HV"), CertStatus::Trusted);
    }

    #[test]
    fn rdp_params_reads_options_and_password() {
        let mut f = unlocked();
        let mut i = input("dc", Protocol::Rdp, pw("s3cret"));
        i.username = Some("CORP\\alice".into());
        i.options.rdp_resolution = rm_vault::RdpResolution::Fixed { width: 1280, height: 720 };
        i.options.rdp_color_depth = 16;
        i.options.rdp_clipboard = false;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!(p.host, "host.example");
        assert_eq!(p.port, 3389);
        assert_eq!(p.username, "CORP\\alice");
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("s3cret"));
        assert_eq!(p.resolution, rm_vault::RdpResolution::Fixed { width: 1280, height: 720 });
        assert_eq!(p.color_depth, 16);
        assert!(!p.clipboard);
        assert_eq!(p.session_id.as_deref(), Some(id.as_str()));

        let none = f.svc.session_save(input("dc2", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        assert!(f.svc.rdp_params(&none, false).unwrap().password.is_none());

        let q = f.svc.quick_rdp_params("srv", 3390, Some("bob".into())).unwrap();
        assert_eq!((q.host.as_str(), q.port, q.username.as_str()), ("srv", 3390, "bob"));
        assert!(q.password.is_none() && q.clipboard && q.session_id.is_none());
        assert_eq!(q.resolution, rm_vault::RdpResolution::Fit);
    }

    #[test]
    fn rdp_params_rejects_ssh_session() {
        let mut f = unlocked();
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.rdp_params(&ssh, false).err().unwrap().code, "input.invalid");
    }

    #[test]
    fn vnc_params_reads_options_password_and_tunnel() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("sshpw"))).unwrap();
        let mut i = input("console", Protocol::Vnc, pw("vncpw"));
        i.host = "localhost".into();
        i.options.vnc_quality = rm_vault::VncQuality::Low;
        i.options.vnc_view_only = true;
        i.options.vnc_clipboard = false;
        i.options.vnc_tunnel = Some(jump.clone());
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.vnc_params(&id, false).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("localhost", 5900));
        assert_eq!(p.password.as_deref().map(|s| s.as_str()), Some("vncpw"));
        assert_eq!(p.quality, rm_vault::VncQuality::Low);
        assert!(p.view_only && !p.clipboard);
        let t = p.tunnel.expect("tunnel params");
        assert_eq!((t.host.as_str(), t.port), ("host.example", 22));
        assert_eq!(p.tunnel_name.as_deref(), Some("jump"));
        assert_eq!(p.session_id.as_deref(), Some(id.as_str()));
    }

    #[test]
    fn vnc_params_without_tunnel_session_reports_missing() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("x"))).unwrap();
        let mut i = input("console", Protocol::Vnc, pw("x"));
        i.options.vnc_tunnel = Some(jump.clone());
        let id = f.svc.session_save(i).unwrap();
        f.svc.session_delete(&jump).unwrap();
        assert_eq!(f.svc.vnc_params(&id, false).err().unwrap().code, "vnc.tunnel_session_missing");
        assert_eq!(f.svc.vnc_params(&jump, false).err().unwrap().code, "session.not_found");
    }

    #[test]
    fn ping_target_of_ssh_session_is_host_and_port() {
        let mut f = unlocked();
        let mut i = input("s", Protocol::Ssh, pw("x"));
        i.port = 2222;
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap(), ("host.example".to_string(), 2222));
        // VNC without a tunnel pings the VNC host itself.
        let vnc = f.svc.session_save(input("v", Protocol::Vnc, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.ping_target(&vnc).unwrap(), ("host.example".to_string(), 5900));
    }

    #[test]
    fn ping_target_refuses_serial() {
        let mut f = unlocked();
        let id = f.svc.session_save(serial_input("com", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn ping_target_refuses_tunnelled_vnc() {
        let mut f = unlocked();
        let jump = f.svc.session_save(input("jump", Protocol::Ssh, pw("x"))).unwrap();
        let mut i = input("console", Protocol::Vnc, keep(AuthKind::None));
        i.options.vnc_tunnel = Some(jump);
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.ping_target(&id).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn ping_target_unknown_session_fails() {
        let f = unlocked();
        let unknown = "0a1b2c3d-0000-4000-8000-0000000000ff";
        assert_eq!(f.svc.ping_target(unknown).unwrap_err().code, "session.not_found");
        assert_eq!(f.svc.ping_target("not-a-uuid").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn quick_vnc_params_defaults() {
        let f = unlocked();
        let p = f.svc.quick_vnc_params("server", 5901).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("server", 5901));
        assert!(p.password.is_none() && p.tunnel.is_none() && !p.view_only && p.clipboard);
        assert_eq!(p.quality, rm_vault::VncQuality::High);
    }

    fn ports(names: &[&str]) -> Vec<crate::serial::ports::PortInfo> {
        names.iter().map(|n| crate::serial::ports::PortInfo { name: (*n).into(), label: None }).collect()
    }

    /// Chosen by the user: listed by the system, or a yes to the core's question.
    fn choose_port(svc: &mut VaultService, id: &str, port: &str) {
        svc.serial_approve_port(port);
        svc.serial_set_port(id, port).unwrap();
    }

    #[test]
    fn serial_session_with_empty_host_saves() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert_eq!((d.summary.host.as_str(), d.summary.port), ("", 0));
        // other protocols still need a host and a port
        let mut bad = input("x", Protocol::Ssh, keep(AuthKind::None));
        bad.host = String::new();
        assert_eq!(f.svc.session_save(bad).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_port_lives_in_settings_not_vault() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        // A device file elsewhere; on Windows a device name.
        const PORT: &str = if cfg!(windows) { "RAKTEST42" } else { "/dev/cu.rak-test" };
        choose_port(&mut f.svc, &id, PORT);
        let settings = fs::read_to_string(f.data_dir.join("settings.json")).unwrap();
        assert!(settings.contains(PORT), "{settings}");
        let bytes = format!("{:?}", UnlockedVault::open(&f.path(), "master").unwrap().data);
        assert!(!bytes.contains(PORT));
        assert!(!fs::read(f.path()).unwrap().windows(PORT.len()).any(|w| w == PORT.as_bytes()));
        // it is this PC's: the colleague's PC knows nothing of it
        f.svc.set_port_lister(|| ports(&[PORT]));
        assert_eq!(f.svc.serial_params(&id).unwrap().port, PORT);
        assert_eq!(colleague(&f).serial_params(&id).unwrap_err().code, "serial.port_needed");
        // empty forgets it; another protocol has none
        f.svc.serial_set_port(&id, "").unwrap();
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_set_port(&ssh, "COM1").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_get_port_shows_this_pcs_port_for_the_editor() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.serial_get_port(&id).unwrap(), None);
        choose_port(&mut f.svc, &id, "COM7");
        // also while the adapter is unplugged: the editor marks it, connecting asks
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_get_port(&id).unwrap().as_deref(), Some("COM7"));
        assert_eq!(colleague(&f).serial_get_port(&id).unwrap(), None);
        f.svc.serial_set_port(&id, "").unwrap();
        assert_eq!(f.svc.serial_get_port(&id).unwrap(), None);
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_get_port(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_port_also_works_in_a_vault_without_vault_id() {
        let mut f = unlocked();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        const PORT: &str = if cfg!(windows) { "COM5" } else { "/dev/cu.a" };
        f.svc.set_port_lister(|| ports(&[PORT]));
        choose_port(&mut f.svc, &id, PORT);
        let p = f.svc.serial_params(&id).unwrap();
        assert_eq!(p.port, PORT);
        assert_eq!(p.line, rm_vault::SerialLine::default());
    }

    #[test]
    fn serial_connect_without_port_asks() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.set_port_lister(|| ports(&["/dev/cu.a"]));
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_params(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn serial_params_uses_this_pcs_port_even_when_not_listed() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        choose_port(&mut f.svc, &id, "COM9");
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_params(&id).unwrap().port, "COM9");
        // the colleague's PC has no port of its own
        assert_eq!(colleague(&f).serial_params(&id).unwrap_err().code, "serial.port_needed");
    }

    #[test]
    fn serial_port_on_windows_is_never_a_network_path() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        choose_port(&mut f.svc, &id, "COM9");
        for bad in [
            r"\\attacker.example\share\x",
            "//attacker.example/share/x",
            r"\\.\UNC\attacker.example\share",
            r"UNC\attacker.example\share",
        ] {
            f.svc.serial_set_port(&id, "COM9").unwrap();
            // Refused when it is set, even after a yes: the port chosen before stays.
            f.svc.serial_approve_port(bad);
            let r = f.svc.serial_set_port(&id, &format!(" {bad} "));
            if cfg!(windows) {
                assert_eq!(r.unwrap_err().code, "input.invalid", "{bad}");
                assert_eq!(f.svc.serial_params(&id).unwrap().port, "COM9", "{bad}");
            } else {
                r.unwrap();
            }
            // Written to settings.json past `serial_set_port`: as good as no port.
            let scope = f.svc.bound_scope.clone().unwrap();
            let slot = f.svc.settings.personal.get_mut(&scope).unwrap().get_mut(&sid(&id).to_string()).unwrap();
            slot.serial_port = Some(bad.into());
            let r = f.svc.serial_params(&id);
            if cfg!(windows) {
                assert_eq!(r.unwrap_err().code, "serial.port_needed", "{bad}");
                assert_eq!(f.svc.serial_get_port(&id).unwrap(), None, "{bad}");
            } else {
                assert_eq!(r.unwrap().port, bad);
            }
        }
        choose_port(&mut f.svc, &id, r"\\.\COM10");
        assert_eq!(f.svc.serial_params(&id).unwrap().port, r"\\.\COM10");
    }

    /// A web page alone cannot make RAK open another terminal of the user or any other device.
    #[cfg(unix)]
    #[test]
    fn a_port_nobody_approved_is_neither_saved_nor_opened() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        for port in ["/dev/pts/3", "/dev/ttys003", "/dev/rfcomm0", "/home/anna/pipe"] {
            assert_eq!(f.svc.serial_port_to_approve(&id, Some(port)).unwrap().as_deref(), Some(port));
            assert_eq!(f.svc.serial_set_port(&id, port).unwrap_err().code, "input.invalid", "{port}");
            assert_eq!(f.svc.serial_get_port(&id).unwrap(), None, "{port}");
            // Saved by RAK 1.9.3, which did not ask.
            let scope = f.svc.bound_scope.clone().unwrap();
            f.svc.settings.set_serial_port(&scope, sid(&id), port);
            assert_eq!(f.svc.serial_port_to_approve(&id, None).unwrap().as_deref(), Some(port));
            assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed", "{port}");
            f.svc.serial_set_port(&id, "").unwrap();
        }
        assert_eq!(f.svc.serial_port_to_approve(&id, Some(" ")).unwrap(), None, "forgetting a port needs no yes");
    }

    #[cfg(unix)]
    #[test]
    fn an_approved_port_is_asked_about_once_a_terminal_at_every_connect() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        let other = f.svc.session_save(serial_input("other", keep(AuthKind::None))).unwrap();
        choose_port(&mut f.svc, &id, "/dev/serial/by-id/usb-FTDI");
        for _ in 0..2 {
            assert_eq!(f.svc.serial_params(&id).unwrap().port, "/dev/serial/by-id/usb-FTDI");
        }
        assert_eq!(f.svc.serial_port_to_approve(&other, Some("/dev/serial/by-id/usb-FTDI")).unwrap(), None);
        assert!(Settings::load(&f.data_dir).approved_serial_ports.contains("/dev/serial/by-id/usb-FTDI"), "kept");

        for terminal in ["/dev/pts/3", "/dev//pts/3"] {
            choose_port(&mut f.svc, &id, terminal);
            assert_eq!(f.svc.serial_params(&id).unwrap().port, terminal, "the yes counts for this connect");
            assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
            assert_eq!(f.svc.serial_port_to_approve(&id, None).unwrap().as_deref(), Some(terminal));
            assert_eq!(Settings::load(&f.data_dir).approved_serial_ports.len(), 1, "never kept");
        }
    }

    #[test]
    fn serial_params_without_a_port_asks() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_params(&id).unwrap_err().code, "serial.port_needed");
    }

    #[test]
    fn serial_send_password_skips_target_check() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", pw("geheim"))).unwrap();
        // this PC confirmed nothing: a network session would ask now
        f.svc.settings.personal.clear();
        assert!(f.svc.check_binding(Uuid::parse_str(&id).unwrap()).is_err());
        assert_eq!(f.svc.serial_password(&id).unwrap().as_str(), "geheim");
        let none = f.svc.session_save(serial_input("leer", keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.serial_password(&none).unwrap_err().code, "serial.no_password");
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.serial_password(&ssh).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn telnet_params_only_for_telnet() {
        let mut f = unlocked();
        let ssh = f.svc.session_save(input("s", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.telnet_params(&ssh, 80, 24, false).unwrap_err().code, "input.invalid");
        let mut i = input("t", Protocol::Telnet, pw("x"));
        i.port = 2323;
        i.options.charset = rm_vault::Charset::Latin1;
        let tel = f.svc.session_save(i).unwrap();
        let p = f.svc.telnet_params(&tel, 100, 30, false).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.cols, p.rows), ("host.example", 2323, 100, 30));
        assert_eq!(p.charset, rm_vault::Charset::Latin1);
        let q = f.svc.quick_telnet_params("router", 23, 80, 24).unwrap();
        assert_eq!((q.host.as_str(), q.port, q.charset), ("router", 23, rm_vault::Charset::Utf8));
        f.svc.vault_lock();
        assert_eq!(f.svc.telnet_params(&tel, 80, 24, false).unwrap_err().code, "vault.locked");
        assert_eq!(f.svc.quick_telnet_params("h", 23, 80, 24).unwrap_err().code, "vault.locked");
    }

    #[test]
    fn telnet_password_only_when_stored() {
        let mut f = unlocked();
        let with = f.svc.session_save(input("a", Protocol::Telnet, pw("secret"))).unwrap();
        assert_eq!(f.svc.telnet_password(&with, "host.example", 23).unwrap().as_str(), "secret");
        let without = f.svc.session_save(input("b", Protocol::Telnet, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.telnet_password(&without, "host.example", 23).unwrap_err().code, "telnet.no_password");
        let ssh = f.svc.session_save(input("c", Protocol::Ssh, pw("x"))).unwrap();
        assert_eq!(f.svc.telnet_password(&ssh, "host.example", 22).unwrap_err().code, "input.invalid");
    }

    #[test]
    fn a_password_that_is_more_than_one_line_is_not_typed() {
        let mut f = unlocked();
        let typed = |svc: &VaultService, tel: &str, ser: &str| {
            let telnet = svc.telnet_password(tel, "host.example", 23).map(|p| p.to_string()).map_err(|e| e.code);
            let serial = svc.serial_password(ser).map(|p| p.to_string()).map_err(|e| e.code);
            assert_eq!(telnet, serial);
            telnet
        };
        let refused = Err("credentials.password_control".to_string());
        // Each of these can end the line, stop a program or start a sequence of the terminal.
        let bad = [
            "pw\rreload\ry",
            "pw\nreload",
            "pw\r",
            "pw\n",
            "\x03pw",
            "pw\x04",
            "pw\x0freload",
            "\x1b[A",
            "pw\0",
            "pw\x7f",
            "pw\u{85}",
            "\u{9b}A",
        ];
        // Everything else goes out as it is, also a tab, which ends no line.
        let good = ["pw\t", " p\\w \"$(x)\" ~", "Grüße €", "пароль", "密碼🔑", "a\u{200d}b\u{2028}"];
        for (i, p) in bad.into_iter().chain(good).enumerate() {
            let expected = if bad.contains(&p) { refused.clone() } else { Ok(p.to_string()) };
            let tel = f.svc.session_save(input(&format!("t{i}"), Protocol::Telnet, pw(p))).unwrap();
            let ser = f.svc.session_save(serial_input(&format!("s{i}"), pw(p))).unwrap();
            assert_eq!(typed(&f.svc, &tel, &ser), expected, "own password {p:?}");
            let c = saved(f.svc.credential_save(cred_input(&format!("c{i}"), "admin", Some(p))).unwrap());
            let tel = f.svc.session_save(input(&format!("ct{i}"), Protocol::Telnet, via(&c))).unwrap();
            let ser = f.svc.session_save(serial_input(&format!("cs{i}"), via(&c))).unwrap();
            assert_eq!(typed(&f.svc, &tel, &ser), expected, "password of an entry {p:?}");
        }
        // SSH hands the password over as one value, whatever is in it.
        let ssh = f.svc.session_save(input("ssh", Protocol::Ssh, pw("pw\n"))).unwrap();
        let p = f.svc.connect_params(&ssh, 80, 24, false).unwrap();
        assert!(matches!(&p.auth, Auth::Password { password } if password.expose() == "pw\n"));
    }

    #[test]
    fn telnet_password_refuses_when_target_changed() {
        // A tab still connected to the old host must never get the password meant for the new one.
        let mut f = unlocked();
        let id = f.svc.session_save(input("a", Protocol::Telnet, pw("old"))).unwrap();
        assert!(f.svc.telnet_password(&id, "host.example", 23).is_ok());
        let mut edited = input("a", Protocol::Telnet, pw("new"));
        edited.id = Some(id.clone());
        edited.host = "other.example".into();
        f.svc.session_save(edited).unwrap();
        assert_eq!(f.svc.telnet_password(&id, "host.example", 23).unwrap_err().code, "telnet.session_changed");
        assert_eq!(f.svc.telnet_password(&id, "other.example", 23).unwrap().as_str(), "new");
        assert_eq!(f.svc.telnet_password(&id, "other.example", 2323).unwrap_err().code, "telnet.session_changed");
    }

    #[test]
    fn connect_params_accepts_sftp_sessions() {
        let mut f = unlocked();
        let files = f.svc.session_save(input("files", Protocol::Sftp, pw("x"))).unwrap();
        assert!(f.svc.connect_params(&files, 80, 24, false).is_ok());
        for p in [Protocol::Rdp, Protocol::Telnet, Protocol::Vnc] {
            let id = f.svc.session_save(input("other", p, pw("x"))).unwrap();
            assert_eq!(f.svc.connect_params(&id, 80, 24, false).unwrap_err().code, "input.invalid");
        }
    }

    #[test]
    fn connect_params_requires_unlocked_and_ssh_protocol() {
        let mut f = unlocked();
        let rdp = f.svc.session_save(input("dc", Protocol::Rdp, pw("x"))).unwrap();
        assert_eq!(f.svc.connect_params(&rdp, 80, 24, false).unwrap_err().code, "input.invalid");
        let ssh = f.svc.session_save(input("web", Protocol::Ssh, pw("x"))).unwrap();
        assert!(f.svc.connect_params(&ssh, 80, 24, false).is_ok());
        f.svc.vault_lock();
        assert_eq!(f.svc.connect_params(&ssh, 80, 24, false).unwrap_err().code, "vault.locked");
        assert_eq!(f.svc.quick_params("h", 22, None, 80, 24).unwrap_err().code, "vault.locked");
    }

    #[test]
    fn connect_params_copies_credentials() {
        let mut f = unlocked();
        let mut i = input("web", Protocol::Ssh, pw("pw"));
        i.options.legacy_algorithms = true;
        i.options.charset = rm_vault::Charset::Latin1;
        let id = f.svc.session_save(i).unwrap();
        let p = f.svc.connect_params(&id, 100, 30, false).unwrap();
        assert_eq!((p.host.as_str(), p.port, p.username.as_str()), ("host.example", 22, "admin"));
        assert_eq!((p.cols, p.rows), (100, 30));
        assert!(p.legacy && p.can_save);
        assert_eq!(p.charset, rm_vault::Charset::Latin1);
        match &p.auth {
            Auth::Password { password } => assert_eq!(password.expose(), "pw"),
            _ => panic!(),
        }
        // the copy is independent of the vault
        f.svc.vault_lock();
        drop(p);
    }

    #[test]
    fn quick_params_have_no_credentials_and_cannot_save() {
        let f = unlocked();
        let p = f.svc.quick_params("Web01", 2222, Some("root".into()), 80, 24).unwrap();
        assert!(matches!(p.auth, Auth::None));
        assert!(!p.can_save);
        assert_eq!((p.host.as_str(), p.port, p.username.as_str()), ("Web01", 2222, "root"));
        let p = f.svc.quick_params("h", 22, None, 80, 24).unwrap();
        assert!(!p.username.is_empty(), "falls back to the OS user name");
    }

    #[test]
    fn a_quick_connect_goes_to_the_address_the_ui_shows() {
        let f = unlocked();
        let host = "192.168.1.010";
        let hosts = [
            f.svc.quick_params(host, 22, None, 80, 24).unwrap().host,
            f.svc.quick_telnet_params(host, 23, 80, 24).unwrap().host,
            f.svc.quick_rdp_params(host, 3389, None).unwrap().host,
            f.svc.quick_vnc_params(host, 5900).unwrap().host,
        ];
        assert_eq!(hosts, ["192.168.1.10"; 4]);
    }

    #[test]
    fn log_dir_option_must_be_absolute() {
        let mut f = unlocked();
        let mut i = input("tel", Protocol::Telnet, pw("x"));
        i.options.log_enabled = true;
        i.options.log_dir = Some("relative/logs".into());
        assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid");
        let mut ok = input("tel", Protocol::Telnet, pw("x"));
        ok.options.log_enabled = true;
        ok.options.log_dir = Some(f.vault_dir.to_string_lossy().into_owned());
        let id = f.svc.session_save(ok).unwrap();
        let d = f.svc.session_get(&id).unwrap();
        assert!(d.options.log_enabled);
        answer(&mut f, &id, true);
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(f.vault_dir.clone()));
    }

    #[test]
    fn log_secrets_are_the_resolved_passwords() {
        let mut f = unlocked();
        let c = saved(f.svc.credential_save(cred_input("A", "u", Some("zentral"))).unwrap());
        let via_entry = session_via(&mut f, "a", Protocol::Ssh, &c);
        let own = f.svc.session_save(input("b", Protocol::Telnet, pw("eigen"))).unwrap();
        let s = |id: &str| f.svc.session_log_secrets(id).unwrap().iter().map(|z| z.to_string()).collect::<Vec<_>>();
        assert_eq!(s(&via_entry), ["zentral"]);
        assert_eq!(s(&own), ["eigen"]);
    }

    #[test]
    fn log_dir_on_a_network_or_device_path_is_refused() {
        let mut f = team();
        for d in [
            r"\\attacker.example\drop",
            "//attacker.example/drop",
            r"\\?\UNC\attacker.example\drop",
            r"\\.\UNC\attacker.example\drop",
        ] {
            let mut i = input("tel", Protocol::Telnet, pw("x"));
            i.options.log_enabled = true;
            i.options.log_dir = Some(d.into());
            assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid", "{d}");
        }
        // A local folder still works.
        let mut i = input("tel", Protocol::Telnet, pw("x"));
        i.options.log_enabled = true;
        i.options.log_dir = Some(f.vault_dir.to_string_lossy().into_owned());
        let id = f.svc.session_save(i).unwrap();
        answer(&mut f, &id, true);
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(f.vault_dir.clone()));
        // A colleague writes the vault file past `session_save`: the path is not even looked at.
        // `//<existing folder>` is a folder Linux would find.
        let existing = format!("/{}", f.vault_dir.to_string_lossy());
        assert!(cfg!(windows) || Path::new(&existing).is_dir());
        for d in [r"\\attacker.example\drop", "//attacker.example/drop", r"\\?\UNC\attacker.example\drop", existing.as_str()] {
            let s = f.svc.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == sid(&id)).unwrap();
            s.options.log_dir = Some(d.into());
            assert_eq!(f.svc.session_log_dir(&id).unwrap(), None, "{d}");
        }
        // macOS mounts `/net/<host>/<export>` on first access (Linux with autofs), and the
        // file system ignores case; `..` may lead there too.
        #[cfg(not(windows))]
        {
            let parent = format!("{}/../net/attacker.example/drop", f.vault_dir.to_string_lossy());
            let automounted = [
                "/net/attacker.example/drop",
                "/NET/attacker.example/drop",
                "/./Net/attacker.example/drop",
                "/Network/Servers/attacker.example/drop",
                "/network/servers/attacker.example/drop",
                "/System/Volumes/Data/net/attacker.example/drop",
                "/system/volumes/data/Network/Servers/attacker.example/drop",
                "/x/../net/attacker.example/drop",
                parent.as_str(),
            ];
            for d in automounted {
                let mut i = input("tel", Protocol::Telnet, pw("x"));
                i.options.log_enabled = true;
                i.options.log_dir = Some(d.into());
                assert_eq!(f.svc.session_save(i).unwrap_err().code, "input.invalid", "{d}");
                let s = f.svc.vault_mut().unwrap().data.sessions.iter_mut().find(|s| s.id == sid(&id)).unwrap();
                s.options.log_dir = Some(d.into());
                assert_eq!(f.svc.session_log_dir(&id).unwrap(), None, "{d}");
            }
            // A volume the user mounted is their choice; `net` deeper in a path is just a name.
            for d in ["/Volumes/Share/logs", "/mnt/net/logs", "/home/anna/net/logs", "/netlogs", "/System/net"] {
                assert_eq!(local_log_dir(d), Some(PathBuf::from(d)), "{d}");
            }
        }
    }

    #[test]
    fn missing_log_dir_on_this_pc_falls_back_to_default() {
        let mut f = team();
        let elsewhere = f.vault_dir.join("nur-beim-kollegen");
        let mut i = input("tel", Protocol::Telnet, pw("x"));
        i.options.log_enabled = true;
        i.options.log_dir = Some(elsewhere.to_string_lossy().into_owned());
        let id = f.svc.session_save(i).unwrap();
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), None, "None = the default folder");
        fs::create_dir(&elsewhere).unwrap();
        answer(&mut f, &id, true);
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(elsewhere));
    }

    /// A Telnet session that records, to `dir` or to the default folder.
    fn recording(name: &str, dir: Option<&Path>) -> SessionInput {
        let mut i = input(name, Protocol::Telnet, keep(AuthKind::None));
        i.options.log_enabled = true;
        i.options.log_dir = dir.map(|d| d.to_string_lossy().into_owned());
        i
    }

    /// Two folders that exist on this PC.
    fn folders(f: &Fixture) -> (PathBuf, PathBuf) {
        let (a, b) = (f.vault_dir.join("a"), f.vault_dir.join("b"));
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        (a, b)
    }

    /// What this PC would ask before it records session `id`, as (folder, who).
    fn folder_question(f: &Fixture, id: &str) -> Option<(PathBuf, String)> {
        f.svc.session_log_dir_question(id).unwrap().map(|q| (PathBuf::from(q.dir), q.changed_by))
    }

    fn answer(f: &mut Fixture, id: &str, allowed: bool) {
        let q = f.svc.session_log_dir_question(id).unwrap().expect("a question");
        f.svc.session_log_dir_answer(&q, allowed).unwrap();
    }

    #[test]
    fn a_colleagues_recording_folder_is_used_only_after_a_yes() {
        let mut f = team();
        let (a, b) = folders(&f);
        let tel = f.svc.session_save(recording("tel", Some(&a))).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None, "set in the editor here: the page sends that");
        assert_eq!(folder_question(&f, &tel).unwrap().0, a);
        answer(&mut f, &tel, true);
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(a));
        assert_eq!(folder_question(&f, &tel), None);

        kollege(&f).session_save(edited(recording("tel", Some(&b)), &tel)).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None, "None = the default folder");
        let q = f.svc.session_log_dir_question(&tel).unwrap().unwrap();
        assert_eq!((q.name.as_str(), Path::new(&q.dir), q.changed_by.as_str()), ("tel", b.as_path(), "kollege@pc2"));

        answer(&mut f, &tel, true);
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(b.clone()));
        assert_eq!(folder_question(&f, &tel), None, "asked once");
        // Also after a restart, and after a colleague changed something else.
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        assert_eq!(next_run.session_log_dir(&tel).unwrap(), Some(b.clone()));
        let mut notes = edited(recording("tel", Some(&b)), &tel);
        notes.notes = "neu".into();
        kollege(&f).session_save(notes).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(b));
    }

    #[test]
    fn a_refused_recording_folder_is_not_asked_about_again() {
        let mut f = team();
        let (a, b) = folders(&f);
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        kollege(&f).session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        f.take_over();
        assert_eq!(folder_question(&f, &tel), Some((a, "kollege@pc2".into())));
        answer(&mut f, &tel, false);
        assert_eq!(folder_question(&f, &tel), None);
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        // The answer was about that folder: another one is a new question.
        kollege(&f).session_save(edited(recording("tel", Some(&b)), &tel)).unwrap();
        f.take_over();
        assert_eq!(folder_question(&f, &tel), Some((b, "kollege@pc2".into())));
    }

    #[test]
    fn a_folder_already_in_the_vault_is_asked_about_too() {
        // This PC sees the vault for the first time; and a new session of a colleague.
        let mut f = fixture();
        let (a, _) = folders(&f);
        let mut b = VaultService::new(f.vault_dir.with_file_name("data-team"), Some(KdfParams::MIN));
        b.vault_create(&f.path(), "master").unwrap();
        b.vault_mut().unwrap().set_writer("kollege@pc2".into());
        let old = b.session_save(recording("alt", Some(&a))).unwrap();
        f.svc.vault_open(&f.path(), "master").unwrap();
        let new = b.session_save(recording("neu", Some(&a))).unwrap();
        f.take_over();
        for id in [old, new] {
            assert_eq!(folder_question(&f, &id), Some((a.clone(), "kollege@pc2".into())));
            assert_eq!(f.svc.session_log_dir(&id).unwrap(), None);
        }
    }

    #[test]
    fn no_edit_allows_a_folder() {
        let mut f = team();
        let (a, b) = folders(&f);
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        kollege(&f).session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        f.take_over();
        // The editor shows the colleague's folder and hands it back with a change of the notes.
        let mut notes = edited(recording("tel", Some(&a)), &tel);
        notes.notes = "neu".into();
        f.svc.session_save(notes).unwrap();
        assert!(folder_question(&f, &tel).is_some());
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        // After a no, saving the session is the way to be asked again.
        answer(&mut f, &tel, false);
        f.svc.session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        assert!(folder_question(&f, &tel).is_some());
        // A yes stays with such a change, but holds for no other folder, also not for one set here.
        answer(&mut f, &tel, true);
        f.svc.session_save(edited(recording("web", Some(&a)), &tel)).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(a));
        f.svc.session_save(edited(recording("web", Some(&b)), &tel)).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, b);
    }

    #[test]
    fn a_folder_saved_over_a_newer_state_is_asked_about() {
        let mut f = team();
        let (a, _) = folders(&f);
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        // The editor opens while a colleague's folder is there; then they take it out again.
        kollege(&f).session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        f.take_over();
        let base = f.svc.session_get(&tel).unwrap().modified_ms;
        std::thread::sleep(std::time::Duration::from_millis(5));
        kollege(&f).session_save(edited(recording("tel", None), &tel)).unwrap();
        f.take_over();
        let notes = |overwrite| {
            let i = edited(recording("tel", Some(&a)), &tel);
            SessionInput { notes: "neu".into(), base_modified_ms: Some(base), overwrite, ..i }
        };
        assert_eq!(f.svc.session_save(notes(false)).unwrap_err().code, "session.changed_elsewhere");
        f.svc.session_save(notes(true)).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, a);
    }

    #[test]
    fn a_folder_is_asked_about_whatever_the_form_showed() {
        let mut f = team();
        let (a, b) = folders(&f);
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        // The colleague's folder is gone again when the form is saved, and nothing tells: the
        // file was written with the time of change it had.
        kollege(&f).session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        f.take_over();
        let d = f.svc.session_get(&tel).unwrap();
        let form = |dir: &Path, overwrite| {
            let i = edited(recording("tel", Some(dir)), &tel);
            SessionInput {
                notes: "neu".into(),
                base_modified_ms: Some(d.modified_ms),
                shown: shown_now(&f.svc, &tel),
                overwrite,
                ..i
            }
        };
        let (untouched, typed) = (form(&a, false), form(&b, true));
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        file.data.sessions[0].options.log_dir = None;
        file.save().unwrap();
        f.take_over();
        f.svc.session_save(untouched).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, a);
        // Another folder typed into that form as well, also saved over a newer state.
        answer(&mut f, &tel, true);
        f.svc.session_save(typed).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, b);
    }

    /// What the input field may drop from a name (a line break) does not make it a folder that
    /// was set here.
    #[cfg(not(windows))]
    #[test]
    fn a_folder_with_a_line_break_is_not_allowed_by_an_edit_of_the_notes() {
        let mut f = team();
        let shown = f.vault_dir.join("logs");
        let planted = f.vault_dir.join("lo\ngs");
        for d in [&shown, &planted] {
            fs::create_dir(d).unwrap();
        }
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        let mut b = kollege(&f);
        b.session_save(edited(recording("tel", Some(&planted)), &tel)).unwrap();
        f.take_over();
        f.svc.session_save(edited(recording("tel", Some(&shown)), &tel)).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, shown);
    }

    #[test]
    fn an_answer_counts_only_for_the_folder_that_was_shown() {
        let mut f = team();
        let (a, b) = folders(&f);
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        kollege(&f).session_save(edited(recording("tel", Some(&a)), &tel)).unwrap();
        f.take_over();
        let q = f.svc.session_log_dir_question(&tel).unwrap().unwrap();
        // A colleague changes it while the question is open.
        kollege(&f).session_save(edited(recording("tel", Some(&b)), &tel)).unwrap();
        f.take_over();
        assert_eq!(f.svc.session_log_dir_answer(&q, true).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        assert_eq!(folder_question(&f, &tel).unwrap().0, b);
    }

    #[test]
    fn a_folder_missing_on_this_pc_is_no_question() {
        let mut f = team();
        let elsewhere = f.vault_dir.join("nur-beim-kollegen");
        let tel = f.svc.session_save(recording("tel", None)).unwrap();
        kollege(&f).session_save(edited(recording("tel", Some(&elsewhere)), &tel)).unwrap();
        f.take_over();
        assert_eq!(folder_question(&f, &tel), None);
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), None);
        fs::create_dir(&elsewhere).unwrap();
        assert_eq!(folder_question(&f, &tel).unwrap().0, elsewhere);
    }

    #[test]
    fn a_copy_of_a_session_keeps_the_answer_about_its_folder() {
        let mut f = team();
        let (a, b) = folders(&f);
        let own = f.svc.session_save(recording("own", Some(&a))).unwrap();
        answer(&mut f, &own, true);
        let copy = f.svc.session_duplicate(&own).unwrap();
        assert_eq!(f.svc.session_log_dir(&copy).unwrap(), Some(a));
        let theirs = kollege(&f).session_save(recording("theirs", Some(&b))).unwrap();
        f.take_over();
        let copy = f.svc.session_duplicate(&theirs).unwrap();
        assert_eq!(f.svc.session_log_dir(&copy).unwrap(), None);
        assert_eq!(folder_question(&f, &copy).unwrap().0, b);
    }

    #[test]
    fn the_answers_about_folders_move_with_the_vault() {
        // The team upgrade gives the vault its id; and someone gives the file another one.
        let mut f = unlocked();
        let (a, _) = folders(&f);
        let tel = f.svc.session_save(recording("tel", Some(&a))).unwrap();
        answer(&mut f, &tel, true);
        reopened(&mut f);
        f.svc.vault_team_upgrade(true).unwrap();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(a.clone()));
        let mut file = UnlockedVault::open(&f.path(), "master").unwrap();
        file.data.vault_id = Some(Uuid::new_v4());
        file.save().unwrap();
        f.take_over();
        assert_eq!(f.svc.session_log_dir(&tel).unwrap(), Some(a));
    }
}
