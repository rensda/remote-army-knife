//! Connection parameters for SSH, Telnet, Serial, Ping, RDP and VNC, and session recording.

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
            host: s.host.clone(),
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
        })
    }

    /// Parameters for a quick-connect target: no stored credentials, nothing to save.
    pub fn quick_params(&self, host: &str, port: u16, user: Option<String>, cols: u16, rows: u16) -> Res<ConnectParams> {
        self.vault()?;
        Ok(ConnectParams {
            host: host.to_string(),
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
            host: s.host.clone(),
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
            host: host.to_string(),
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
        if s.host != host || s.port != port {
            return Err(CommandError::new("telnet.session_changed"));
        }
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => Ok(Zeroizing::new(password.expose().to_string())),
            _ => Err(CommandError::new("telnet.no_password")),
        }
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

    /// Remember this PC's port for a serial session (empty: forget it). Only the local
    /// settings are written, never the vault. A name that is no serial port of this PC (on
    /// Windows a network path, see [`crate::settings::serial_port_ok`]) is `input.invalid`.
    pub fn serial_set_port(&mut self, session_id: &str, port: &str) -> Res<()> {
        let id = self.serial_session(session_id)?.id;
        // Empty forgets the port.
        let port = port.trim();
        if !port.is_empty() && !crate::settings::serial_port_ok(port) {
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
    /// none set asks for one (`serial.port_needed`). A saved port is always tried, even when
    /// the OS list does not show it (adapters appear late); the connect reports `not_found`.
    pub fn serial_params(&self, session_id: &str) -> Res<crate::serial::client::SerialParams> {
        let s = self.serial_session(session_id)?;
        let port = self
            .bound_scope
            .as_deref()
            .and_then(|scope| self.settings.serial_port(scope, s.id))
            .ok_or_else(|| CommandError::new("serial.port_needed"))?;
        Ok(crate::serial::client::SerialParams {
            port: port.to_string(),
            line: s.options.serial.clone().unwrap_or_default(),
            charset: s.options.charset,
        })
    }

    /// The stored password of a serial session, for an explicit "send password". Like
    /// [`Self::telnet_password`] without the target check: the line has no network target.
    pub fn serial_password(&self, session_id: &str) -> Res<Zeroizing<String>> {
        let s = self.serial_session(session_id)?;
        match self.resolve(s).1 {
            Auth::Password { password } if !password.is_empty() => Ok(Zeroizing::new(password.expose().to_string())),
            _ => Err(CommandError::new("serial.no_password")),
        }
    }

    /// Host and port a ping tab probes for session `session_id`. Nothing stored leaves, so
    /// no binding check. Not for serial sessions (no host) nor for a VNC session reached
    /// through an SSH tunnel (its host is only meaningful from the tunnel's end).
    pub fn ping_target(&self, session_id: &str) -> Res<(String, u16)> {
        let s = self.session(session_id)?;
        let tunnelled = s.protocol == Protocol::Vnc && s.options.vnc_tunnel.is_some();
        if s.protocol == Protocol::Serial || tunnelled || s.host.trim().is_empty() {
            return Err(CommandError::invalid());
        }
        Ok((s.host.trim().to_string(), s.port))
    }

    /// [`Self::check_binding`] first (M5); `without_stored_secret` as in [`Self::connect_params`].
    pub fn rdp_params(&self, session_id: &str, without_stored_secret: bool) -> Res<RdpParams> {
        let s = self.session(session_id)?;
        if !matches!(s.protocol, Protocol::Rdp | Protocol::HyperV) {
            return Err(CommandError::invalid());
        }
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
            host: s.host.clone(),
            port: s.port,
            username: username.unwrap_or_default(),
            password,
            resolution: s.options.rdp_resolution,
            color_depth: s.options.rdp_color_depth,
            clipboard: s.options.rdp_clipboard,
            session_id: Some(s.id.to_string()),
            keyboard_layout: 0,
            vm_id: s.options.hyperv_vm.clone().filter(|_| s.protocol == Protocol::HyperV),
        })
    }

    pub fn quick_rdp_params(&self, host: &str, port: u16, user: Option<String>) -> Res<RdpParams> {
        self.vault()?;
        let o = SessionOptions::default();
        Ok(RdpParams {
            host: host.to_string(),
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
            host: s.host.clone(),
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
            host: host.to_string(),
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

    /// The session's own recording folder, if it has one that exists on this PC (in a
    /// shared vault it may be a folder only a colleague has). `None` = the default folder.
    /// A network or device path is never looked at ([`local_log_dir`]).
    pub fn session_log_dir(&self, session_id: &str) -> Res<Option<PathBuf>> {
        let s = self.session(session_id)?;
        Ok(s.options.log_dir.as_deref().and_then(local_log_dir).filter(|d| d.is_dir()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    const VM_B: &str = "0a1b2c3d-0000-4000-8000-000000000002";

    #[test]
    fn hyperv_params_use_port_2179_and_vm() {
        let mut f = unlocked();
        let id = f.svc.session_save(hyperv("vm", Some(VM_A))).unwrap();
        let p = f.svc.rdp_params(&id, false).unwrap();
        assert_eq!((p.port, p.vm_id.as_deref()), (2179, Some(VM_A)));
        let rdp = f.svc.session_save(input("rdp", Protocol::Rdp, keep(AuthKind::None))).unwrap();
        assert_eq!(f.svc.rdp_params(&rdp, false).unwrap().vm_id, None);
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
        f.svc.serial_set_port(&id, PORT).unwrap();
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
        f.svc.serial_set_port(&id, "COM7").unwrap();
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
        f.svc.serial_set_port(&id, PORT).unwrap();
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
        f.svc.serial_set_port(&id, "COM9").unwrap();
        f.svc.set_port_lister(|| ports(&["COM3"]));
        assert_eq!(f.svc.serial_params(&id).unwrap().port, "COM9");
        // the colleague's PC has no port of its own
        assert_eq!(colleague(&f).serial_params(&id).unwrap_err().code, "serial.port_needed");
    }

    #[test]
    fn serial_port_on_windows_is_never_a_network_path() {
        let mut f = team();
        let id = f.svc.session_save(serial_input("console", keep(AuthKind::None))).unwrap();
        f.svc.serial_set_port(&id, "COM9").unwrap();
        for bad in [
            r"\\attacker.example\share\x",
            "//attacker.example/share/x",
            r"\\.\UNC\attacker.example\share",
            r"UNC\attacker.example\share",
        ] {
            f.svc.serial_set_port(&id, "COM9").unwrap();
            // Refused when it is set: the port chosen before stays.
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
        f.svc.serial_set_port(&id, r"\\.\COM10").unwrap();
        assert_eq!(f.svc.serial_params(&id).unwrap().port, r"\\.\COM10");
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
        assert_eq!(f.svc.session_log_dir(&id).unwrap(), Some(elsewhere));
    }
}
