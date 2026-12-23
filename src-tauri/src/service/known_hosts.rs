//! Known hosts and RDP certificates.

use super::*;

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

    /// Host and port of a known host, for the question before it is deleted.
    pub fn known_host_target(&self, id: &str) -> Res<(String, u16)> {
        let id = parse_id(id)?;
        let vault = self.vault()?;
        let k = vault.data.known_hosts.iter().find(|k| k.id == id).ok_or_else(CommandError::invalid)?;
        Ok((k.host.clone(), k.port))
    }

    /// Deletes a known host. The user takes back their trust in exactly this key: this PC
    /// forgets it, for sessions with and without a stored secret, so the next connection asks as
    /// at a first contact. Another key it trusted there stays: the entry may be one that a
    /// colleague put in its place.
    pub fn known_host_delete(&mut self, id: &str) -> Res<()> {
        let id = parse_id(id)?;
        let Some(entry) = self.vault()?.data.known_hosts.iter().find(|k| k.id == id).cloned() else {
            return Err(CommandError::invalid());
        };
        let before = self.snapshot()?;
        self.vault_mut()?.data.known_hosts.retain(|k| k.id != id);
        let result = self.commit(before);
        // Only if it is gone in memory (saved, or waiting).
        let gone = !self.vault()?.data.known_hosts.iter().any(|k| k.id == id);
        let mut changed = false;
        if let (true, Some(path)) = (gone, &self.mark_path) {
            // Also where the vault lay before, or under an id it had: it may go back there.
            for scope in self.settings.pin_scopes_of(self.vault()?.data.vault_id, path) {
                changed |= self.settings.drop_key_pin(&scope, entry.kind, &entry.host, entry.port, &entry.fingerprint_sha256);
            }
        }
        if changed {
            let _ = self.settings.save(&self.data_dir);
        }
        result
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
        f.svc.known_host_delete(&list[0].id).unwrap();
        assert!(f.svc.known_hosts_list().unwrap().is_empty());
    }

    #[test]
    fn known_host_target_finds_host_and_port() {
        let mut f = unlocked();
        f.svc.known_host_trust("Web01", 2222, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        assert_eq!(f.svc.known_host_target(&id).unwrap(), ("web01".to_string(), 2222));
        assert_eq!(f.svc.known_host_target(&Uuid::new_v4().to_string()).unwrap_err().code, "input.invalid");
        assert_eq!(f.svc.known_host_target("kein-uuid").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn known_host_delete_after_lock_fails_cleanly() {
        // The vault locks while the native question is open: the delete must fail, not vanish.
        let mut f = unlocked();
        f.svc.known_host_trust("web01", 22, "ssh-ed25519", "SHA256:a").unwrap();
        let id = f.svc.known_hosts_list().unwrap()[0].id.clone();
        f.svc.vault_lock();
        assert_eq!(f.svc.known_host_delete(&id).unwrap_err().code, "vault.locked");
        f.svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(f.svc.known_hosts_list().unwrap().len(), 1, "the entry is still there");
    }
}
