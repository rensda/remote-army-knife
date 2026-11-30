//! Trust-on-first-use for SSH host keys. Known keys live in the vault.

use rm_vault::{KnownHost, TrustKind};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HostKeyStatus {
    Trusted,
    #[serde(rename_all = "camelCase")]
    Unknown { other_algorithms_known: bool },
    /// `changed_by`: the vault trusts the key, but a colleague (`modified_by` of the entry)
    /// put it there in place of the one this PC trusted (`old_fingerprint`).
    #[serde(rename_all = "camelCase")]
    Changed { old_fingerprint: String, changed_by: Option<String> },
}

/// Lowercase, trimmed, IPv6 without brackets — one spelling per host.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    h.to_lowercase()
}

/// OpenSSH style `SHA256:<base64 without padding>`.
pub fn fingerprint(key: &russh::keys::PublicKey) -> String {
    key.fingerprint(russh::keys::HashAlg::Sha256).to_string()
}

/// Compare a presented host key with what we know. A known host presenting a different
/// key — of the same type or of a type we have not seen from it — is `Changed` and
/// blocked: we ask the server for the known types first, so a legitimate server presents
/// the stored key, and anything else is an attack until proven otherwise.
pub fn check(known: &[KnownHost], host: &str, port: u16, algorithm: &str, fingerprint: &str) -> HostKeyStatus {
    check_confirmed(known, host, port, algorithm, fingerprint, None)
}

/// Is `s` shaped like [`fingerprint`]'s output: `SHA256:` and base64 (no spaces, no
/// control characters)? Fingerprints from the vault or the UI are checked before a dialog
/// shows them or this PC pins one.
pub fn is_ssh_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        (1..=64).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
    })
}

/// `changed_by` when the vault's entry for a target is gone, or names nobody.
pub const UNKNOWN_CHANGER: &str = "?";

/// [`check`], plus the key this PC trusted at this target last (`confirmed`, M5). The
/// known-hosts list is shared: a colleague may have replaced or deleted its entry. Then a
/// key that is not the one this PC trusted is `Changed` as well, with `changed_by` set (the
/// entry's `modified_by`, [`UNKNOWN_CHANGER`] if none or the entry is gone): that is how
/// it differs from a key the server itself changed. Exactly the key this PC trusted is
/// fine even without an entry. Only without `confirmed` (first contact) the list decides
/// alone.
pub fn check_confirmed(
    known: &[KnownHost],
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint: &str,
    confirmed: Option<&str>,
) -> HostKeyStatus {
    let host = normalize_host(host);
    let entries: Vec<&KnownHost> =
        known.iter().filter(|k| k.kind == TrustKind::SshHostKey && k.port == port && k.host == host).collect();
    let drifted = |mine: &str, by: Option<&String>| HostKeyStatus::Changed {
        old_fingerprint: mine.to_string(),
        changed_by: Some(by.cloned().unwrap_or_else(|| UNKNOWN_CHANGER.to_string())),
    };
    match (entries.iter().find(|k| k.algorithm == algorithm), confirmed) {
        (Some(k), _) if k.fingerprint_sha256 != fingerprint => {
            HostKeyStatus::Changed { old_fingerprint: k.fingerprint_sha256.clone(), changed_by: None }
        }
        (Some(k), Some(mine)) if mine != fingerprint => drifted(mine, k.modified_by.as_ref()),
        (Some(_), _) => HostKeyStatus::Trusted,
        // No entry for this key type (deleted, or never there): this PC's own record decides.
        (None, Some(mine)) if mine == fingerprint => HostKeyStatus::Trusted,
        (None, Some(mine)) => drifted(mine, None),
        (None, None) => match entries.first() {
            Some(other) => HostKeyStatus::Changed { old_fingerprint: other.fingerprint_sha256.clone(), changed_by: None },
            None => HostKeyStatus::Unknown { other_algorithms_known: false },
        },
    }
}

/// Trust state of an RDP server certificate that the system CAs did not vouch for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum CertStatus {
    Trusted,
    Unknown,
    /// `changed_by`: as in [`HostKeyStatus::Changed`].
    #[serde(rename_all = "camelCase")]
    Changed { old_fingerprint: String, changed_by: Option<String> },
}

/// What is known about the certificate of an RDP host:port: the vault's entry and this
/// PC's own record for the session (M5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownCert {
    /// The fingerprint the vault remembers.
    pub shared: Option<String>,
    /// Who added or changed that entry last.
    pub shared_by: Option<String>,
    /// The fingerprint this PC trusted at this target last.
    pub confirmed: Option<String>,
}

impl KnownCert {
    /// Compare a presented certificate fingerprint. Unlike SSH, a change is not blocked; the
    /// caller asks the user (spec 7). As in [`check_confirmed`]: a certificate that is not the
    /// one this PC trusted is `Changed` with `changed_by` set also when the vault trusts it or
    /// has no entry any more; exactly the one this PC trusted is fine without an entry.
    pub fn status(&self, fingerprint: &str) -> CertStatus {
        let drifted = |mine: &String, by: Option<&String>| CertStatus::Changed {
            old_fingerprint: mine.clone(),
            changed_by: Some(by.cloned().unwrap_or_else(|| UNKNOWN_CHANGER.to_string())),
        };
        match (&self.shared, &self.confirmed) {
            (Some(k), _) if k != fingerprint => CertStatus::Changed { old_fingerprint: k.clone(), changed_by: None },
            (Some(_), Some(mine)) if mine != fingerprint => drifted(mine, self.shared_by.as_ref()),
            (Some(_), _) => CertStatus::Trusted,
            (None, Some(mine)) if mine == fingerprint => CertStatus::Trusted,
            (None, Some(mine)) => drifted(mine, None),
            (None, None) => CertStatus::Unknown,
        }
    }
}

/// The vault's entry for the certificate of host:port, with `confirmed` (this PC's own).
pub fn known_cert(known: &[KnownHost], host: &str, port: u16, confirmed: Option<String>) -> KnownCert {
    let host = normalize_host(host);
    let entry = known.iter().find(|k| k.kind == TrustKind::RdpCert && k.port == port && k.host == host);
    KnownCert {
        shared: entry.map(|k| k.fingerprint_sha256.clone()),
        shared_by: entry.and_then(|k| k.modified_by.clone()),
        confirmed,
    }
}

/// Compare a presented RDP certificate fingerprint with the one remembered for host:port.
pub fn check_cert(known: &[KnownHost], host: &str, port: u16, fingerprint: &str) -> CertStatus {
    known_cert(known, host, port, None).status(fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_vault::Uuid;

    const TEST_PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ/9QOeGVFhSWwJZ4o+0bA/hsRrUDw33xjJpl/XKkEfm remote-manager-test";

    fn known(host: &str, port: u16, alg: &str, fp: &str) -> KnownHost {
        KnownHost {
            id: Uuid::new_v4(),
            host: host.into(),
            port,
            kind: TrustKind::SshHostKey,
            algorithm: alg.into(),
            fingerprint_sha256: fp.into(),
            added_ms: 0,
            modified_by: None,
        }
    }

    fn rdp(host: &str, port: u16, fp: &str) -> KnownHost {
        KnownHost { kind: TrustKind::RdpCert, ..known(host, port, "x509", fp) }
    }

    #[test]
    fn cert_unknown_then_trusted() {
        assert_eq!(check_cert(&[], "dc", 3389, "SHA256:AA"), CertStatus::Unknown);
        assert_eq!(check_cert(&[rdp("dc", 3389, "SHA256:AA")], "DC", 3389, "SHA256:AA"), CertStatus::Trusted);
    }

    #[test]
    fn cert_changed_reports_old_fingerprint() {
        assert_eq!(
            check_cert(&[rdp("dc", 3389, "SHA256:AA")], "dc", 3389, "SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: None }
        );
        assert_eq!(check_cert(&[rdp("dc", 3390, "SHA256:AA")], "dc", 3389, "SHA256:BB"), CertStatus::Unknown);
    }

    #[test]
    fn ssh_entries_do_not_count_for_rdp() {
        assert_eq!(check_cert(&[known("dc", 3389, "x509", "SHA256:AA")], "dc", 3389, "SHA256:AA"), CertStatus::Unknown);
    }

    #[test]
    fn ssh_fingerprint_shape() {
        let key = russh::keys::PublicKey::from_openssh(TEST_PUB).unwrap();
        assert!(is_ssh_fingerprint(&fingerprint(&key)));
        for bad in ["", "SHA256:", "MD5:aa", "SHA256:ab cd", "SHA256:ab\ncd", "SHA256:\u{202E}ab", "sha256:ab", &format!("SHA256:{}", "a".repeat(65))] {
            assert!(!is_ssh_fingerprint(bad), "{bad:?}");
        }
    }

    #[test]
    fn fingerprint_matches_openssh() {
        let key = russh::keys::PublicKey::from_openssh(TEST_PUB).unwrap();
        // `ssh-keygen -lf id_ed25519.pub`
        assert_eq!(fingerprint(&key), "SHA256:2LQ3wyx5tQhhfXPR42zw2LCeV8OrlZpVdwhGIjojtnI");
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_host(" Web01.Example "), "web01.example");
        assert_eq!(normalize_host("[fe80::1]"), "fe80::1");
    }

    #[test]
    fn unknown_trusted_changed() {
        assert_eq!(check(&[], "h", 22, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Unknown { other_algorithms_known: false });
        let k = [known("h", 22, "ssh-ed25519", "SHA256:a")];
        assert_eq!(check(&k, "H", 22, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Trusted);
        assert_eq!(
            check(&k, "h", 22, "ssh-ed25519", "SHA256:b"),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into(), changed_by: None }
        );
        // A known host suddenly presenting a key of another type is blocked like a changed key.
        assert_eq!(
            check(&k, "h", 22, "rsa-sha2-512", "SHA256:c"),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into(), changed_by: None }
        );
    }

    #[test]
    fn port_matters() {
        let k = [known("h", 22, "ssh-ed25519", "SHA256:a")];
        assert_eq!(check(&k, "h", 2222, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }

    #[test]
    fn a_key_the_vault_trusts_but_this_pc_did_not_is_changed() {
        let mut k = known("h", 22, "ssh-ed25519", "SHA256:neu");
        k.modified_by = Some("kollege@pc2".into());
        let k = [k];
        assert_eq!(
            check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:neu")), HostKeyStatus::Trusted);
        assert_eq!(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", None), HostKeyStatus::Trusted, "first contact");
        // A key the vault does not trust stays the plain change (or question) it was.
        assert_eq!(
            check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:neu".into(), changed_by: None }
        );
        let json = serde_json::to_value(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("x"))).unwrap();
        assert_eq!(json["changedBy"], "kollege@pc2");
    }

    #[test]
    fn a_cert_the_vault_trusts_but_this_pc_did_not_is_changed() {
        let mut e = rdp("dc", 3389, "SHA256:BB");
        e.modified_by = Some("kollege@pc2".into());
        let mine = known_cert(&[e.clone()], "DC", 3389, Some("SHA256:AA".into()));
        assert_eq!(mine.status("SHA256:BB"), CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) });
        assert_eq!(mine.status("SHA256:CC"), CertStatus::Changed { old_fingerprint: "SHA256:BB".into(), changed_by: None });
        assert_eq!(known_cert(&[e.clone()], "dc", 3389, Some("SHA256:BB".into())).status("SHA256:BB"), CertStatus::Trusted);
        assert_eq!(known_cert(&[e], "dc", 3389, None).status("SHA256:BB"), CertStatus::Trusted, "first contact");
    }

    #[test]
    fn deleted_entry_with_confirmed_fingerprint_is_a_changed_key_ssh() {
        // The vault forgot the key (a colleague deleted the entry); this PC still knows its own.
        let unknown = Some(UNKNOWN_CHANGER.to_string());
        assert_eq!(
            check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: unknown.clone() }
        );
        // Only an entry for another key type is left: the same.
        let other = [known("h", 22, "rsa-sha2-512", "SHA256:rsa")];
        assert_eq!(
            check_confirmed(&other, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: unknown }
        );
        // An entry naming nobody still marks the change as the vault's.
        let replaced = [known("h", 22, "ssh-ed25519", "SHA256:neu")];
        assert_eq!(
            check_confirmed(&replaced, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: Some("?".into()) }
        );
        // First contact (nothing confirmed here): asked as before.
        assert_eq!(check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:neu", None), HostKeyStatus::Unknown { other_algorithms_known: false });
    }

    #[test]
    fn deleted_entry_with_confirmed_fingerprint_is_a_changed_key_rdp() {
        assert_eq!(
            known_cert(&[], "dc", 3389, Some("SHA256:AA".into())).status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(known_cert(&[], "dc", 3389, None).status("SHA256:BB"), CertStatus::Unknown, "first contact");
    }

    #[test]
    fn deleted_entry_but_same_key_is_fine() {
        assert_eq!(check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")), HostKeyStatus::Trusted);
        let other = [known("h", 22, "rsa-sha2-512", "SHA256:rsa")];
        assert_eq!(check_confirmed(&other, "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")), HostKeyStatus::Trusted);
        assert_eq!(known_cert(&[], "dc", 3389, Some("SHA256:AA".into())).status("SHA256:AA"), CertStatus::Trusted);
    }

    #[test]
    fn rdp_entries_are_ignored() {
        let mut k = known("h", 22, "ssh-ed25519", "SHA256:a");
        k.kind = TrustKind::RdpCert;
        assert_eq!(check(&[k], "h", 22, "ssh-ed25519", "SHA256:b"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }
}
