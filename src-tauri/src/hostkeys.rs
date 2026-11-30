//! Trust-on-first-use for SSH host keys. Known keys live in the vault.

use rm_vault::{KnownHost, TrustKind};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HostKeyStatus {
    Trusted,
    #[serde(rename_all = "camelCase")]
    Unknown { other_algorithms_known: bool },
    #[serde(rename_all = "camelCase")]
    Changed { old_fingerprint: String },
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
    let host = normalize_host(host);
    let entries: Vec<&KnownHost> =
        known.iter().filter(|k| k.kind == TrustKind::SshHostKey && k.port == port && k.host == host).collect();
    if let Some(k) = entries.iter().find(|k| k.algorithm == algorithm) {
        return if k.fingerprint_sha256 == fingerprint {
            HostKeyStatus::Trusted
        } else {
            HostKeyStatus::Changed { old_fingerprint: k.fingerprint_sha256.clone() }
        };
    }
    match entries.first() {
        Some(other) => HostKeyStatus::Changed { old_fingerprint: other.fingerprint_sha256.clone() },
        None => HostKeyStatus::Unknown { other_algorithms_known: false },
    }
}

/// Trust state of an RDP server certificate that the system CAs did not vouch for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum CertStatus {
    Trusted,
    Unknown,
    #[serde(rename_all = "camelCase")]
    Changed { old_fingerprint: String },
}

/// Compare a presented RDP certificate fingerprint with the one remembered for host:port.
/// Unlike SSH, a change is not blocked; the caller asks the user (spec 7).
pub fn check_cert(known: &[KnownHost], host: &str, port: u16, fingerprint: &str) -> CertStatus {
    let host = normalize_host(host);
    match known.iter().find(|k| k.kind == TrustKind::RdpCert && k.port == port && k.host == host) {
        Some(k) if k.fingerprint_sha256 == fingerprint => CertStatus::Trusted,
        Some(k) => CertStatus::Changed { old_fingerprint: k.fingerprint_sha256.clone() },
        None => CertStatus::Unknown,
    }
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
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into() }
        );
        assert_eq!(check_cert(&[rdp("dc", 3390, "SHA256:AA")], "dc", 3389, "SHA256:BB"), CertStatus::Unknown);
    }

    #[test]
    fn ssh_entries_do_not_count_for_rdp() {
        assert_eq!(check_cert(&[known("dc", 3389, "x509", "SHA256:AA")], "dc", 3389, "SHA256:AA"), CertStatus::Unknown);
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
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into() }
        );
        // A known host suddenly presenting a key of another type is blocked like a changed key.
        assert_eq!(
            check(&k, "h", 22, "rsa-sha2-512", "SHA256:c"),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into() }
        );
    }

    #[test]
    fn port_matters() {
        let k = [known("h", 22, "ssh-ed25519", "SHA256:a")];
        assert_eq!(check(&k, "h", 2222, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }

    #[test]
    fn rdp_entries_are_ignored() {
        let mut k = known("h", 22, "ssh-ed25519", "SHA256:a");
        k.kind = TrustKind::RdpCert;
        assert_eq!(check(&[k], "h", 22, "ssh-ed25519", "SHA256:b"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }
}
