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
