//! Algorithm lists. Modern only by default; "legacy" adds what old switches/routers need.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
use russh::{cipher, kex, mac, Preferred};

/// Pseudo-algorithms that must always be offered: extension negotiation
/// (server-sig-algs) and OpenSSH strict key exchange (Terrapin mitigation).
const KEX_EXTENSIONS: &[kex::Name] = &[kex::EXTENSION_SUPPORT_AS_CLIENT, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT];

const MODERN_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G16_SHA512,
    kex::DH_G14_SHA256,
];
const LEGACY_KEX: &[kex::Name] = &[kex::DH_G14_SHA1, kex::DH_G1_SHA1];

const MODERN_CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];
const LEGACY_CIPHERS: &[cipher::Name] =
    &[cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC, cipher::TRIPLE_DES_CBC];

const MODERN_MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM, mac::HMAC_SHA512, mac::HMAC_SHA256];
const LEGACY_MACS: &[mac::Name] = &[mac::HMAC_SHA1];

fn host_key_algorithms(legacy: bool) -> Vec<Algorithm> {
    let mut v = vec![
        Algorithm::Ed25519,
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
        Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
        Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
    ];
    if legacy {
        v.push(Algorithm::Rsa { hash: None }); // ssh-rsa (SHA-1)
    }
    v
}

fn list<T: Clone>(modern: &[T], legacy: &[T], with_legacy: bool) -> Vec<T> {
    let mut v = modern.to_vec();
    if with_legacy {
        v.extend_from_slice(legacy);
    }
    v
}

/// Name a stored host key is filed under (`ssh-rsa` for every RSA signature variant).
fn key_type(a: &Algorithm) -> String {
    match a {
        Algorithm::Rsa { .. } => "ssh-rsa".to_string(),
        other => other.as_str().to_string(),
    }
}

/// Host-key algorithms with the types already known for this host moved to the front.
fn prioritized_host_keys(legacy: bool, known_types: &[String]) -> Vec<Algorithm> {
    let (mut first, rest): (Vec<Algorithm>, Vec<Algorithm>) =
        host_key_algorithms(legacy).into_iter().partition(|a| known_types.contains(&key_type(a)));
    first.extend(rest);
    first
}

pub fn preferred(legacy: bool, known_types: &[String]) -> Preferred {
    let mut kex = list(MODERN_KEX, LEGACY_KEX, legacy);
    kex.extend_from_slice(KEX_EXTENSIONS);
    Preferred {
        kex: Cow::Owned(kex),
        key: Cow::Owned(prioritized_host_keys(legacy, known_types)),
        cipher: Cow::Owned(list(MODERN_CIPHERS, LEGACY_CIPHERS, legacy)),
        mac: Cow::Owned(list(MODERN_MACS, LEGACY_MACS, legacy)),
        ..Preferred::DEFAULT
    }
}

pub fn client_config(legacy: bool, known_types: &[String]) -> Arc<russh::client::Config> {
    Arc::new(russh::client::Config {
        preferred: preferred(legacy, known_types),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        inactivity_timeout: None,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_list_has_no_sha1_or_cbc() {
        let p = preferred(false, &[]);
        let names: Vec<String> = p.kex.iter().map(|k| k.as_ref().to_string()).collect();
        assert!(!names.iter().any(|n| n.contains("sha1")), "{names:?}");
        assert!(names.contains(&"kex-strict-c-v00@openssh.com".to_string()));
        assert!(!p.cipher.iter().any(|c| c.as_ref().contains("cbc")));
        assert!(!p.mac.iter().any(|m| m.as_ref() == "hmac-sha1"));
        assert!(!p.key.contains(&Algorithm::Rsa { hash: None }));
    }

    #[test]
    fn legacy_list_adds_old_algorithms() {
        let p = preferred(true, &[]);
        assert!(p.kex.iter().any(|k| k.as_ref() == "diffie-hellman-group14-sha1"));
        assert!(p.cipher.iter().any(|c| c.as_ref() == "3des-cbc"));
        assert!(p.key.contains(&Algorithm::Rsa { hash: None }));
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    #[test]
    fn known_key_types_come_first() {
        let p = preferred(false, &["ecdsa-sha2-nistp256".to_string()]);
        assert_eq!(p.key[0], Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 });
        let p = preferred(false, &["ssh-rsa".to_string()]);
        assert_eq!(p.key[0], Algorithm::Rsa { hash: Some(HashAlg::Sha512) });
        assert_eq!(p.key[1], Algorithm::Rsa { hash: Some(HashAlg::Sha256) });
        assert_eq!(preferred(false, &[]).key[0], Algorithm::Ed25519);
    }
}
