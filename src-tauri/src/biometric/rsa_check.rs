//! Windows Hello signs with RSA-2048 and SHA-256. The wrapping key is derived from the
//! signature, so the same challenge must always give the same signature: PKCS#1 v1.5 does
//! (deterministic padding), PSS does not (random salt). Enrolment checks the first
//! signature against the credential's public key as PKCS#1 v1.5 and refuses otherwise, so a
//! Windows that signs differently fails at once instead of at the next unlock.

use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256};

/// Is `signature` the RSASSA-PKCS1-v1_5 SHA-256 signature of `message` under the public key
/// `spki_der` (X.509 SubjectPublicKeyInfo, DER)?
pub fn is_pkcs1v15_sha256(spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = PublicKey::from_public_key_der(spki_der) else { return false };
    let hashed = Sha256::digest(message);
    key.verify(Pkcs1v15Sign::new::<Sha256>(), &hashed, signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // An RSA-2048 key made with OpenSSL; signatures of `challenge.bin`
    // (`openssl dgst -sha256 -sign`, and with `-sigopt rsa_padding_mode:pss`).
    const SPKI: &[u8] = include_bytes!("testdata/hello_spki.der");
    const CHALLENGE: &[u8] = include_bytes!("testdata/challenge.bin");
    const PKCS1: &[u8] = include_bytes!("testdata/sig_pkcs1.bin");
    const PSS: &[u8] = include_bytes!("testdata/sig_pss.bin");

    #[test]
    fn pkcs1v15_is_accepted() {
        assert!(is_pkcs1v15_sha256(SPKI, CHALLENGE, PKCS1));
    }

    #[test]
    fn pss_another_message_and_garbage_are_refused() {
        assert!(!is_pkcs1v15_sha256(SPKI, CHALLENGE, PSS));
        assert!(!is_pkcs1v15_sha256(SPKI, b"another challenge", PKCS1));
        assert!(!is_pkcs1v15_sha256(b"not a key", CHALLENGE, PKCS1));
        assert!(!is_pkcs1v15_sha256(SPKI, CHALLENGE, &PKCS1[1..]));
    }
}
