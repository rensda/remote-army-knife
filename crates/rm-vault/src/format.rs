//! On-disk format of a `.rmvault` file (all integers little-endian):
//!
//! ```text
//! off  len  field
//! 0    8    magic          b"RMVAULT\0"
//! 8    2    version        = 1
//! 10   1    kdf_id         = 1 (Argon2id v1.3)
//! 11   4    m_cost_kib
//! 15   4    t_cost
//! 19   4    p_cost
//! 23   32   salt
//! 55   24   wrap_nonce
//! 79   48   wrapped_dek    XChaCha20-Poly1305(KEK, wrap_nonce, DEK, aad = bytes[0..55])
//! 127  8    revision
//! 135  24   payload_nonce
//! 159  ..   ciphertext     XChaCha20-Poly1305(DEK, payload_nonce, P, aad = bytes[0..159])
//! P = u32 len(m) || m = msgpack(VaultData) || zero padding to a multiple of 4096 bytes
//! ```
//!
//! The whole header is authenticated: it is the AAD of the payload.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::kdf::derive_kek;
use crate::{KdfParams, VaultData, VaultError};

pub(crate) const MAGIC: &[u8; 8] = b"RMVAULT\0";
pub(crate) const FORMAT_VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
const PREFIX_LEN: usize = 55;
const REVISION_OFFSET: usize = 127;
pub(crate) const PAYLOAD_OFFSET: usize = 159;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const PAD_BLOCK: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub version: u16,
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub revision: u64,
    pub wrap_nonce: [u8; 24],
    pub wrapped_dek: [u8; 48],
}

impl Header {
    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut b = [0u8; PREFIX_LEN];
        b[0..8].copy_from_slice(MAGIC);
        b[8..10].copy_from_slice(&self.version.to_le_bytes());
        b[10] = KDF_ARGON2ID;
        b[11..15].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        b[15..19].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        b[19..23].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        b[23..55].copy_from_slice(&self.salt);
        b
    }

    /// Parse and validate the header without any key derivation.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Header, VaultError> {
        if bytes.len() < PAYLOAD_OFFSET + TAG_LEN {
            return Err(VaultError::Corrupt);
        }
        if &bytes[0..8] != MAGIC {
            return Err(VaultError::Corrupt);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version > FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if version != FORMAT_VERSION {
            return Err(VaultError::Corrupt);
        }
        if bytes[10] != KDF_ARGON2ID {
            return Err(VaultError::UnsupportedKdfParams);
        }
        let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
        let kdf = KdfParams { m_cost_kib: u32_at(11), t_cost: u32_at(15), p_cost: u32_at(19) };
        kdf.validate()?;
        Ok(Header {
            version,
            kdf,
            salt: bytes[23..55].try_into().unwrap(),
            wrap_nonce: bytes[55..79].try_into().unwrap(),
            wrapped_dek: bytes[79..127].try_into().unwrap(),
            revision: u64::from_le_bytes(bytes[127..135].try_into().unwrap()),
        })
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system RNG unavailable");
    b
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key).into())
}

/// New header with fresh random salt, DEK and wrap nonce; revision 0.
pub(crate) fn new_header(
    password: &str,
    kdf: KdfParams,
) -> Result<(Header, Zeroizing<[u8; 32]>), VaultError> {
    let dek = Zeroizing::new(random::<32>());
    let mut header = Header {
        version: FORMAT_VERSION,
        kdf,
        salt: random(),
        revision: 0,
        wrap_nonce: random(),
        wrapped_dek: [0u8; 48],
    };
    let kek = derive_kek(password, &header.salt, &kdf)?;
    let wrapped = cipher(&kek)
        .encrypt(
            &XNonce::from(header.wrap_nonce),
            Payload { msg: dek.as_ref(), aad: &header.prefix() },
        )
        .map_err(|_| VaultError::Corrupt)?;
    header.wrapped_dek.copy_from_slice(&wrapped);
    Ok((header, dek))
}

/// The first `PAYLOAD_OFFSET` bytes of a file: header fields and the payload nonce.
pub(crate) fn header_bytes(header: &Header, payload_nonce: &[u8; 24]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD_OFFSET + PAD_BLOCK + TAG_LEN);
    out.extend_from_slice(&header.prefix());
    out.extend_from_slice(&header.wrap_nonce);
    out.extend_from_slice(&header.wrapped_dek);
    out.extend_from_slice(&header.revision.to_le_bytes());
    out.extend_from_slice(payload_nonce);
    debug_assert_eq!(out.len(), PAYLOAD_OFFSET);
    out
}

/// Counts bytes written, keeps none.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialise, pad and encrypt `data`. Every call uses a fresh payload nonce.
pub(crate) fn encode(
    header: &Header,
    dek: &[u8; 32],
    data: &VaultData,
) -> Result<Vec<u8>, VaultError> {
    let mut out = header_bytes(header, &random::<24>());

    // Measure first, then serialise into a buffer of exactly that size: growing a Vec
    // would leave earlier, unwiped copies of the plaintext on the heap.
    let mut counter = ByteCounter(0);
    rmp_serde::encode::write_named(&mut counter, data).map_err(|_| VaultError::Serialization)?;
    let mut msg = Zeroizing::new(Vec::with_capacity(counter.0));
    rmp_serde::encode::write_named(&mut *msg, data).map_err(|_| VaultError::Serialization)?;
    debug_assert_eq!(msg.len(), counter.0);
    let len = u32::try_from(msg.len()).map_err(|_| VaultError::Serialization)?;
    let padded_len = (4 + msg.len()).div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
    plain.extend_from_slice(&len.to_le_bytes());
    plain.extend_from_slice(&msg);
    plain.resize(padded_len, 0);

    let nonce: [u8; 24] = out[REVISION_OFFSET + 8..PAYLOAD_OFFSET].try_into().unwrap();
    let ct = cipher(dek)
        .encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &out[..PAYLOAD_OFFSET] })
        .map_err(|_| VaultError::Corrupt)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a vault file with the master password.
pub(crate) fn decode(
    bytes: &[u8],
    password: &str,
) -> Result<(Header, Zeroizing<[u8; 32]>, VaultData), VaultError> {
    let header = Header::parse(bytes)?;
    let kek = derive_kek(password, &header.salt, &header.kdf)?;
    let dek_vec = Zeroizing::new(
        cipher(&kek)
            .decrypt(
                &XNonce::from(header.wrap_nonce),
                Payload { msg: &header.wrapped_dek, aad: &bytes[..PREFIX_LEN] },
            )
            .map_err(|_| VaultError::WrongPasswordOrCorrupt)?,
    );
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    let (header, data) = decode_with_dek(bytes, &dek)?;
    Ok((header, dek, data))
}

/// Open a vault file with an already known DEK (re-reading after a save).
pub(crate) fn decode_with_dek(
    bytes: &[u8],
    dek: &[u8; 32],
) -> Result<(Header, VaultData), VaultError> {
    let header = Header::parse(bytes)?;
    let nonce: [u8; 24] = bytes[REVISION_OFFSET + 8..PAYLOAD_OFFSET].try_into().unwrap();
    let plain = Zeroizing::new(
        cipher(dek)
            .decrypt(
                &XNonce::from(nonce),
                Payload { msg: &bytes[PAYLOAD_OFFSET..], aad: &bytes[..PAYLOAD_OFFSET] },
            )
            .map_err(|_| VaultError::Corrupt)?,
    );
    if plain.len() < 4 {
        return Err(VaultError::Corrupt);
    }
    let len = u32::from_le_bytes(plain[0..4].try_into().unwrap()) as usize;
    if len > plain.len() - 4 {
        return Err(VaultError::Corrupt);
    }
    let data: VaultData =
        rmp_serde::from_slice(&plain[4..4 + len]).map_err(|_| VaultError::Serialization)?;
    Ok((header, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use crate::Secret;
    use std::time::{Duration, Instant};

    fn fast() -> KdfParams {
        KdfParams::MIN
    }

    fn session(host: &str, pw: &str) -> Session {
        Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "s".into(),
            protocol: Protocol::Ssh,
            host: host.into(),
            port: 22,
            username: None,
            auth: Auth::Password { password: Secret::new(pw.into()) },
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 0,
        }
    }

    fn data_with(n: usize) -> VaultData {
        let mut d = VaultData::default();
        for i in 0..n {
            d.sessions.push(session(&format!("host{i}.example"), "pw"));
        }
        d
    }

    fn sealed(password: &str, data: &VaultData) -> Vec<u8> {
        let (header, dek) = new_header(password, fast()).unwrap();
        encode(&header, &dek, data).unwrap()
    }

    #[test]
    fn roundtrip() {
        let d = data_with(2);
        let b = sealed("pw", &d);
        let (_, _, back) = decode(&b, "pw").unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn roundtrip_with_dek() {
        let d = data_with(1);
        let (header, dek) = new_header("pw", fast()).unwrap();
        let b = encode(&header, &dek, &d).unwrap();
        let (h2, back) = decode_with_dek(&b, &dek).unwrap();
        assert_eq!(back, d);
        assert_eq!(h2.salt, header.salt);
    }

    #[test]
    fn wrong_password_rejected() {
        let b = sealed("pw", &data_with(1));
        assert!(matches!(decode(&b, "falsch"), Err(VaultError::WrongPasswordOrCorrupt)));
    }

    #[test]
    fn empty_password_rejected() {
        assert!(matches!(new_header("", fast()), Err(VaultError::EmptyPassword)));
    }

    #[test]
    fn tamper_any_region_rejected() {
        let b = sealed("pw", &data_with(1));
        let mid = PAYLOAD_OFFSET + (b.len() - PAYLOAD_OFFSET) / 2;
        for off in [0, 9, 10, 12, 30, 60, 100, 130, 140, mid, b.len() - 1] {
            let mut t = b.clone();
            t[off] ^= 0x01;
            assert!(decode(&t, "pw").is_err(), "offset {off} accepted");
        }
    }

    #[test]
    fn truncated_rejected() {
        let b = sealed("pw", &data_with(1));
        for n in [0, 8, 100, 158, 159, b.len() - 1] {
            assert!(decode(&b[..n], "pw").is_err(), "len {n} accepted");
        }
    }

    #[test]
    fn future_version_rejected() {
        let mut b = sealed("pw", &data_with(1));
        b[8] = 2;
        assert!(matches!(decode(&b, "pw"), Err(VaultError::UnsupportedVersion(2))));
    }

    #[test]
    fn kdf_params_out_of_range_rejected_before_derivation() {
        let mut b = sealed("pw", &data_with(1));
        b[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = Instant::now();
        assert!(matches!(decode(&b, "pw"), Err(VaultError::UnsupportedKdfParams)));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn padding_hides_entry_count() {
        let a = sealed("pw", &data_with(1));
        let b = sealed("pw", &data_with(5));
        assert_eq!(a.len(), b.len());
        assert_eq!((a.len() - PAYLOAD_OFFSET - TAG_LEN) % PAD_BLOCK, 0);
    }

    #[test]
    fn each_encode_uses_fresh_nonce() {
        let d = data_with(1);
        let (header, dek) = new_header("pw", fast()).unwrap();
        let a = encode(&header, &dek, &d).unwrap();
        let b = encode(&header, &dek, &d).unwrap();
        assert_ne!(a[135..159], b[135..159]);
        assert_ne!(a[PAYLOAD_OFFSET..], b[PAYLOAD_OFFSET..]);
    }

    #[test]
    fn no_plaintext_in_output() {
        let mut d = VaultData::default();
        d.sessions.push(session("geheim.example", "Sup3rGeheim!"));
        let b = sealed("pw", &d);
        for needle in [&b"geheim.example"[..], &b"Sup3rGeheim!"[..]] {
            assert!(!b.windows(needle.len()).any(|w| w == needle));
        }
    }

    #[test]
    fn nfc_and_nfd_passwords_are_equivalent() {
        let b = sealed("M\u{fc}ller", &data_with(1));
        assert!(decode(&b, "Mu\u{308}ller").is_ok());
    }
}
