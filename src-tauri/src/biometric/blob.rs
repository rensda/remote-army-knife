//! The wrapped unlock key on disk: `<data dir>/biometric/<id>.bin` (all integers
//! little-endian):
//!
//! ```text
//! off     len  field
//! 0       8    magic        b"RAKBIO1\0"
//! 8       1    method       1 = Windows Hello, 2 = Touch ID
//! 9       16   id           the enrolment's id (names the platform credential)
//! 25      32   key          rm_vault::key_fingerprint of the vault key
//! 57      2    n            length of `data`, at most MAX_DATA
//! 59      n    data         the provider's own (Windows: the challenge it signs)
//! 59+n    24   nonce
//! 83+n    48   wrapped      XChaCha20-Poly1305(W, nonce, unlock key, aad = bytes[0..59+n])
//! ```
//!
//! W = HKDF-SHA256(salt = [`HKDF_SALT`], ikm = the platform secret, info = id ‖ key ‖ method).
//! Every header field is authenticated: a blob moved to another enrolment, another vault
//! key or another method does not open.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rm_vault::UnlockKey;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::Method;

const MAGIC: &[u8; 8] = b"RAKBIO1\0";
/// Domain separation of the wrapping key.
pub const HKDF_SALT: &[u8] = b"RAK biometric unlock v1";
/// Upper bound for the provider's data: a crafted file must not make us allocate much.
pub const MAX_DATA: usize = 512;
const HEADER: usize = 59;
const WRAPPED: usize = 48;

/// A parsed blob; [`Blob::open`] needs the platform secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub method: Method,
    pub id: [u8; 16],
    pub key: [u8; 32],
    pub data: Vec<u8>,
    nonce: [u8; 24],
    wrapped: [u8; WRAPPED],
}

/// The blob is not one, or does not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid;

/// The wrapping key for one blob header.
pub fn wrapping_key(secret: &[u8], method: Method, id: &[u8; 16], key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), secret);
    let mut info = Vec::with_capacity(16 + 32 + 1);
    info.extend_from_slice(id);
    info.extend_from_slice(key);
    info.push(method.tag());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut()).expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn header(method: Method, id: &[u8; 16], key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER + data.len() + 24 + WRAPPED);
    h.extend_from_slice(MAGIC);
    h.push(method.tag());
    h.extend_from_slice(id);
    h.extend_from_slice(key);
    h.extend_from_slice(&(data.len() as u16).to_le_bytes());
    h.extend_from_slice(data);
    h
}

/// Wrap `unlock` for enrolment `id` of the vault key `key`, under the platform `secret`.
pub fn seal(method: Method, id: &[u8; 16], key: &[u8; 32], data: &[u8], secret: &[u8], unlock: &UnlockKey) -> Vec<u8> {
    assert!(data.len() <= MAX_DATA, "provider data too long");
    let mut out = header(method, id, key, data);
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).expect("operating system RNG unavailable");
    let w = wrapping_key(secret, method, id, key);
    let ct = XChaCha20Poly1305::new(&(*w).into())
        .encrypt(&XNonce::from(nonce), Payload { msg: unlock.expose(), aad: &out })
        .expect("XChaCha20-Poly1305 encryption of 32 bytes");
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

impl Blob {
    /// Read the header; nothing is decrypted.
    pub fn parse(bytes: &[u8]) -> Result<Blob, Invalid> {
        if bytes.len() < HEADER || &bytes[..8] != MAGIC {
            return Err(Invalid);
        }
        let method = Method::from_tag(bytes[8]).ok_or(Invalid)?;
        let n = usize::from(u16::from_le_bytes([bytes[57], bytes[58]]));
        if n > MAX_DATA || bytes.len() != HEADER + n + 24 + WRAPPED {
            return Err(Invalid);
        }
        let rest = &bytes[HEADER + n..];
        Ok(Blob {
            method,
            id: bytes[9..25].try_into().map_err(|_| Invalid)?,
            key: bytes[25..57].try_into().map_err(|_| Invalid)?,
            data: bytes[HEADER..HEADER + n].to_vec(),
            nonce: rest[..24].try_into().map_err(|_| Invalid)?,
            wrapped: rest[24..].try_into().map_err(|_| Invalid)?,
        })
    }

    /// The unlock key, with the platform `secret` handed out at unlock.
    pub fn open(&self, secret: &[u8]) -> Result<UnlockKey, Invalid> {
        let aad = header(self.method, &self.id, &self.key, &self.data);
        let w = wrapping_key(secret, self.method, &self.id, &self.key);
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(&(*w).into())
                .decrypt(&XNonce::from(self.nonce), Payload { msg: &self.wrapped, aad: &aad })
                .map_err(|_| Invalid)?,
        );
        let mut k = Zeroizing::new([0u8; 32]);
        if plain.len() != 32 {
            return Err(Invalid);
        }
        k.copy_from_slice(&plain);
        Ok(UnlockKey::from_bytes(k))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unlock() -> UnlockKey {
        UnlockKey::from_bytes(Zeroizing::new([0x5au8; 32]))
    }

    #[test]
    fn round_trip() {
        let b = seal(Method::WindowsHello, &[1; 16], &[2; 32], b"challenge", b"signature", &unlock());
        let p = Blob::parse(&b).unwrap();
        assert_eq!((p.method, p.id, p.key, p.data.as_slice()), (Method::WindowsHello, [1; 16], [2; 32], &b"challenge"[..]));
        assert_eq!(p.open(b"signature").unwrap().expose(), unlock().expose());
    }

    #[test]
    fn a_wrong_secret_does_not_open() {
        let b = seal(Method::TouchId, &[1; 16], &[2; 32], b"", b"secret", &unlock());
        assert_eq!(Blob::parse(&b).unwrap().open(b"secreT").unwrap_err(), Invalid);
    }

    #[test]
    fn every_byte_is_authenticated() {
        let b = seal(Method::WindowsHello, &[1; 16], &[2; 32], b"challenge", b"signature", &unlock());
        for i in 0..b.len() {
            let mut t = b.clone();
            t[i] ^= 0x01;
            let opened = Blob::parse(&t).and_then(|p| p.open(b"signature"));
            assert!(opened.is_err(), "byte {i} flipped and still opened");
        }
    }

    #[test]
    fn short_long_and_foreign_files_are_invalid() {
        let b = seal(Method::WindowsHello, &[1; 16], &[2; 32], b"c", b"s", &unlock());
        assert_eq!(Blob::parse(&b[..b.len() - 1]), Err(Invalid));
        let mut longer = b.clone();
        longer.push(0);
        assert_eq!(Blob::parse(&longer), Err(Invalid));
        assert_eq!(Blob::parse(b"RMVAULT\0"), Err(Invalid));
        let mut huge = b[..HEADER].to_vec();
        huge[57..59].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(Blob::parse(&huge), Err(Invalid));
    }

    #[test]
    fn the_wrapping_key_depends_on_every_header_field() {
        let base = wrapping_key(b"s", Method::WindowsHello, &[1; 16], &[2; 32]);
        assert_ne!(*base, *wrapping_key(b"t", Method::WindowsHello, &[1; 16], &[2; 32]));
        assert_ne!(*base, *wrapping_key(b"s", Method::TouchId, &[1; 16], &[2; 32]));
        assert_ne!(*base, *wrapping_key(b"s", Method::WindowsHello, &[3; 16], &[2; 32]));
        assert_ne!(*base, *wrapping_key(b"s", Method::WindowsHello, &[1; 16], &[4; 32]));
    }
}
