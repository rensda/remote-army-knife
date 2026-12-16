//! Apple Remote Desktop sign-in (RFB security type 30), as used by macOS Screen Sharing:
//! Diffie-Hellman with the server's prime, key = MD5(shared secret), and the user name and
//! password (64 bytes each, NUL-terminated, rest random) encrypted with AES-128-ECB.
//! Weak by design (MD5, ECB, no server authentication); the stream is not encrypted either.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use md5::{Digest, Md5};
use num_bigint::BigUint;
use rand_core::RngCore;
use zeroize::Zeroizing;

use super::proto::ProtoError;

/// Size of one credential field in the plaintext.
const FIELD: usize = 64;
/// Largest Diffie-Hellman key (bytes) accepted from a server; macOS uses 128.
pub const MAX_KEY: usize = 1024;

/// The server's first message of the Apple sign-in: its Diffie-Hellman parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArdParams {
    /// Big-endian, as sent (2 bytes).
    pub generator: [u8; 2],
    /// Big-endian, `key_len` bytes.
    pub prime: Vec<u8>,
    /// Big-endian, `key_len` bytes.
    pub server_pub: Vec<u8>,
}

/// Incremental parser of the server's parameters (`Ok(None)` = not enough bytes yet):
/// generator (u16), key length (u16), prime and public key of key length bytes each. A key
/// length of 0 or above [`MAX_KEY`] fails as soon as the first four bytes are there.
pub fn parse_params(b: &[u8]) -> Result<Option<(ArdParams, usize)>, ProtoError> {
    let Some(head) = b.get(..4) else { return Ok(None) };
    let key_len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if key_len == 0 {
        return Err(ProtoError::Unsupported("ard key length"));
    }
    if key_len > MAX_KEY {
        return Err(ProtoError::TooLarge("ard key"));
    }
    let used = 4 + 2 * key_len;
    let Some(keys) = b.get(4..used) else { return Ok(None) };
    let (prime, server_pub) = keys.split_at(key_len);
    let params = ArdParams { generator: [head[0], head[1]], prime: prime.to_vec(), server_pub: server_pub.to_vec() };
    Ok(Some((params, used)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArdError {
    /// User name or password has 64 bytes or more in UTF-8: no room for the NUL terminator.
    TooLong,
    /// The server's DH parameters are unusable (lengths, zero prime or generator).
    BadParameters,
}

/// The operating system's random numbers.
pub struct SysRng;

impl RngCore for SysRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("operating system RNG unavailable");
    }
}

/// Big-endian `n`, left-padded with zeros to `len` bytes.
fn padded(n: &BigUint, len: usize) -> Zeroizing<Vec<u8>> {
    let b = Zeroizing::new(n.to_bytes_be());
    let mut out = Zeroizing::new(vec![0u8; len]);
    out[len - b.len()..].copy_from_slice(&b);
    out
}

fn put_field(dst: &mut [u8], s: &str) -> Result<(), ArdError> {
    let b = s.as_bytes();
    if b.len() >= FIELD {
        return Err(ArdError::TooLong);
    }
    dst[..b.len()].copy_from_slice(b);
    dst[b.len()] = 0;
    Ok(())
}

/// The client's answer to the server's DH parameters: (128 bytes ciphertext, client public
/// key of `prime.len()` bytes). `generator`, `prime` and `server_pub` are as sent by the
/// server (big-endian); `prime` and `server_pub` have the same length (`key_len`).
pub fn ard_response(
    generator: &[u8],
    prime: &[u8],
    server_pub: &[u8],
    user: &str,
    password: &str,
    rng: &mut impl RngCore,
) -> Result<(Vec<u8>, Vec<u8>), ArdError> {
    let key_len = prime.len();
    if key_len == 0 || server_pub.len() != key_len || generator.is_empty() || generator.len() > key_len {
        return Err(ArdError::BadParameters);
    }
    let p = BigUint::from_bytes_be(prime);
    let g = BigUint::from_bytes_be(generator);
    let server = BigUint::from_bytes_be(server_pub);
    let one = BigUint::from(1u8);
    if p <= one || g == BigUint::from(0u8) {
        return Err(ArdError::BadParameters);
    }

    // Plaintext first, so a too long field fails before anything else happens.
    let mut plain = Zeroizing::new([0u8; 2 * FIELD]);
    rng.fill_bytes(&mut plain[..]);
    put_field(&mut plain[..FIELD], user)?;
    put_field(&mut plain[FIELD..], password)?;

    let mut priv_bytes = Zeroizing::new(vec![0u8; key_len]);
    rng.fill_bytes(&mut priv_bytes);
    let private = BigUint::from_bytes_be(&priv_bytes);
    let client_pub = padded(&g.modpow(&private, &p), key_len);
    let shared = padded(&server.modpow(&private, &p), key_len);

    let key: Zeroizing<[u8; 16]> = Zeroizing::new(Md5::digest(&shared[..]).into());
    let aes = Aes128::new_from_slice(&key[..]).expect("16-byte key");
    for block in plain.as_chunks_mut::<16>().0.iter_mut() {
        aes.encrypt_block(block.into());
    }
    Ok((plain.to_vec(), client_pub.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockCipherDecrypt;

    /// Deterministic RNG (xorshift64*), for tests only.
    struct Seeded(u64);

    impl RngCore for Seeded {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest {
                *b = (self.next_u64() >> 32) as u8;
            }
        }
    }

    /// 2^127 - 1 (a Mersenne prime), 16 bytes.
    fn prime() -> Vec<u8> {
        let mut p = vec![0xFF; 16];
        p[0] = 0x7F;
        p
    }

    fn decrypt(shared: &BigUint, p_len: usize, cipher: &[u8]) -> Vec<u8> {
        let key = Md5::digest(&padded(shared, p_len)[..]);
        let aes = Aes128::new_from_slice(&key[..]).unwrap();
        let mut out = cipher.to_vec();
        for block in out.as_chunks_mut::<16>().0.iter_mut() {
            aes.decrypt_block(block.into());
        }
        out
    }

    fn field(plain: &[u8]) -> &str {
        let end = plain.iter().position(|b| *b == 0).unwrap();
        std::str::from_utf8(&plain[..end]).unwrap()
    }

    /// Plays the server: own private key, shared secret from the client's public key.
    fn server_side(p: &[u8], g: u8, server_priv: u64) -> (Vec<u8>, BigUint) {
        let pn = BigUint::from_bytes_be(p);
        let sp = BigUint::from(server_priv);
        (padded(&BigUint::from(g).modpow(&sp, &pn), p.len()).to_vec(), sp)
    }

    #[test]
    fn ard_roundtrip_server_decrypts_credentials() {
        let p = prime();
        let (server_pub, sp) = server_side(&p, 2, 0x1234_5678_9abc);
        let (cipher, client_pub) =
            ard_response(&[2], &p, &server_pub, "rene", "Geheim-ä1", &mut Seeded(7)).unwrap();
        assert_eq!(cipher.len(), 128);
        assert_eq!(client_pub.len(), 16);
        let shared = BigUint::from_bytes_be(&client_pub).modpow(&sp, &BigUint::from_bytes_be(&p));
        let plain = decrypt(&shared, 16, &cipher);
        assert_eq!(field(&plain[..64]), "rene");
        assert_eq!(field(&plain[64..]), "Geheim-ä1");
        // The rest is random, not zero.
        assert!(plain[5..64].iter().any(|b| *b != 0));
    }

    #[test]
    fn ard_rejects_too_long_user() {
        let p = prime();
        let (server_pub, _) = server_side(&p, 2, 99);
        let user = "u".repeat(64);
        assert_eq!(ard_response(&[2], &p, &server_pub, &user, "x", &mut Seeded(1)), Err(ArdError::TooLong));
        // The same for the password; 63 bytes still fit.
        assert_eq!(ard_response(&[2], &p, &server_pub, "u", &user, &mut Seeded(1)), Err(ArdError::TooLong));
        assert!(ard_response(&[2], &p, &server_pub, &"u".repeat(63), &"p".repeat(63), &mut Seeded(1)).is_ok());
        // Multi-byte characters count in bytes: 32 x "ä" = 64 bytes.
        assert_eq!(ard_response(&[2], &p, &server_pub, &"ä".repeat(32), "x", &mut Seeded(1)), Err(ArdError::TooLong));
    }

    #[test]
    fn params_parse_incrementally() {
        let p = prime();
        let msg = [&[0, 2, 0, 16][..], &p, &[0x11; 16], b"rest"].concat();
        for n in 0..36 {
            assert_eq!(parse_params(&msg[..n]), Ok(None), "{n} bytes");
        }
        let (params, used) = parse_params(&msg).unwrap().unwrap();
        assert_eq!(used, 36);
        assert_eq!(params, ArdParams { generator: [0, 2], prime: p, server_pub: vec![0x11; 16] });
        assert_eq!(parse_params(&[0, 2, 0, 0]), Err(ProtoError::Unsupported("ard key length")));
        assert_eq!(parse_params(&[0, 2, 0x04, 0x01]), Err(ProtoError::TooLarge("ard key")));
        assert!(matches!(parse_params(&[0, 2, 0x04, 0x00]), Ok(None)), "1024 bytes is the limit");
    }

    #[test]
    fn ard_rejects_unusable_parameters() {
        let p = prime();
        assert_eq!(ard_response(&[2], &p, &p[..8], "a", "b", &mut Seeded(1)), Err(ArdError::BadParameters));
        assert_eq!(ard_response(&[2], &[], &[], "a", "b", &mut Seeded(1)), Err(ArdError::BadParameters));
        assert_eq!(ard_response(&[0], &p, &p, "a", "b", &mut Seeded(1)), Err(ArdError::BadParameters));
    }

    #[test]
    fn ard_pads_shared_secret_to_key_len() {
        let p = prime();
        let pn = BigUint::from_bytes_be(&p);
        // Find a seed whose shared secret has a leading zero byte (about 1 in 256).
        for seed in 1..20_000u64 {
            let (server_pub, sp) = server_side(&p, 2, 0xdead_beef);
            let (cipher, client_pub) = ard_response(&[2], &p, &server_pub, "a", "b", &mut Seeded(seed)).unwrap();
            let shared = BigUint::from_bytes_be(&client_pub).modpow(&sp, &pn);
            if shared.to_bytes_be().len() == 16 {
                continue;
            }
            let plain = decrypt(&shared, 16, &cipher);
            assert_eq!((field(&plain[..64]), field(&plain[64..])), ("a", "b"), "MD5 over all 16 bytes");
            // MD5 over the unpadded bytes would not decrypt.
            let key = Md5::digest(shared.to_bytes_be());
            let aes = Aes128::new_from_slice(&key[..]).unwrap();
            let mut wrong = cipher.clone();
            aes.decrypt_block((&mut wrong[..16]).try_into().unwrap());
            assert_ne!(field_lossy(&wrong[..16]), "a");
            return;
        }
        panic!("no seed with a leading zero");
    }

    fn field_lossy(b: &[u8]) -> String {
        let end = b.iter().position(|x| *x == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }
}
