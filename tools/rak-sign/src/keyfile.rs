//! Encrypted signing-key file: Argon2id + XChaCha20-Poly1305, AAD = key name.
//!
//! The file is JSON: `format`, `name`, `public` (Base64), `kdf`, `salt` (16 bytes),
//! `nonce` (24 bytes) and `secret` (ciphertext of the 32-byte Ed25519 seed plus the
//! 16-byte tag, all Base64). The AAD is the bytes of `name`, so a key file cannot be
//! passed off as the other key (release vs. reserve) by editing the name.

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

pub const FORMAT: u32 = 1;
pub const KEY_NAMES: [&str; 2] = ["release", "reserve"];
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Kdf {
    /// The cost every real key is created with. The CLI never exposes anything else.
    pub const DEFAULT: Kdf = Kdf {
        m_kib: 65536,
        t: 3,
        p: 1,
    };

    /// Bounds for a file we are asked to open, so a hostile file cannot make us
    /// allocate gigabytes or loop for hours.
    fn validate(&self) -> Result<()> {
        if !(8..=1_048_576).contains(&self.m_kib)
            || !(1..=16).contains(&self.t)
            || !(1..=16).contains(&self.p)
            || self.m_kib < 8 * self.p
        {
            bail!("key file has unsupported KDF parameters");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KeyFile {
    pub format: u32,
    pub name: String,
    pub public: String,
    pub kdf: Kdf,
    pub salt: String,
    pub nonce: String,
    pub secret: String,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| anyhow!("operating system RNG unavailable: {e}"))?;
    Ok(b)
}

fn derive(password: &str, salt: &[u8], kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    kdf.validate()?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
        .map_err(|e| anyhow!("bad KDF parameters: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(out)
}

fn decode<const N: usize>(field: &str, text: &str) -> Result<[u8; N]> {
    let v = B64
        .decode(text)
        .with_context(|| format!("key file field `{field}` is not Base64"))?;
    v.try_into()
        .map_err(|_| anyhow!("key file field `{field}` has the wrong length"))
}

impl KeyFile {
    pub fn create(name: &str, password: &str, kdf: Kdf) -> Result<KeyFile> {
        let seed = Zeroizing::new(random::<32>()?);
        Self::create_from_seed(name, password, kdf, &seed)
    }

    /// Encrypt the given seed. Only `create` (random seed) and the test-key generator
    /// below call this; there is no way to pass a seed from the command line.
    fn create_from_seed(name: &str, password: &str, kdf: Kdf, seed: &[u8; 32]) -> Result<KeyFile> {
        if !KEY_NAMES.contains(&name) {
            bail!("key name must be `release` or `reserve`");
        }
        let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let salt = random::<16>()?;
        let nonce = random::<24>()?;
        let key = derive(password, &salt, &kdf)?;
        let secret = XChaCha20Poly1305::new(&(*key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: seed.as_ref(),
                    aad: name.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(KeyFile {
            format: FORMAT,
            name: name.to_string(),
            public: B64.encode(public),
            kdf,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce),
            secret: B64.encode(secret),
        })
    }

    pub fn load(path: &Path) -> Result<KeyFile> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read key file {}", path.display()))?;
        let kf: KeyFile = serde_json::from_str(&text).context("key file is not valid JSON")?;
        if kf.format != FORMAT {
            bail!("unsupported key file format {}", kf.format);
        }
        Ok(kf)
    }

    /// Write the file; refuses to overwrite an existing key.
    pub fn save_new(&self, path: &Path) -> Result<()> {
        use std::io::Write as _;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!("cannot create {} (does it already exist?)", path.display())
            })?;
        f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        f.write_all(b"\n")?;
        Ok(())
    }

    /// Decrypt the seed. A wrong password, an edited name or a seed that does not
    /// match `public` all give an error.
    pub fn unlock(&self, password: &str) -> Result<SigningKey> {
        let salt: [u8; 16] = decode("salt", &self.salt)?;
        let nonce: [u8; 24] = decode("nonce", &self.nonce)?;
        let secret = B64
            .decode(&self.secret)
            .context("key file field `secret` is not Base64")?;
        let key = derive(password, &salt, &self.kdf)?;
        let seed = XChaCha20Poly1305::new(&(*key).into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &secret,
                    aad: self.name.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("wrong password (or the key file was changed)"))?;
        let seed = Zeroizing::new(seed);
        let seed: &[u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("key file holds a seed of the wrong length"))?;
        let sk = SigningKey::from_bytes(seed);
        if sk.verifying_key().to_bytes() != self.public_bytes()? {
            bail!("key file: stored public key does not match the secret");
        }
        Ok(sk)
    }

    pub fn public_bytes(&self) -> Result<[u8; 32]> {
        decode("public", &self.public)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Password of the committed, worthless test key files in `testdata/`.
    const TEST_KEY_PASSWORD: &str = "test-only-not-secret";
    /// File, key name and seed of the test keys; the `update-test` build embeds their
    /// public keys (`rm_update::keys` with that feature).
    const TEST_KEYS: [(&str, &str, [u8; 32]); 2] = [
        ("test-release.key.json", "release", [0x11; 32]),
        ("test-reserve.key.json", "reserve", [0x22; 32]),
    ];
    /// A light KDF cost keeps the tests quick; these keys protect nothing.
    const TEST_KEY_KDF: Kdf = Kdf {
        m_kib: 1024,
        t: 1,
        p: 1,
    };

    /// Writes `testdata/test-*.key.json` (refuses to overwrite). Run once by hand:
    /// `cargo test -p rak-sign -- --ignored write_test_key_files`
    #[test]
    #[ignore = "generator for the committed test key files"]
    fn write_test_key_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        for (file, name, seed) in TEST_KEYS {
            KeyFile::create_from_seed(name, TEST_KEY_PASSWORD, TEST_KEY_KDF, &seed)
                .unwrap()
                .save_new(&dir.join(file))
                .unwrap();
        }
    }

    #[test]
    fn default_cost_is_valid_and_hostile_costs_are_not() {
        assert!(Kdf::DEFAULT.validate().is_ok());
        assert_eq!(
            Kdf::DEFAULT,
            Kdf {
                m_kib: 65536,
                t: 3,
                p: 1
            }
        );
        for bad in [
            Kdf {
                m_kib: u32::MAX,
                t: 3,
                p: 1,
            },
            Kdf {
                m_kib: 65536,
                t: 1000,
                p: 1,
            },
            Kdf {
                m_kib: 65536,
                t: 3,
                p: 0,
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    /// The committed test key files (worthless, password `test-only-not-secret`) hold the
    /// seeds `[0x11; 32]` and `[0x22; 32]`, whose public keys the `update-test` build embeds.
    #[test]
    fn committed_test_keys_match_the_update_test_seeds() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        for (file, name, seed) in TEST_KEYS {
            let kf = KeyFile::load(&dir.join(file)).unwrap();
            assert_eq!(kf.name, name);
            let want = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            assert_eq!(kf.public_bytes().unwrap(), want, "{file}");
            assert_eq!(
                kf.unlock(TEST_KEY_PASSWORD).unwrap().to_bytes(),
                seed,
                "{file}"
            );
            assert!(kf.unlock("wrong password").is_err());
        }
    }
}
