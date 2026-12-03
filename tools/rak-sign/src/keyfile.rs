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

#[cfg(unix)]
fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
use win::create_private_file;

/// Windows: `CreateFileW(CREATE_NEW)` with a security descriptor that is protected (no
/// inherited entries) and grants full access to the current user only.
#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::FromRawHandle as _;
    use std::path::Path;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Closes a handle on drop.
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle is valid and owned by this guard; it is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Frees memory allocated by the system with `LocalAlloc` on drop.
    struct LocalMem(*mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a system API documented to need `LocalFree`.
            unsafe { LocalFree(self.0) };
        }
    }

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// `sid` must point to a valid SID.
    pub(super) fn sid_to_string(sid: *mut c_void) -> std::io::Result<String> {
        let mut p: *mut u16 = null_mut();
        // SAFETY: `sid` is valid per the contract; `p` is a valid out pointer.
        if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _free = LocalMem(p.cast());
        // SAFETY: on success `p` points to a NUL-terminated UTF-16 string.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `len` code units starting at `p` were just read.
        Ok(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(p, len)
        }))
    }

    /// SID string (`S-1-5-21-...`) of the user the process runs as.
    pub(super) fn current_user_sid() -> std::io::Result<String> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: the pseudo handle of the current process is always valid; `tok` is an out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _tok = Handle(tok);
        let mut len = 0u32;
        // SAFETY: a size query with a null buffer is the documented way to learn the length.
        unsafe { GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // u64 elements keep the buffer aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes.
        if unsafe { GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) }
            == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so `buf` starts with a valid, aligned TOKEN_USER.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        sid_to_string(sid)
    }

    pub(super) fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
        let sddl: Vec<u16> = wide(format!("D:P(A;;FA;;;{})", current_user_sid()?).as_ref());
        let mut sd: *mut c_void = null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` is a valid out pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let _sd = LocalMem(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wpath = wide(path.as_os_str());
        // SAFETY: `wpath` is NUL-terminated and `sa` (with the descriptor `sd`) outlives the call.
        let h = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `h` is a valid file handle that nothing else owns.
        Ok(unsafe { std::fs::File::from_raw_handle(h) })
    }
}

impl KeyFile {
    pub fn create(name: &str, password: &str, kdf: Kdf) -> Result<KeyFile> {
        // Filled in place so no unwiped copy of the seed ever exists.
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| anyhow!("operating system RNG unavailable: {e}"))?;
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
        let secret = XChaCha20Poly1305::new((&*key).into())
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

    /// Write the file; refuses to overwrite an existing key. The file is private to the
    /// current user from the moment it exists (no window with default permissions).
    pub fn save_new(&self, path: &Path) -> Result<()> {
        use std::io::Write as _;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dirs(dir)?;
        }
        let mut f = create_private_file(path).with_context(|| {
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
        let seed = XChaCha20Poly1305::new((&*key).into())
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

    fn tiny_key() -> KeyFile {
        let kdf = Kdf {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        KeyFile::create("release", "twelve chars!", kdf).unwrap()
    }

    #[test]
    fn key_file_is_private() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sub").join("k.enc");
        let kf = tiny_key();
        kf.save_new(&path).unwrap();
        assert!(kf.save_new(&path).is_err(), "never overwrites");
        assert!(KeyFile::load(&path).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        #[cfg(windows)]
        assert_dacl_private(&path);
    }

    /// The DACL must be protected and hold exactly one ACE: full access for the current user.
    #[cfg(windows)]
    fn assert_dacl_private(path: &Path) {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
            DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        };
        let wpath: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `wpath` is NUL-terminated; the out pointers are valid.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, ERROR_SUCCESS);
        assert!(!dacl.is_null(), "file has a DACL");
        let mut control = 0u16;
        let mut rev = 0u32;
        // SAFETY: `sd` was returned by GetNamedSecurityInfoW.
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) },
            0
        );
        assert_ne!(control & SE_DACL_PROTECTED, 0, "DACL must be protected");
        // SAFETY: `dacl` points into `sd`, which is alive.
        assert_eq!(unsafe { (*dacl).AceCount }, 1, "exactly one ACE");
        let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: index 0 exists (AceCount is 1).
        assert_ne!(unsafe { GetAce(dacl, 0, &mut ace) }, 0);
        // SAFETY: `ace` points to a valid ACE header.
        assert_eq!(
            unsafe { (*ace.cast::<ACE_HEADER>()).AceType },
            0, // ACCESS_ALLOWED_ACE_TYPE
        );
        // SAFETY: an allowed-type ACE has this layout; the SID starts at `SidStart`.
        let sid = unsafe { std::ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart) };
        let got = super::win::sid_to_string(sid.cast()).unwrap();
        assert_eq!(got, super::win::current_user_sid().unwrap());
        // SAFETY: `sd` was allocated by the system with LocalAlloc.
        unsafe { LocalFree(sd) };
    }

    /// Compile-time guarantee that the signing key wipes itself on drop.
    #[test]
    fn signing_key_zeroizes_on_drop() {
        fn assert_zod<T: zeroize::ZeroizeOnDrop>() {}
        assert_zod::<SigningKey>();
        assert_zod::<Zeroizing<[u8; 32]>>();
        // The cipher keeps its own copy of the derived key; it must wipe it too.
        assert_zod::<XChaCha20Poly1305>();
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
