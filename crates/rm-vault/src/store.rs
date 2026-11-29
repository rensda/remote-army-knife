//! Loading and saving a vault file safely.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::format::{decode, encode, new_header, Header};
use crate::{KdfParams, VaultData, VaultError};

/// Leftover temp files older than this are removed when a vault is opened.
const STALE_TMP_AGE: Duration = Duration::from_secs(3600);

/// A decrypted vault. Dropping it wipes the data key.
pub struct UnlockedVault {
    path: PathBuf,
    header: Header,
    dek: Zeroizing<[u8; 32]>,
    /// SHA-256 of the file bytes as last read or written by us.
    loaded_hash: [u8; 32],
    pub data: VaultData,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault").field("path", &self.path).finish_non_exhaustive()
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s: OsString = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn bak_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

/// Write `bytes` to a random temp file next to `path`, flush it to disk and rename it
/// over `path`. On any error the temp file is removed and `path` is left untouched.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(io::Error::other)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = with_suffix(path, &format!(".tmp-{hex}"));
    let result = (|| {
        let mut f = File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if path.exists() {
        return Err(VaultError::Io(io::Error::from(io::ErrorKind::AlreadyExists)));
    }
    write_atomic(path, bytes)?;
    Ok(())
}

/// Remove `<name>.tmp-*` files next to `path` that are older than [`STALE_TMP_AGE`].
fn remove_stale_tmp_files(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return };
    let prefix = format!("{}.tmp-", name.to_string_lossy());
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        if !e.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_TMP_AGE);
        if old {
            let _ = fs::remove_file(e.path());
        }
    }
}

impl UnlockedVault {
    /// Create a new, empty vault at `path`. Fails if the file already exists.
    pub fn create(path: &Path, password: &str, kdf: KdfParams) -> Result<UnlockedVault, VaultError> {
        let (header, dek) = new_header(password, kdf)?;
        let data = VaultData::default();
        let bytes = encode(&header, &dek, &data)?;
        write_new(path, &bytes)?;
        Ok(UnlockedVault { path: path.to_path_buf(), header, dek, loaded_hash: sha256(&bytes), data })
    }

    pub fn open(path: &Path, password: &str) -> Result<UnlockedVault, VaultError> {
        remove_stale_tmp_files(path);
        let bytes = fs::read(path)?;
        let (header, dek, data) = decode(&bytes, password)?;
        Ok(UnlockedVault { path: path.to_path_buf(), header, dek, loaded_hash: sha256(&bytes), data })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-read the file from disk, discarding unsaved in-memory changes.
    pub fn reload(self, password: &str) -> Result<UnlockedVault, VaultError> {
        UnlockedVault::open(&self.path, password)
    }

    /// Fails with [`VaultError::Conflict`] if the file changed since we read it, or
    /// [`VaultError::Missing`] if it is gone.
    fn current_file_unchanged(&self) -> Result<Vec<u8>, VaultError> {
        let on_disk = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(VaultError::Missing),
            Err(e) => return Err(e.into()),
        };
        if sha256(&on_disk) != self.loaded_hash {
            return Err(VaultError::Conflict);
        }
        Ok(on_disk)
    }

    /// Save: conflict check, keep the previous version as `.bak`, then write atomically.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let previous = self.current_file_unchanged()?;
        // Version 2 while central credentials are in use, else 1 (see format.rs).
        let mut header = self.header.for_data(&self.data)?;
        header.revision += 1;
        let bytes = encode(&header, &self.dek, &self.data)?;
        write_atomic(&bak_path(&self.path), &previous)?;
        write_atomic(&self.path, &bytes)?;
        self.header = header;
        self.loaded_hash = sha256(&bytes);
        Ok(())
    }

    /// Write the current state (encrypted with the same key) to a new file.
    pub fn save_as_copy(&self, dest: &Path) -> Result<(), VaultError> {
        let bytes = encode(&self.header.for_data(&self.data)?, &self.dek, &self.data)?;
        write_new(dest, &bytes)
    }

    /// New salt, new data key, everything re-encrypted. The `.bak` is rewritten with the
    /// new key too, so the old password opens nothing any more. If the `.bak` cannot be
    /// rewritten it is deleted; if even that fails, [`VaultError::BackupNotRotated`] is
    /// returned — the main file and this vault already use the new password then.
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        self.current_file_unchanged()?;
        let (fresh, dek) = new_header(new_password, kdf)?;
        let mut header = fresh.for_data(&self.data)?;
        header.revision = self.header.revision + 1;
        let bytes = encode(&header, &dek, &self.data)?;
        write_atomic(&self.path, &bytes)?;
        // From here on the file on disk uses the new key: keep memory in step first.
        self.header = header;
        self.dek = dek;
        self.loaded_hash = sha256(&bytes);

        let bak_file = bak_path(&self.path);
        let bak = encode(&self.header, &self.dek, &self.data)?;
        if write_atomic(&bak_file, &bak).is_err() {
            match fs::remove_file(&bak_file) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(VaultError::BackupNotRotated),
            }
        }
        Ok(())
    }

    /// Whether the vault file at `path` uses this vault's key, e.g. a copy made with
    /// [`Self::save_as_copy`]. Salt and KDF parameters change with every new key, so they
    /// identify it (the wrapped key itself differs between format versions). Unreadable
    /// files: `false`.
    pub fn shares_key_with(&self, path: &Path) -> bool {
        fs::read(path)
            .ok()
            .and_then(|b| Header::parse(&b).ok())
            .is_some_and(|h| h.salt == self.header.salt && h.kdf == self.header.kdf)
    }

    /// Re-encrypt a standalone copy under a new password (new salt, new data key), in
    /// place and without a `.bak`.
    pub fn rekey_file(path: &Path, old_password: &str, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        let v = UnlockedVault::open(path, old_password)?;
        let (fresh, dek) = new_header(new_password, kdf)?;
        let mut header = fresh.for_data(&v.data)?;
        header.revision = v.header.revision + 1;
        let bytes = encode(&header, &dek, &v.data)?;
        write_atomic(path, &bytes)?;
        Ok(())
    }

    /// Copy the encrypted vault file as it is on disk to `dest`.
    pub fn export_backup(&self, dest: &Path) -> Result<(), VaultError> {
        let bytes = self.current_file_unchanged()?;
        write_new(dest, &bytes)
    }
}
