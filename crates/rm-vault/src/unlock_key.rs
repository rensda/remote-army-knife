//! The key-encryption key (KEK) of a vault key, for unlocking without typing the master
//! password (Windows Hello, Touch ID; spec 21).
//!
//! The KEK is the Argon2id output of the master password with the salt and cost parameters
//! of the vault's header. It unwraps the data key of every file with that header key (the
//! vault, its `.bak`, copies and recovery copies made with the same key), exactly what the
//! master password opens, and nothing else: it is no password and reveals none, and it is
//! worthless once the master password changes (new salt, new data key). Whoever keeps it
//! must keep it as safe as the vault itself.

use std::fmt;

use zeroize::Zeroizing;

use crate::format::{unwrap_dek, Header, Wrap};
use crate::kdf::derive_kek;
use crate::store::key_fingerprint;
use crate::{KdfParams, VaultError};

/// The KEK of one vault key. The memory is wiped on drop; `Debug` is redacted.
#[derive(Clone)]
pub struct UnlockKey(Zeroizing<[u8; 32]>);

impl UnlockKey {
    /// A key kept elsewhere (unwrapped from a platform-protected blob).
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> UnlockKey {
        UnlockKey(bytes)
    }

    /// The key itself, to wrap it for keeping. The single place where it leaves this type.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnlockKey(***)")
    }
}

/// What it takes to check a master password against an open vault's key without the
/// vault itself: the header's salt, cost parameters and own wrapped data key. Nothing
/// secret; cheap to clone, so the key derivation can run without holding the vault.
#[derive(Debug, Clone)]
pub struct KeyCheck {
    version: u16,
    kdf: KdfParams,
    salt: [u8; 32],
    wrap: Wrap,
}

impl KeyCheck {
    pub(crate) fn of(h: &Header) -> KeyCheck {
        KeyCheck { version: h.version, kdf: h.kdf, salt: h.salt, wrap: h.wrap().clone() }
    }

    /// [`key_fingerprint`] of the key: the `key` of the vault's [`crate::Floor`].
    pub fn fingerprint(&self) -> [u8; 32] {
        key_fingerprint(&self.salt, &self.kdf)
    }

    /// Derive the [`UnlockKey`] from `password` (Argon2id, as slow as an unlock) and check it
    /// against the wrapped data key. A wrong password is
    /// [`VaultError::WrongPasswordOrCorrupt`].
    pub fn unlock_key(&self, password: &str) -> Result<UnlockKey, VaultError> {
        let kek = derive_kek(password, &self.salt, &self.kdf)?;
        unwrap_dek(&kek, self.version, &self.kdf, &self.salt, &self.wrap)?;
        Ok(UnlockKey(kek))
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::store::{bak_path, peek, UnlockedVault};
    use crate::{Uuid, VaultData};

    fn vault(dir: &Path) -> (PathBuf, UnlockedVault) {
        let p = dir.join("v.rmvault");
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        let v = UnlockedVault::create_with(&p, "pw", KdfParams::MIN, data).unwrap();
        (p, v)
    }

    fn folder() -> crate::Folder {
        crate::Folder {
            id: Uuid::new_v4(),
            parent: None,
            name: "f".into(),
            modified_ms: 1,
            modified_by: None,
            icon: None,
            color: None,
        }
    }

    #[test]
    fn the_key_of_the_password_opens_the_vault_like_the_password() {
        let d = tempfile::tempdir().unwrap();
        let (p, mut v) = vault(d.path());
        v.data.folders.push(folder());
        v.save().unwrap();
        let key = v.key_check().unlock_key("pw").unwrap();
        let w = UnlockedVault::open_above_with_key(&p, &key, |_| Some(v.floor()), None).unwrap();
        assert_eq!(w.data, v.data);
        assert_eq!(w.floor(), v.floor());
        // The other versions' wraps are prepared as with the password: a save can switch.
        let mut w = w;
        w.save().unwrap();
        UnlockedVault::open(&p, "pw").unwrap();
    }

    #[test]
    fn a_wrong_password_gives_no_key() {
        let d = tempfile::tempdir().unwrap();
        let (_p, v) = vault(d.path());
        assert!(matches!(v.key_check().unlock_key("nope"), Err(VaultError::WrongPasswordOrCorrupt)));
        assert!(matches!(v.key_check().unlock_key(""), Err(VaultError::EmptyPassword)));
    }

    #[test]
    fn fingerprint_is_the_floor_key() {
        let d = tempfile::tempdir().unwrap();
        let (p, v) = vault(d.path());
        assert_eq!(v.key_check().fingerprint(), v.floor().key);
        assert_eq!(v.key_check().fingerprint(), peek(&std::fs::read(p).unwrap()).unwrap().key);
    }

    #[test]
    fn a_password_change_makes_the_old_key_useless() {
        let d = tempfile::tempdir().unwrap();
        let (p, mut v) = vault(d.path());
        let old = v.key_check().unlock_key("pw").unwrap();
        let old_print = v.key_check().fingerprint();
        v.change_password("new password", KdfParams::MIN).unwrap();
        assert_ne!(v.key_check().fingerprint(), old_print);
        assert!(matches!(UnlockedVault::open_above_with_key(&p, &old, |_| None, None), Err(VaultError::WrongPasswordOrCorrupt)));
        // Nor does it open the rotated .bak.
        assert!(UnlockedVault::open_above_with_key(&bak_path(&p), &old, |_| None, None).is_err());
        let new = v.key_check().unlock_key("new password").unwrap();
        UnlockedVault::open_above_with_key(&p, &new, |_| None, None).unwrap();
    }

    #[test]
    fn the_floor_is_checked_before_the_key() {
        let d = tempfile::tempdir().unwrap();
        let (p, mut v) = vault(d.path());
        let old_file = std::fs::read(&p).unwrap();
        v.data.folders.push(folder());
        v.save().unwrap();
        std::fs::write(&p, &old_file).unwrap();
        // Any key at all: the rollback is told from the header.
        let junk = UnlockKey::from_bytes(Zeroizing::new([7u8; 32]));
        assert!(matches!(
            UnlockedVault::open_above_with_key(&p, &junk, |_| Some(v.floor()), None),
            Err(VaultError::RolledBack { other_key: false, .. })
        ));
    }

    #[test]
    fn a_foreign_key_is_wrong() {
        let d = tempfile::tempdir().unwrap();
        let (p, _v) = vault(d.path());
        let other = tempfile::tempdir().unwrap();
        let (_q, w) = vault(other.path());
        let theirs = w.key_check().unlock_key("pw").unwrap();
        assert!(matches!(UnlockedVault::open_above_with_key(&p, &theirs, |_| None, None), Err(VaultError::WrongPasswordOrCorrupt)));
    }

    #[test]
    fn debug_is_redacted() {
        let k = UnlockKey::from_bytes(Zeroizing::new([0x41u8; 32]));
        assert_eq!(format!("{k:?}"), "UnlockKey(***)");
    }
}
