use std::fmt;

use crate::merge::MergeConflict;

/// Errors of the vault. `Display` never contains secrets or vault contents.
#[derive(Debug)]
pub enum VaultError {
    /// Wrong master password, or the key-wrapping part of the file was modified.
    /// The two cases are cryptographically indistinguishable.
    WrongPasswordOrCorrupt,
    /// The file is damaged or was tampered with.
    Corrupt,
    /// The file was written by a newer version of the format.
    UnsupportedVersion(u16),
    /// KDF algorithm or parameters outside the accepted range.
    UnsupportedKdfParams,
    EmptyPassword,
    /// The file on disk was changed by someone else since it was loaded.
    Conflict,
    /// The vault file is gone (deleted, USB stick removed). Data is still in memory.
    Missing,
    /// The password was changed, but the old `.bak` could neither be re-encrypted nor
    /// removed, so it may still open with the old password.
    BackupNotRotated,
    /// Team vault: someone else saved meanwhile and changed these records differently.
    /// Nothing was written; save again with a pick per record.
    MergeConflict(Vec<MergeConflict>),
    /// Another writer holds the write lock (`<vault>.writing`): `Benutzer@Rechner`.
    Busy {
        holder: String,
    },
    /// The file now uses another data key: a colleague changed the master password.
    PasswordChanged,
    /// The file is older than the newest state this PC saw of it (its high-water mark):
    /// put back, by mistake or on purpose. `file` is its revision, `mark` the one seen;
    /// `other_key`: it uses another data key (an earlier master password). Nothing was read
    /// from it or written.
    RolledBack {
        file: u64,
        mark: u64,
        other_key: bool,
    },
    Io(std::io::Error),
    Serialization,
}

impl VaultError {
    /// Stable code for the UI to translate.
    pub fn code(&self) -> &'static str {
        match self {
            VaultError::WrongPasswordOrCorrupt => "vault.wrong_password",
            VaultError::Corrupt => "vault.corrupt",
            VaultError::UnsupportedVersion(_) => "vault.unsupported_version",
            VaultError::UnsupportedKdfParams => "vault.unsupported_kdf",
            VaultError::EmptyPassword => "vault.empty_password",
            VaultError::Conflict => "vault.conflict",
            VaultError::Missing => "vault.missing",
            VaultError::BackupNotRotated => "vault.backup_not_rotated",
            VaultError::MergeConflict(_) => "vault.merge_conflict",
            VaultError::Busy { .. } => "vault.busy",
            VaultError::PasswordChanged => "vault.password_changed",
            VaultError::RolledBack { .. } => "vault.rolled_back",
            VaultError::Io(_) => "vault.io",
            VaultError::Serialization => "vault.serialization",
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::UnsupportedVersion(v) => write!(f, "{} (version {v})", self.code()),
            VaultError::Io(e) => write!(f, "{} ({:?})", self.code(), e.kind()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VaultError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e)
    }
}
