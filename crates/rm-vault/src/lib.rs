//! Encrypted, portable session vault for RAK – Remote Army Knife.

// Production code handles errors; tests may unwrap. An `expect` carries the reason it cannot fail.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub(crate) mod access;
pub mod audit;
pub mod error;
pub(crate) mod format;
#[cfg(feature = "fuzzing")]
pub mod fuzz;
pub mod kdf;
pub mod lockfile;
pub mod merge;
pub mod model;
pub mod plain_file;
pub mod secret;
pub mod store;
pub(crate) mod transient;
pub mod unlock_key;
pub mod writelock;

pub use error::VaultError;
pub use format::{MAX_FIRST_REVISION, MAX_REVISION, MAX_REVISION_STEP};
pub use kdf::KdfParams;
pub use merge::{merge, ChangeKind, MergeConflict, Merged, Picks, RecordKind, Side};
pub use model::*;
pub use secret::Secret;
pub use store::{
    file_stamp, is_old_team_file, key_fingerprint, peek, peek_file, read_patiently, read_vault_file, FileStamp, Floor, NewKey,
    Refreshed, SaveOutcome, UnlockedVault, MAX_VAULT_BYTES,
};
pub use unlock_key::{KeyCheck, UnlockKey};
