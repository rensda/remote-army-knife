//! Encrypted, portable session vault for RAK – Remote Army Knife.

pub mod error;
pub(crate) mod format;
pub mod kdf;
pub mod lockfile;
pub mod model;
pub mod secret;
pub mod store;

pub use error::VaultError;
pub use kdf::KdfParams;
pub use model::*;
pub use secret::Secret;
pub use store::UnlockedVault;
