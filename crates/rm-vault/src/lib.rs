//! Encrypted, portable session vault for RemoteManager.

pub mod error;
pub(crate) mod format;
pub mod kdf;
pub mod model;
pub mod secret;

pub use error::VaultError;
pub use kdf::KdfParams;
pub use model::*;
pub use secret::Secret;
