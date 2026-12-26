//! File transfer tabs: SFTP (or SCP fallback) over an established SSH connection.

pub mod chosen;
pub mod drops;
pub mod fs;
pub mod ls;
pub mod manager;
#[cfg(test)]
pub mod memfs;
pub mod path;
pub mod scp;
pub mod sftp;
pub mod tauri_ui;
pub mod transfer;

use std::sync::Arc;

use crate::ssh::client::Established;
use fs::{FsError, RemoteFs};

/// SFTP if the server offers it, otherwise the SCP fallback.
pub async fn open_remote_fs(est: &Established) -> Result<Arc<dyn RemoteFs>, FsError> {
    match sftp::SftpFs::open(est).await? {
        Some(s) => Ok(Arc::new(s)),
        None => Ok(Arc::new(scp::ScpFs::new(est))),
    }
}
