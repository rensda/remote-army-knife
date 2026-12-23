//! A connected file tab: remote file system, transfer queue and the SSH connection.

use std::sync::Arc;

use russh::Disconnect;

use super::fs::RemoteFs;
use super::path::{self, valid_remote_name};
use super::transfer::TransferQueue;
use crate::dto::CommandError;
use crate::ssh::client::Established;
use crate::ssh::manager::{Closeable, ConnManager};

pub struct FileSession {
    pub fs: Arc<dyn RemoteFs>,
    pub queue: TransferQueue,
    pub conn: Established,
    /// Reports a dropped connection to the tab.
    pub watcher: tauri::async_runtime::JoinHandle<()>,
}

impl Closeable for FileSession {
    fn close(&self) {
        self.queue.shutdown();
        self.watcher.abort();
        // The goodbye waits as long as the server does not read or stays in a key exchange.
        self.conn.hold.release();
        let handle = self.conn.handle.clone();
        tauri::async_runtime::spawn(async move {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        });
    }
}

/// File tabs.
pub type FileManager = ConnManager<FileSession>;

/// `dir/name` for a name the user typed (new folder, rename target).
pub fn child_path(dir: &str, name: &str) -> Result<String, CommandError> {
    if !dir.starts_with('/') {
        return Err(CommandError::invalid());
    }
    if !valid_remote_name(name) {
        return Err(CommandError::new("files.invalid_name"));
    }
    Ok(path::join(dir, name))
}

/// Recursive delete only of absolute paths without `.` and `..`, never of `/` itself. The UI
/// joins names to the folder as the server resolved it, so its paths never hold either.
pub fn check_delete_paths(paths: &[String]) -> Result<(), CommandError> {
    let ok = !paths.is_empty()
        && paths
            .iter()
            .all(|p| p.starts_with('/') && !p.trim_end_matches('/').is_empty() && !p.split('/').any(|c| c == "." || c == ".."));
    if ok {
        Ok(())
    } else {
        Err(CommandError::invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_path_rejects_invalid_names() {
        assert_eq!(child_path("/home/u", "new").unwrap(), "/home/u/new");
        assert_eq!(child_path("/", "x").unwrap(), "/x");
        for bad in ["", ".", "..", "../x", "a/b", "a\0"] {
            assert_eq!(child_path("/home/u", bad).unwrap_err().code, "files.invalid_name", "{bad:?}");
        }
        assert_eq!(child_path("relative", "x").unwrap_err().code, "input.invalid");
    }

    #[test]
    fn delete_targets_must_be_absolute_and_not_root() {
        assert!(check_delete_paths(&["/home/u/a".into()]).is_ok());
        for bad in [vec![], vec!["/".to_string()], vec!["".to_string()], vec!["rel".to_string()]] {
            assert_eq!(check_delete_paths(&bad).unwrap_err().code, "input.invalid", "{bad:?}");
        }
        for bad in ["/home/u/../v", "/home/u/..", "/home/u/.", "/./home", "/home/u/../"] {
            assert_eq!(check_delete_paths(&["/home/u/a".into(), bad.into()]).unwrap_err().code, "input.invalid", "{bad:?}");
        }
        assert!(check_delete_paths(&["/home/u/..a".into(), "/home/u/.b".into(), "/home/u/c..".into()]).is_ok());
    }
}
