//! What a file tab needs from the server, independent of SFTP or SCP.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};

use super::path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryKind {
    /// From POSIX mode type bits (`S_IFMT`).
    pub fn from_mode(mode: u32) -> EntryKind {
        match mode & 0o170000 {
            0o100000 => EntryKind::File,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            _ => EntryKind::Other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix seconds.
    pub modified: Option<i64>,
    /// POSIX mode including type bits.
    pub mode: Option<u32>,
    /// For symlinks: what the target is (`None` = dangling or not a symlink).
    pub link_target_kind: Option<EntryKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsMode {
    Sftp,
    Scp,
}

impl FsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FsMode::Sftp => "sftp",
            FsMode::Scp => "scp",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    PermissionDenied,
    Exists,
    Unsupported,
    /// Folders nested deeper than [`MAX_DEPTH`] (endless trees from a broken or hostile server).
    TooDeep,
    /// A folder listing longer than [`MAX_LIST_ENTRIES`] or [`MAX_LIST_BYTES`] (an endless
    /// listing from a broken or hostile server).
    TooMany,
    /// Anything else; the text is for diagnostics only, never shown untranslated.
    Io(String),
}

impl FsError {
    pub fn code(&self) -> &'static str {
        match self {
            FsError::NotFound => "files.not_found",
            FsError::PermissionDenied => "files.permission_denied",
            FsError::Exists => "files.exists",
            FsError::Unsupported => "files.unsupported",
            FsError::TooDeep => "files.too_deep",
            FsError::TooMany => "files.too_many",
            FsError::Io(_) => "files.remote_io",
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for FsError {}

/// Deepest folder nesting a recursive transfer or delete descends into.
pub const MAX_DEPTH: usize = 100;

/// Most entries one folder listing takes. A server that sends more, or never ends the
/// listing, gets an error instead of all the memory (which would end the whole program).
pub const MAX_LIST_ENTRIES: usize = 100_000;

/// Most bytes one listing takes: the file names over SFTP, the `ls` output over SCP (and
/// any other command's output there).
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;
pub type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// A remote file system. All paths are absolute POSIX paths.
#[async_trait]
pub trait RemoteFs: Send + Sync {
    fn mode(&self) -> FsMode;
    /// `"."` = home directory.
    async fn canonicalize(&self, path: &str) -> Result<String, FsError>;
    /// Directory contents without `.` and `..`, and without names that are no single path
    /// component (`../x`). A server can send such a name, and over SCP so can anybody who may
    /// create a symlink there: `ls` prints a line break in its target as it is, and the rest
    /// of the target looks like an entry of its own.
    async fn list(&self, dir: &str) -> Result<Vec<Entry>, FsError>;
    /// Follows symlinks; `name` is the last path component.
    async fn stat(&self, path: &str) -> Result<Entry, FsError>;
    async fn lstat(&self, path: &str) -> Result<Entry, FsError>;
    async fn mkdir(&self, path: &str) -> Result<(), FsError>;
    /// Fails with `Exists` if `to` exists.
    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError>;
    /// Rename a finished temp file onto `to`, replacing a file there (upload commit).
    async fn replace(&self, from: &str, to: &str) -> Result<(), FsError>;
    async fn remove_file(&self, path: &str) -> Result<(), FsError>;
    /// Only empty directories.
    async fn remove_dir(&self, path: &str) -> Result<(), FsError>;
    /// The folder `dir` and everything below it, without following links. Returns the number
    /// of removed entries; where the server deletes them in one go, the folder counts as one.
    async fn remove_tree(&self, dir: &str) -> Result<u64, FsError>;
    async fn open_read(&self, path: &str) -> Result<Reader, FsError>;
    /// Create or truncate. The file is complete only after a successful `shutdown()`.
    async fn open_write(&self, path: &str, size: u64) -> Result<Writer, FsError>;
    async fn set_modified(&self, path: &str, unix: i64) -> Result<(), FsError>;
}

/// Delete `path` and everything below it. Symlinks are removed, never followed.
/// Returns the number of removed entries (see [`RemoteFs::remove_tree`]).
pub async fn remove_recursive(fs: &dyn RemoteFs, path: &str) -> Result<u64, FsError> {
    if fs.lstat(path).await?.kind == EntryKind::Dir {
        return fs.remove_tree(path).await;
    }
    fs.remove_file(path).await?;
    Ok(1)
}

/// [`RemoteFs::remove_tree`] entry by entry, for a server that cannot delete a folder in one
/// go. Whoever may write there can replace a folder by a symlink meanwhile, and the paths
/// below it then lead elsewhere: so right before each removal the server has to say that its
/// folder still is where it was. What is left is the time between that answer and the removal.
pub async fn remove_walking(fs: &dyn RemoteFs, dir: &str) -> Result<u64, FsError> {
    // The path of `dir` itself may lead through links, but no further ones below.
    let real = path::join(&fs.canonicalize(&path::parent(dir)).await?, path::file_name(dir));
    remove_dir_at(fs, &real, 0).await
}

/// `dir` is a path without links in it.
fn remove_dir_at<'a>(
    fs: &'a dyn RemoteFs,
    dir: &'a str,
    depth: usize,
) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
    Box::pin(async move {
        if depth >= MAX_DEPTH {
            return Err(FsError::TooDeep);
        }
        let mut n = 0;
        // A name with a path in it is no entry of this folder (forged, see `RemoteFs::list`):
        // joined, it could lead anywhere, so it is never deleted.
        for child in fs.list(dir).await?.into_iter().filter(|c| path::valid_remote_name(&c.name)) {
            let p = path::join(dir, &child.name);
            // Removing a file never follows it, so its kind in the listing will do (saves the
            // round trip the check costs). Only `lstat` tells a folder from a link to one.
            let file = matches!(child.kind, EntryKind::File | EntryKind::Symlink);
            if !file && fs.lstat(&p).await?.kind == EntryKind::Dir {
                n += remove_dir_at(fs, &p, depth + 1).await?;
            } else {
                still_in_place(fs, dir).await?;
                fs.remove_file(&p).await?;
                n += 1;
            }
        }
        still_in_place(fs, dir).await?;
        fs.remove_dir(dir).await?;
        Ok(n + 1)
    })
}

/// Fails if `dir`, a path without links, now leads elsewhere: it or a folder above it was
/// replaced by a link.
async fn still_in_place(fs: &dyn RemoteFs, dir: &str) -> Result<(), FsError> {
    // Some servers end the path of a folder with a slash.
    if fs.canonicalize(dir).await?.trim_end_matches('/') == dir {
        Ok(())
    } else {
        Err(FsError::Io("folder replaced while it was deleted".into()))
    }
}
