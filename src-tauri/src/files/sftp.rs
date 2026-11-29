//! SFTP backend (`russh-sftp`). Reads and writes are pipelined by the library
//! (16 requests of 32 KiB in flight), so latency does not throttle transfers.

use async_trait::async_trait;
use russh::ChannelMsg;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, StatusCode};

use super::fs::{Entry, EntryKind, FsError, FsMode, Reader, RemoteFs, Writer};
use super::path;
use crate::ssh::client::Established;

pub struct SftpFs {
    session: SftpSession,
}

fn map_err(e: SftpError) -> FsError {
    match e {
        SftpError::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => FsError::NotFound,
            StatusCode::PermissionDenied => FsError::PermissionDenied,
            StatusCode::OpUnsupported => FsError::Unsupported,
            other => FsError::Io(other.to_string()),
        },
        other => FsError::Io(other.to_string()),
    }
}

fn entry(name: String, a: &FileAttributes) -> Entry {
    let kind = a.permissions.map(EntryKind::from_mode).unwrap_or(EntryKind::Other);
    Entry {
        name,
        kind,
        size: a.size.unwrap_or(0),
        modified: a.mtime.map(i64::from),
        mode: a.permissions,
        link_target_kind: None,
    }
}

impl SftpFs {
    /// Open the `sftp` subsystem. `Ok(None)` if the server refuses it (→ SCP fallback).
    pub async fn open(est: &Established) -> Result<Option<SftpFs>, FsError> {
        let mut ch = est.handle.channel_open_session().await.map_err(|e| FsError::Io(e.to_string()))?;
        ch.request_subsystem(true, "sftp").await.map_err(|e| FsError::Io(e.to_string()))?;
        loop {
            match ch.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) | None => return Ok(None),
                Some(_) => {}
            }
        }
        let session = SftpSession::new(ch.into_stream()).await.map_err(map_err)?;
        Ok(Some(SftpFs { session }))
    }

    /// A failed mkdir/rename is usually "target exists" (SFTP v3 only says "failure").
    async fn exists_or(&self, path: &str, e: SftpError) -> FsError {
        let mapped = map_err(e);
        if matches!(mapped, FsError::Io(_)) && self.session.symlink_metadata(path).await.is_ok() {
            FsError::Exists
        } else {
            mapped
        }
    }
}

#[async_trait]
impl RemoteFs for SftpFs {
    fn mode(&self) -> FsMode {
        FsMode::Sftp
    }

    async fn canonicalize(&self, path: &str) -> Result<String, FsError> {
        self.session.canonicalize(path).await.map_err(map_err)
    }

    async fn list(&self, dir: &str) -> Result<Vec<Entry>, FsError> {
        let rd = self.session.read_dir(dir).await.map_err(map_err)?;
        let mut out = Vec::new();
        for d in rd {
            let name = d.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let mut e = entry(name, &d.metadata());
            if e.kind == EntryKind::Symlink {
                e.link_target_kind = self.stat(&path::join(dir, &e.name)).await.ok().map(|t| t.kind);
            }
            out.push(e);
        }
        Ok(out)
    }

    async fn stat(&self, p: &str) -> Result<Entry, FsError> {
        let a = self.session.metadata(p).await.map_err(map_err)?;
        Ok(entry(path::file_name(p).to_string(), &a))
    }

    async fn lstat(&self, p: &str) -> Result<Entry, FsError> {
        let a = self.session.symlink_metadata(p).await.map_err(map_err)?;
        let mut e = entry(path::file_name(p).to_string(), &a);
        if e.kind == EntryKind::Symlink {
            e.link_target_kind = self.stat(p).await.ok().map(|t| t.kind);
        }
        Ok(e)
    }

    async fn mkdir(&self, p: &str) -> Result<(), FsError> {
        match self.session.create_dir(p).await {
            Ok(()) => Ok(()),
            Err(e) => Err(self.exists_or(p, e).await),
        }
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        if self.session.symlink_metadata(to).await.is_ok() {
            return Err(FsError::Exists);
        }
        match self.session.rename(from, to).await {
            Ok(()) => Ok(()),
            Err(e) => Err(self.exists_or(to, e).await),
        }
    }

    async fn replace(&self, from: &str, to: &str) -> Result<(), FsError> {
        if self.session.symlink_metadata(to).await.is_ok() {
            // Atomic where the server has the OpenSSH extension; otherwise remove first
            // (the old file stays until the new one is completely uploaded).
            if self.session.posix_rename(from, to).await.map_err(map_err)? {
                return Ok(());
            }
            self.session.remove_file(to).await.map_err(map_err)?;
        }
        self.session.rename(from, to).await.map_err(map_err)
    }

    async fn remove_file(&self, p: &str) -> Result<(), FsError> {
        self.session.remove_file(p).await.map_err(map_err)
    }

    async fn remove_dir(&self, p: &str) -> Result<(), FsError> {
        self.session.remove_dir(p).await.map_err(map_err)
    }

    async fn open_read(&self, p: &str) -> Result<Reader, FsError> {
        let f = self.session.open(p).await.map_err(map_err)?;
        Ok(Box::new(f))
    }

    async fn open_write(&self, p: &str, _size: u64) -> Result<Writer, FsError> {
        let f = self.session.create(p).await.map_err(map_err)?;
        Ok(Box::new(f))
    }

    async fn set_modified(&self, p: &str, unix: i64) -> Result<(), FsError> {
        let t = u32::try_from(unix).map_err(|_| FsError::Unsupported)?;
        // Keep atime as it is (setstat sends only the flags that are set; atime and
        // mtime travel together, so read the current one first).
        let cur = self.session.metadata(p).await.map_err(map_err)?;
        let attrs = FileAttributes { atime: Some(cur.atime.unwrap_or(t)), mtime: Some(t), ..FileAttributes::empty() };
        self.session.set_metadata(p, attrs).await.map_err(map_err)
    }
}
