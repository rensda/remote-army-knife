//! SFTP backend (`russh-sftp`). Reads and writes are pipelined by the library
//! (16 requests of 32 KiB in flight), so latency does not throttle transfers.

use std::sync::Arc;

use async_trait::async_trait;
use russh::client::{Handle, Msg};
use russh::{ChannelMsg, ChannelStream};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::fs::File;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use tokio::sync::OnceCell;

use super::fs::{
    remove_walking, Access, Entry, EntryKind, FsError, FsMode, Reader, RemoteFile, RemoteFs, Writer, MAX_LIST_BYTES, MAX_LIST_ENTRIES,
};
use super::path;
use crate::ssh::client::{ClientHandler, Established};
use crate::ssh::link::{Link, Released};

pub struct SftpFs {
    session: SftpSession,
    /// Folder listings, on a second `sftp` channel opened on first use. `read_dir` of
    /// `SftpSession` collects entries until the server says EOF, without any limit; with
    /// the raw protocol a listing stops after [`MAX_LIST_ENTRIES`].
    lister: OnceCell<RawSftpSession>,
    handle: Arc<Handle<ClientHandler>>,
    released: Released,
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
        uid: a.uid,
        gid: a.gid,
    }
}

/// A channel running the `sftp` subsystem; `None` if the server refuses it. A [`Link`], because
/// the library's writing task would wait for the server's permission to send for ever.
async fn subsystem(handle: &Handle<ClientHandler>, released: &Released) -> Result<Option<Link<ChannelStream<Msg>>>, FsError> {
    let mut ch = handle.channel_open_session().await.map_err(|e| FsError::Io(e.to_string()))?;
    ch.request_subsystem(true, "sftp").await.map_err(|e| FsError::Io(e.to_string()))?;
    loop {
        match ch.wait().await {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure) | None => return Ok(None),
            Some(_) => {}
        }
    }
    Ok(Some(Link::channel(ch.into_stream(), released)))
}

/// READDIR until EOF, without `.` and `..`. More than [`MAX_LIST_ENTRIES`] entries (or
/// answers: an endless run of empty ones) or [`MAX_LIST_BYTES`] of names is
/// [`FsError::TooMany`].
async fn read_entries(raw: &RawSftpSession, handle: &SftpHandle) -> Result<Vec<(String, FileAttributes)>, FsError> {
    let mut out = Vec::new();
    let (mut answers, mut bytes) = (0usize, 0usize);
    loop {
        let name = match raw.readdir(handle.clone()).await {
            Ok(name) => name,
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => return Ok(out),
            Err(e) => return Err(map_err(e)),
        };
        answers += 1;
        for f in name.files {
            if f.filename == "." || f.filename == ".." {
                continue;
            }
            bytes += f.filename.len();
            out.push((f.filename, f.attrs));
        }
        if out.len() > MAX_LIST_ENTRIES || answers > MAX_LIST_ENTRIES || bytes > MAX_LIST_BYTES {
            return Err(FsError::TooMany);
        }
    }
}

/// Give the new file `f` the owner, group and mode of the one it replaces; it is still empty, or allows
/// no more than that. Through the open file: its path could lead to another one by now.
async fn take_access(f: &File, old: Access) -> Result<(), SftpError> {
    let mut new = f.metadata().await?;
    if let (Some(gid), Some(own)) = (old.gid, new.uid) {
        let uid = old.uid.unwrap_or(own);
        let give = |uid| f.set_metadata(FileAttributes { uid: Some(uid), gid: Some(gid), ..FileAttributes::empty() });
        if (own, new.gid) != (uid, Some(gid)) {
            // Only root may give a file to somebody else, but anybody to another group of theirs.
            if give(uid).await.is_err() && own != uid && new.gid != Some(gid) {
                let _ = give(own).await;
            }
            // Asked again: some servers say yes and change nothing.
            new = f.metadata().await?;
        }
    }
    let mode = if old.gid.is_some() && new.gid == old.gid { old.mode } else { old.mode_for_another_group() };
    if new.permissions.is_none_or(|p| p & 0o7777 != mode) {
        f.set_metadata(FileAttributes { permissions: Some(mode), ..FileAttributes::empty() }).await?;
    }
    Ok(())
}

impl SftpFs {
    /// Open the `sftp` subsystem. `Ok(None)` if the server refuses it (→ SCP fallback).
    pub async fn open(est: &Established) -> Result<Option<SftpFs>, FsError> {
        let released = est.hold.released();
        let Some(stream) = subsystem(&est.handle, &released).await? else { return Ok(None) };
        let session = SftpSession::new(stream).await.map_err(map_err)?;
        Ok(Some(SftpFs { session, lister: OnceCell::new(), handle: est.handle.clone(), released }))
    }

    async fn lister(&self) -> Result<&RawSftpSession, FsError> {
        self.lister
            .get_or_try_init(|| async {
                let stream = subsystem(&self.handle, &self.released).await?.ok_or(FsError::Unsupported)?;
                let raw = RawSftpSession::new(stream);
                raw.init().await.map_err(map_err)?;
                Ok(raw)
            })
            .await
    }

    /// [`RemoteFs::replace`] for servers where a rename needs a free name: the old file gets a
    /// hidden one and is deleted only once the new file is in place.
    async fn replace_in_steps(&self, from: &str, to: &str) -> Result<(), FsError> {
        let old = &path::join(&path::parent(to), &path::random_part_name(path::file_name(to), ".old"));
        if let Err(e) = self.session.rename(to, old).await {
            // The answer of a slow server may only be late.
            return Err(if self.is_gone(old).await { map_err(e) } else { self.put_back(old, to, from, e).await });
        }
        if let Err(e) = self.session.rename(from, to).await {
            return Err(self.put_back(old, to, from, e).await);
        }
        match self.session.remove_file(old).await {
            Err(e) if !self.is_gone(old).await => {
                // The server deletes nothing, or this is a folder and it did not say so.
                let _ = self.session.rename(to, from).await;
                Err(self.put_back(old, to, from, e).await)
            }
            _ => Ok(()),
        }
    }

    /// Give the file `old` its name `to` back, because `replace_in_steps` failed with `e`.
    async fn put_back(&self, old: &str, to: &str, from: &str, e: SftpError) -> FsError {
        if self.session.rename(old, to).await.is_ok() {
            return map_err(e);
        }
        let new = if self.is_gone(from).await { to } else { from };
        FsError::BothKept { old: path::file_name(old).into(), new: path::file_name(new).into() }
    }

    async fn is_gone(&self, path: &str) -> bool {
        matches!(self.lstat(path).await, Err(FsError::NotFound))
    }

    /// A failed mkdir/rename/create is usually "target exists" (SFTP v3 only says "failure").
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
        let raw = self.lister().await?;
        let handle = raw.opendir(dir).await.map_err(map_err)?.handle;
        let read = read_entries(raw, &handle).await;
        let _ = raw.close(handle).await;
        let mut out = Vec::new();
        for (name, attrs) in read?.into_iter().filter(|(name, _)| path::valid_remote_name(name)) {
            let mut e = entry(name, &attrs);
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
        if let Ok(there) = self.session.symlink_metadata(to).await {
            // Atomic where the server has the OpenSSH extension.
            if self.session.posix_rename(from, to).await.map_err(map_err)? {
                return Ok(());
            }
            if there.permissions.map(EntryKind::from_mode) == Some(EntryKind::Dir) {
                return Err(FsError::Exists);
            }
            return self.replace_in_steps(from, to).await;
        }
        self.session.rename(from, to).await.map_err(map_err)
    }

    async fn remove_file(&self, p: &str) -> Result<(), FsError> {
        self.session.remove_file(p).await.map_err(map_err)
    }

    async fn remove_dir(&self, p: &str) -> Result<(), FsError> {
        self.session.remove_dir(p).await.map_err(map_err)
    }

    async fn remove_tree(&self, dir: &str) -> Result<u64, FsError> {
        remove_walking(self, dir).await
    }

    async fn open_read(&self, p: &str) -> Result<Reader, FsError> {
        let f = self.session.open(p).await.map_err(map_err)?;
        Ok(Box::new(f))
    }

    async fn open_write(&self, p: &str, _size: u64, replaces: Option<Access>) -> Result<Writer, FsError> {
        // EXCLUDE: a link somebody else put there is not followed.
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        // Which group the file gets is not known yet.
        let attrs = FileAttributes { permissions: replaces.map(Access::mode_for_another_group), ..FileAttributes::empty() };
        let f = match self.session.open_with_flags_and_attributes(p, flags, attrs).await {
            Ok(f) => f,
            Err(e) => return Err(self.exists_or(p, e).await),
        };
        if let Some(old) = replaces {
            // What the server refuses stays as it was created.
            let _ = take_access(&f, old).await;
        }
        Ok(Box::new(f))
    }
}

#[async_trait]
impl RemoteFile for File {
    async fn set_modified(&mut self, unix: i64) -> Result<(), FsError> {
        let t = u32::try_from(unix).map_err(|_| FsError::Unsupported)?;
        // Keep atime as it is (setstat sends only the flags that are set; atime and
        // mtime travel together, so read the current one first).
        let cur = self.metadata().await.map_err(map_err)?;
        let attrs = FileAttributes { atime: Some(cur.atime.unwrap_or(t)), mtime: Some(t), ..FileAttributes::empty() };
        self.set_metadata(attrs).await.map_err(map_err)
    }

    async fn set_access(&mut self, replaces: Access) -> Result<(), FsError> {
        // First only less than before: the file has its content already when it changes its group.
        let now = self.metadata().await.map_err(map_err)?.permissions.unwrap_or(0);
        let least = now & replaces.mode_for_another_group();
        let attrs = FileAttributes { permissions: Some(least), ..FileAttributes::empty() };
        self.set_metadata(attrs).await.map_err(map_err)?;
        // Back to RAK's login, if it has given the file away: only root can do that.
        let uid = replaces.uid.or(Some(0));
        take_access(self, Access { uid, ..replaces }).await.map_err(map_err)
    }
}
