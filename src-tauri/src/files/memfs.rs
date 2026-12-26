//! `RemoteFs` over the in-memory test file system, with knobs for slow and failing I/O.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use super::fs::{remove_walking, Access, Entry, EntryKind, FsError, FsMode, Reader, RemoteFile, RemoteFs, Writer};
use super::path;

#[path = "../../tests/support/vfs.rs"]
pub mod vfs;

use vfs::{Meta, VErr, VKind, Vfs};

const CHUNK: usize = 64 * 1024;

#[derive(Default, Clone)]
pub struct Knobs {
    /// Pause before every 64 KiB chunk read or written.
    pub delay: Option<Duration>,
    /// Reads of any file fail after this many bytes.
    pub fail_read_after: Option<usize>,
    /// So many of the next `open_write` fail without a reason.
    pub fail_create: usize,
    /// Writes to any file fail after this many bytes (disk full, quota).
    pub fail_write_after: Option<u64>,
    /// Extra (unrepresentable) entries returned by `list(dir)`.
    pub extra: HashMap<String, Vec<Entry>>,
    /// Makes up what `list` returns, for a tree larger than a test could store.
    pub made_up: Option<fn(&str) -> Vec<Entry>>,
    /// Calls of `list`.
    pub listed: usize,
}

#[derive(Clone)]
pub struct MemFs {
    pub vfs: Arc<Mutex<Vfs>>,
    pub knobs: Arc<Mutex<Knobs>>,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> MemFs {
        MemFs { vfs: Arc::new(Mutex::new(Vfs::default())), knobs: Arc::default() }
    }
    pub fn v(&self) -> std::sync::MutexGuard<'_, Vfs> {
        self.vfs.lock().unwrap()
    }
}

fn err(e: VErr) -> FsError {
    match e {
        VErr::NotFound => FsError::NotFound,
        VErr::Denied => FsError::PermissionDenied,
        VErr::Exists => FsError::Exists,
        other => FsError::Io(format!("{other:?}")),
    }
}

fn entry(name: &str, m: &Meta) -> Entry {
    let kind = match m.kind {
        VKind::File => EntryKind::File,
        VKind::Dir => EntryKind::Dir,
        VKind::Link => EntryKind::Symlink,
    };
    Entry {
        name: name.to_string(),
        kind,
        size: m.size,
        modified: Some(m.mtime),
        mode: Some(m.mode),
        link_target_kind: None,
        uid: Some(m.uid),
        gid: Some(m.gid),
    }
}

#[async_trait]
impl RemoteFs for MemFs {
    fn mode(&self) -> FsMode {
        FsMode::Sftp
    }
    async fn canonicalize(&self, p: &str) -> Result<String, FsError> {
        self.v().realpath(p).map_err(err)
    }
    async fn list(&self, dir: &str) -> Result<Vec<Entry>, FsError> {
        self.knobs.lock().unwrap().listed += 1;
        let made_up = self.knobs.lock().unwrap().made_up;
        if let Some(f) = made_up {
            return Ok(f(dir));
        }
        let raw = self.v().list(dir).map_err(err)?;
        let mut out = Vec::new();
        for (name, m) in raw {
            let mut e = entry(&name, &m);
            if e.kind == EntryKind::Symlink {
                e.link_target_kind = self.stat(&path::join(dir, &name)).await.ok().map(|t| t.kind);
            }
            out.push(e);
        }
        if let Some(extra) = self.knobs.lock().unwrap().extra.get(dir) {
            out.extend(extra.iter().cloned());
        }
        Ok(out)
    }
    async fn stat(&self, p: &str) -> Result<Entry, FsError> {
        let m = self.v().stat(p).map_err(err)?;
        Ok(entry(path::file_name(p), &m))
    }
    async fn lstat(&self, p: &str) -> Result<Entry, FsError> {
        let m = self.v().lstat(p).map_err(err)?;
        let mut e = entry(path::file_name(p), &m);
        if e.kind == EntryKind::Symlink {
            e.link_target_kind = self.stat(p).await.ok().map(|t| t.kind);
        }
        Ok(e)
    }
    async fn mkdir(&self, p: &str) -> Result<(), FsError> {
        self.v().mkdir(p).map_err(err)
    }
    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        self.v().rename(from, to).map_err(err)
    }
    async fn replace(&self, from: &str, to: &str) -> Result<(), FsError> {
        let mut v = self.v();
        if v.exists(to) {
            v.remove(to).map_err(err)?;
        }
        v.rename(from, to).map_err(err)
    }
    async fn remove_file(&self, p: &str) -> Result<(), FsError> {
        self.v().remove(p).map_err(err)
    }
    async fn remove_dir(&self, p: &str) -> Result<(), FsError> {
        self.v().rmdir(p).map_err(err)
    }
    async fn remove_tree(&self, dir: &str) -> Result<u64, FsError> {
        remove_walking(self, dir).await
    }
    async fn open_read(&self, p: &str) -> Result<Reader, FsError> {
        let data = self.v().read(p).map_err(err)?;
        let k = self.knobs.lock().unwrap().clone();
        Ok(Box::new(MemReader { data, pos: 0, delay: k.delay, sleep: None, fail_at: k.fail_read_after }))
    }
    async fn open_write(&self, p: &str, _size: u64, replaces: Option<Access>) -> Result<Writer, FsError> {
        let k = {
            let mut k = self.knobs.lock().unwrap();
            if k.fail_create > 0 {
                k.fail_create -= 1;
                return Err(FsError::Io("injected".into()));
            }
            k.clone()
        };
        self.v().create(p, true, replaces.map_or(0o666, Access::mode_for_another_group)).map_err(err)?;
        let file =
            MemWriter { fs: self.clone(), path: p.to_string(), pos: 0, delay: k.delay, sleep: None, fail_at: k.fail_write_after };
        Ok(Box::new(file))
    }
}

fn poll_delay(delay: Option<Duration>, sleep: &mut Option<Pin<Box<Sleep>>>, cx: &mut Context<'_>) -> Poll<()> {
    let Some(d) = delay else { return Poll::Ready(()) };
    let s = sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(d)));
    ready!(s.as_mut().poll(cx));
    *sleep = None;
    Poll::Ready(())
}

use std::future::Future;

struct MemReader {
    data: Vec<u8>,
    pos: usize,
    delay: Option<Duration>,
    sleep: Option<Pin<Box<Sleep>>>,
    fail_at: Option<usize>,
}

impl AsyncRead for MemReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(poll_delay(this.delay, &mut this.sleep, cx));
        if this.fail_at.is_some_and(|f| this.pos >= f) {
            return Poll::Ready(Err(io::Error::other("injected read failure")));
        }
        let n = CHUNK.min(buf.remaining()).min(this.data.len() - this.pos);
        buf.put_slice(&this.data[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

struct MemWriter {
    fs: MemFs,
    path: String,
    pos: u64,
    delay: Option<Duration>,
    sleep: Option<Pin<Box<Sleep>>>,
    fail_at: Option<u64>,
}

#[async_trait]
impl RemoteFile for MemWriter {
    async fn set_modified(&mut self, unix: i64) -> Result<(), FsError> {
        self.fs.v().set_mtime(&self.path, unix).map_err(err)
    }
    async fn set_access(&mut self, replaces: Access) -> Result<(), FsError> {
        let mut v = self.fs.v();
        let m = v.stat(&self.path).map_err(err)?;
        let mode = if replaces.gid == Some(m.gid) { replaces.mode } else { replaces.mode_for_another_group() };
        v.set_access(&self.path, mode, (m.uid, m.gid)).map_err(err)
    }
}

impl AsyncWrite for MemWriter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(poll_delay(this.delay, &mut this.sleep, cx));
        if this.fail_at.is_some_and(|f| this.pos >= f) {
            return Poll::Ready(Err(io::Error::other("injected write failure")));
        }
        let n = CHUNK.min(buf.len());
        this.fs.v().write_at(&this.path, this.pos, &buf[..n]).map_err(|e| io::Error::other(format!("{e:?}")))?;
        this.pos += n as u64;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
