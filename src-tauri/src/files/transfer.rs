//! Per-tab transfer queue: uploads and downloads of files and folder trees, run one
//! after another, with progress, conflict questions and cancel.
//!
//! Safety rules (spec / plan 3):
//! - server-supplied names pass `sanitize_local_name` before touching the local disk;
//! - recursion never follows directory symlinks (remote) or symlinks/junctions (local);
//! - an uploaded folder sends no file from outside it: links that lead out are left out and named;
//!   what the user chose is no way out either if something else takes its place from then on;
//! - an upload stops if a folder on the server that it fills is replaced by a link meanwhile;
//! - downloads go to `<name>.rmpart` and are renamed only when complete;
//! - a failed or cancelled upload removes the partial remote file it created.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;

use super::chosen::{cut_by_windows, is_gone, is_plain_name, Chosen};
use super::fs::{
    ask_both, open_folder, still_in_place, Access, Entry, EntryKind, FsError, FsMode, RemoteFs, TreeRoom, Writer, MAX_DEPTH,
};
use super::path::{self, keep_both_name, part_name, sanitize_local_name, valid_remote_name};

const BUF: usize = 256 * 1024;
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
const MAX_KEEP_BOTH: u32 = 10_000;
/// How many links that lead out of an uploaded folder are named; more are only counted.
const MAX_LINK_NAMES: usize = 20;

pub enum Job {
    Upload { sources: Vec<PathBuf>, remote_dir: String },
    Download { sources: Vec<String>, local_dir: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConflictChoice {
    Overwrite,
    Skip,
    KeepBoth,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ConflictAnswer {
    pub choice: ConflictChoice,
    /// Apply to the rest of this transfer.
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum TransferEvent {
    Queued {
        id: u64,
        direction: &'static str,
        label: String,
    },
    Progress {
        id: u64,
        done_bytes: u64,
        total_bytes: u64,
        file: String,
    },
    Finished {
        id: u64,
        files: u32,
        skipped: u32,
        /// How many of the skipped are links that lead out of the uploaded folder, and the first of them.
        links_out: u32,
        link_names: Vec<String>,
    },
    Failed {
        id: u64,
        code: String,
        file: Option<String>,
    },
    Cancelled {
        id: u64,
    },
    /// Sent by the app's `TransferUi` (not by the queue) when it asks about a conflict.
    Conflict {
        prompt_id: u64,
        id: u64,
        name: String,
        is_dir: bool,
    },
}

/// Where the queue reports to and asks its questions.
#[async_trait]
pub trait TransferUi: Send + Sync + 'static {
    fn event(&self, e: TransferEvent);
    /// The target exists. Must answer `Cancel` when the tab goes away.
    async fn conflict(&self, transfer: u64, name: &str, is_dir: bool) -> ConflictAnswer;
}

#[derive(Default)]
struct Cancel {
    flag: AtomicBool,
    notify: Notify,
}

impl Cancel {
    fn set(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
    async fn wait(&self) {
        loop {
            let n = self.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.is_set() {
                return;
            }
            n.await;
        }
    }
}

type Cancels = Arc<Mutex<HashMap<u64, Arc<Cancel>>>>;

/// One queue per file tab. Cloning shares the queue.
#[derive(Clone)]
pub struct TransferQueue {
    inner: Arc<Inner>,
}

/// A [`Job`] that waits for its turn, perhaps for hours. What an upload sends is noted right away: later
/// somebody else may have put a link in its place.
enum Waiting {
    Upload { chosen: JoinHandle<Vec<Arc<Chosen>>>, remote_dir: String },
    Download { sources: Vec<String>, local_dir: PathBuf },
}

struct Inner {
    tx: mpsc::UnboundedSender<(u64, Waiting)>,
    next: AtomicU64,
    cancels: Cancels,
    ui: Arc<dyn TransferUi>,
    shut: watch::Sender<bool>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn label(names: Vec<String>) -> String {
    match names.len() {
        0 => String::new(),
        1 => names[0].clone(),
        n => format!("{} (+{})", names[0], n - 1),
    }
}

impl TransferQueue {
    /// Starts the worker task (needs a Tokio runtime).
    pub fn new(fs: Arc<dyn RemoteFs>, ui: Arc<dyn TransferUi>) -> TransferQueue {
        let (tx, rx) = mpsc::unbounded_channel();
        let (shut, shut_rx) = watch::channel(false);
        let cancels: Cancels = Arc::default();
        tokio::spawn(worker(fs, ui.clone(), rx, shut_rx, cancels.clone()));
        TransferQueue { inner: Arc::new(Inner { tx, next: AtomicU64::new(0), cancels, ui, shut }) }
    }

    /// Needs a Tokio runtime too.
    pub fn enqueue(&self, job: Job) -> u64 {
        let id = self.inner.next.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel: Arc<Cancel> = Arc::default();
        lock(&self.inner.cancels).insert(id, cancel.clone());
        let (direction, names) = match &job {
            Job::Upload { sources, .. } => {
                ("up", sources.iter().map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).collect())
            }
            Job::Download { sources, .. } => ("down", sources.iter().map(|s| path::file_name(s).to_string()).collect()),
        };
        self.inner.ui.event(TransferEvent::Queued { id, direction, label: label(names) });
        let job = match job {
            Job::Upload { sources, remote_dir } => {
                let look = move || sources.into_iter().take_while(|_| !cancel.is_set()).map(|p| Arc::new(Chosen::new(p))).collect();
                Waiting::Upload { chosen: tokio::task::spawn_blocking(look), remote_dir }
            }
            Job::Download { sources, local_dir } => Waiting::Download { sources, local_dir },
        };
        let _ = self.inner.tx.send((id, job));
        id
    }

    pub fn cancel(&self, id: u64) {
        if let Some(c) = lock(&self.inner.cancels).get(&id) {
            c.set();
        }
    }

    /// Cancel everything; the worker cleans up the running transfer and stops.
    pub fn shutdown(&self) {
        let _ = self.inner.shut.send(true);
        for c in lock(&self.inner.cancels).values() {
            c.set();
        }
    }
}

async fn worker(
    fs: Arc<dyn RemoteFs>,
    ui: Arc<dyn TransferUi>,
    mut rx: mpsc::UnboundedReceiver<(u64, Waiting)>,
    mut shut: watch::Receiver<bool>,
    cancels: Cancels,
) {
    loop {
        let (id, job) = tokio::select! {
            m = rx.recv() => match m {
                Some(m) => m,
                None => return,
            },
            _ = shut.changed() => return,
        };
        let cancel = lock(&cancels).get(&id).cloned().unwrap_or_default();
        let end = if cancel.is_set() {
            TransferEvent::Cancelled { id }
        } else {
            let mut run = Run {
                fs: fs.as_ref(),
                ui: ui.as_ref(),
                id,
                cancel: cancel.clone(),
                done: 0,
                total: 0,
                files: 0,
                skipped: 0,
                links: LinksOut::default(),
                last: None,
                room: TreeRoom::default(),
                sticky_dir: None,
                sticky_file: None,
                file: String::new(),
            };
            let r = match job {
                Waiting::Download { sources, local_dir } => run.download(sources, local_dir).await,
                Waiting::Upload { chosen, remote_dir } => tokio::select! {
                    biased;
                    _ = cancel.wait() => Err(Stop::Cancelled),
                    chosen = chosen => match chosen {
                        Ok(chosen) => run.upload(chosen, remote_dir).await,
                        Err(_) => Err(io_stop(LOCAL, "")),
                    },
                },
            };
            match r {
                Ok(()) => {
                    run.progress(true);
                    let LinksOut { count: links_out, names: link_names } = run.links;
                    TransferEvent::Finished { id, files: run.files, skipped: run.skipped, links_out, link_names }
                }
                Err(Stop::Cancelled) => TransferEvent::Cancelled { id },
                Err(Stop::Failed { code, file }) => TransferEvent::Failed { id, code: code.to_string(), file },
            }
        };
        lock(&cancels).remove(&id);
        ui.event(end);
    }
}

enum Stop {
    Cancelled,
    Failed { code: &'static str, file: Option<String> },
}

type R<T> = Result<T, Stop>;
type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A file or folder to transfer; `name` is already the (safe) target name. `access` is the
/// one on the server; not used for uploads.
enum Node<S> {
    File { src: S, name: String, size: u64, mtime: Option<i64>, access: Option<Access> },
    Dir { name: String, children: Vec<Node<S>>, access: Option<Access> },
}

impl<S> Node<S> {
    fn size(&self) -> u64 {
        match self {
            Node::File { size, .. } => *size,
            Node::Dir { children, .. } => children.iter().map(Node::size).sum(),
        }
    }
    fn files(&self) -> u32 {
        match self {
            Node::File { .. } => 1,
            Node::Dir { children, .. } => children.iter().map(Node::files).sum(),
        }
    }
}

/// Links in an uploaded folder to files outside it.
#[derive(Default)]
struct LinksOut {
    count: u32,
    names: Vec<String>,
}

impl LinksOut {
    /// `p` lies in the folder `root`; it is named from there on, with the name of `root`.
    fn add(&mut self, root: &Path, p: &Path) {
        self.count += 1;
        if self.names.len() < MAX_LINK_NAMES {
            let shown = root.parent().and_then(|above| p.strip_prefix(above).ok()).unwrap_or(p);
            self.names.push(shown.to_string_lossy().into_owned());
        }
    }
}

struct Run<'a> {
    fs: &'a dyn RemoteFs,
    ui: &'a dyn TransferUi,
    id: u64,
    cancel: Arc<Cancel>,
    done: u64,
    total: u64,
    files: u32,
    /// Everything left out, also `links`.
    skipped: u32,
    links: LinksOut,
    last: Option<Instant>,
    /// For the trees of a download, which are read completely before the first file.
    room: TreeRoom,
    /// "Apply to all" answers, kept apart: merging folders must not mean overwriting files.
    sticky_dir: Option<ConflictChoice>,
    sticky_file: Option<ConflictChoice>,
    /// Current file (for progress and errors).
    file: String,
}

fn remote_err(file: &str) -> impl Fn(FsError) -> Stop + '_ {
    move |e| Stop::Failed { code: e.code(), file: Some(file.to_string()) }
}

fn io_stop(code: &'static str, file: &str) -> Stop {
    Stop::Failed { code, file: Some(file.to_string()) }
}

const LOCAL: &str = "files.local_io";
const REMOTE: &str = "files.remote_io";

fn local_exists(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// A real directory (not a symlink or junction to one).
fn local_is_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

fn mtime_of(m: &std::fs::Metadata) -> Option<i64> {
    m.modified().ok()?.duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// Who may do what with the local file `p`, or with the one a link leads to.
#[cfg(unix)]
fn local_access(p: &Path) -> Option<Access> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some(Access { mode: m.mode() & 0o777, uid: Some(m.uid()), gid: Some(m.gid()) })
}
#[cfg(not(unix))]
fn local_access(_p: &Path) -> Option<Access> {
    None
}

/// Create the file `p` for a download; it must not exist. It allows no more than the server's file
/// (`remote`), whose group is another one than any group here, and than the local one it replaces
/// (`old`). The user can always read and write it, and a server never makes it a program.
#[cfg(unix)]
async fn create_local_file(p: &Path, remote: Option<Access>, old: Option<Access>) -> std::io::Result<tokio::fs::File> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let allowed = remote.map_or(0o666, Access::mode_for_another_group);
    let mode = |old: u32| (allowed & old & 0o666) | 0o600;
    let start = mode(old.map_or(0o666, Access::mode_for_another_group));
    let f = tokio::fs::OpenOptions::new().write(true).create_new(true).mode(start).open(p).await?;
    // Which group the file got is only known now. The one that `old` had may do what it could.
    if let Some(old) = old.filter(|o| mode(o.mode) != start) {
        if f.metadata().await.is_ok_and(|m| Some(m.gid()) == old.gid) {
            let _ = f.set_permissions(std::fs::Permissions::from_mode(mode(old.mode))).await;
        }
    }
    Ok(f)
}
#[cfg(not(unix))]
async fn create_local_file(p: &Path, _remote: Option<Access>, _old: Option<Access>) -> std::io::Result<tokio::fs::File> {
    tokio::fs::OpenOptions::new().write(true).create_new(true).open(p).await
}

/// A new local folder that allows no more than the server's (`remote`), as for a file.
#[cfg(unix)]
async fn create_local_dir(p: &Path, remote: Option<Access>) -> std::io::Result<()> {
    let mode = remote.map_or(0o777, Access::mode_for_another_group) | 0o700;
    tokio::fs::DirBuilder::new().mode(mode).create(p).await
}
#[cfg(not(unix))]
async fn create_local_dir(p: &Path, _remote: Option<Access>) -> std::io::Result<()> {
    tokio::fs::create_dir(p).await
}

/// The `i`-th hidden temp name for an upload to `name`: `.name.rmpart`, `.name.1.rmpart`, …
fn remote_part_name(mode: FsMode, name: &str, i: u32) -> String {
    if mode == FsMode::Scp {
        // `scp` writes to whatever has the name and follows a link there. So nobody may know the
        // name before the file exists: it is random and not looked up before (`ps` would show it).
        return path::random_part_name(name, "");
    }
    part_name(&format!(".{name}"), i)
}

/// What a walk over local sources leaves out.
#[derive(Default)]
struct LeftOut {
    skipped: u32,
    links: LinksOut,
}

/// Walk what the user chose (blocking); `p` is that or lies in it. Symlinks to files count as files,
/// unless they lead, or may lead, out of it; symlinks and junctions to directories are skipped (`std`
/// reports both as symlinks).
fn scan_local(chosen: &Chosen, p: &Path, cancel: &Cancel, left: &mut LeftOut, depth: usize) -> R<Option<Node<PathBuf>>> {
    if cancel.is_set() {
        return Err(Stop::Cancelled);
    }
    let Some(name) =
        p.file_name().and_then(|n| n.to_str()).filter(|n| valid_remote_name(n) && !cut_by_windows(n)).map(str::to_string)
    else {
        left.skipped += 1;
        return Ok(None);
    };
    if depth == 0 && chosen.moved().map_err(|_| io_stop(LOCAL, &name))? {
        left.links.add(p, p);
        left.skipped += 1;
        return Ok(None);
    }
    let md = std::fs::symlink_metadata(p).map_err(|_| io_stop(LOCAL, &name))?;
    if md.file_type().is_symlink() {
        // First where it leads, and only then what is there.
        match chosen.target(p).map(|(at, inside)| (std::fs::metadata(at), inside)) {
            Ok((Ok(t), true)) if t.is_file() => {
                return Ok(Some(Node::File { src: p.to_path_buf(), name, size: t.len(), mtime: mtime_of(&t), access: None }));
            }
            Ok((Ok(t), false)) if t.is_file() => left.links.add(&chosen.path, p),
            // It may be a file: RAK did not look.
            Err(e) if !is_gone(&e) => left.links.add(&chosen.path, p),
            _ => {}
        }
        left.skipped += 1;
        return Ok(None);
    }
    if md.is_file() {
        return Ok(Some(Node::File { src: p.to_path_buf(), name, size: md.len(), mtime: mtime_of(&md), access: None }));
    }
    if !md.is_dir() {
        left.skipped += 1;
        return Ok(None);
    }
    if depth >= MAX_DEPTH {
        return Err(io_stop("files.too_deep", &name));
    }
    let mut entries = Vec::new();
    for e in std::fs::read_dir(p).map_err(|_| io_stop(LOCAL, &name))?.flatten() {
        if is_plain_name(&e.file_name()) {
            entries.push(e.path());
        } else {
            left.skipped += 1;
        }
    }
    entries.sort();
    let mut children = Vec::new();
    for e in entries {
        if let Some(n) = scan_local(chosen, &e, cancel, left, depth + 1)? {
            children.push(n);
        }
    }
    Ok(Some(Node::Dir { name, children, access: None }))
}

impl<'a> Run<'a> {
    fn progress(&mut self, force: bool) {
        let now = Instant::now();
        if force || self.last.is_none_or(|l| now.duration_since(l) >= PROGRESS_EVERY) {
            self.last = Some(now);
            self.ui.event(TransferEvent::Progress {
                id: self.id,
                done_bytes: self.done,
                total_bytes: self.total,
                file: self.file.clone(),
            });
        }
    }

    fn check(&self) -> R<()> {
        if self.cancel.is_set() {
            Err(Stop::Cancelled)
        } else {
            Ok(())
        }
    }

    fn skip_node<S>(&mut self, n: &Node<S>) {
        self.skipped += n.files();
        self.done += n.size();
        self.progress(false);
    }

    /// Ask (or use the remembered "apply to all" answer). `Cancel` ends the job.
    async fn decide(&mut self, name: &str, is_dir: bool) -> R<ConflictChoice> {
        let remembered = if is_dir { self.sticky_dir } else { self.sticky_file };
        let choice = match remembered {
            Some(c) => c,
            None => {
                let cancel = self.cancel.clone();
                let a = tokio::select! {
                    _ = cancel.wait() => return Err(Stop::Cancelled),
                    a = self.ui.conflict(self.id, name, is_dir) => a,
                };
                if a.all {
                    if is_dir {
                        self.sticky_dir = Some(a.choice);
                    } else {
                        self.sticky_file = Some(a.choice);
                    }
                }
                a.choice
            }
        };
        if choice == ConflictChoice::Cancel {
            return Err(Stop::Cancelled);
        }
        Ok(choice)
    }

    /// Copy until EOF, honouring cancel, counting progress.
    async fn copy(
        &mut self,
        r: &mut (dyn AsyncRead + Send + Unpin),
        w: &mut (dyn AsyncWrite + Send + Unpin),
        read_code: &'static str,
        write_code: &'static str,
    ) -> R<()> {
        let cancel = self.cancel.clone();
        let mut buf = vec![0u8; BUF];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel.wait() => return Err(Stop::Cancelled),
                n = r.read(&mut buf) => n.map_err(|_| io_stop(read_code, &self.file))?,
            };
            if n == 0 {
                return Ok(());
            }
            tokio::select! {
                biased;
                _ = cancel.wait() => return Err(Stop::Cancelled),
                res = w.write_all(&buf[..n]) => res.map_err(|_| io_stop(write_code, &self.file))?,
            }
            self.done += n as u64;
            self.progress(false);
        }
    }

    // ----- download --------------------------------------------------------------------

    fn scan_remote(&mut self, remote: String, e: Entry, depth: usize) -> BoxFut<'_, R<Option<Node<String>>>> {
        Box::pin(async move {
            self.check()?;
            let Some(name) = sanitize_local_name(&e.name) else {
                self.skipped += 1;
                return Ok(None);
            };
            match e.kind {
                EntryKind::File => {
                    Ok(Some(Node::File { src: remote, name, size: e.size, mtime: e.modified, access: Access::of(&e) }))
                }
                EntryKind::Symlink if e.link_target_kind == Some(EntryKind::File) => {
                    let t = self.fs.stat(&remote).await.map_err(remote_err(&e.name))?;
                    Ok(Some(Node::File { src: remote, name, size: t.size, mtime: t.modified, access: Access::of(&t) }))
                }
                EntryKind::Dir => {
                    if depth >= MAX_DEPTH {
                        return Err(io_stop("files.too_deep", &e.name));
                    }
                    let list = self.fs.list(&remote).await.map_err(remote_err(&e.name))?;
                    // The whole tree is too large, not this folder of it.
                    self.room = self.room.with(&remote, &list).map_err(remote_err(&self.file))?;
                    let mut children = Vec::new();
                    for c in list {
                        if !valid_remote_name(&c.name) {
                            // a path, not a name: never join it
                            self.skipped += 1;
                            continue;
                        }
                        let child = path::join(&remote, &c.name);
                        if let Some(n) = self.scan_remote(child, c, depth + 1).await? {
                            children.push(n);
                        }
                    }
                    Ok(Some(Node::Dir { name, children, access: Access::of(&e) }))
                }
                // directory symlinks, dangling links, devices, sockets
                _ => {
                    self.skipped += 1;
                    Ok(None)
                }
            }
        })
    }

    async fn download(&mut self, sources: Vec<String>, local_dir: PathBuf) -> R<()> {
        let mut nodes = Vec::new();
        for s in sources {
            self.file = path::file_name(&s).to_string();
            let e = self.fs.lstat(&s).await.map_err(remote_err(&self.file))?;
            if let Some(n) = self.scan_remote(s, e, 0).await? {
                nodes.push(n);
            }
        }
        self.total = nodes.iter().map(Node::size).sum();
        for n in &nodes {
            self.down_node(n, &local_dir).await?;
        }
        Ok(())
    }

    fn free_local(dir: &Path, name: &str) -> Option<String> {
        (1..=MAX_KEEP_BOTH).map(|i| keep_both_name(name, i)).find(|c| !local_exists(&dir.join(c)))
    }

    fn down_node<'b>(&'b mut self, n: &'b Node<String>, dir: &'b Path) -> BoxFut<'b, R<()>> {
        Box::pin(async move {
            self.check()?;
            match n {
                Node::Dir { name, children, access } => {
                    self.file = name.clone();
                    let mut target = dir.join(name);
                    let mut merge = false;
                    if local_exists(&target) {
                        match self.decide(name, true).await? {
                            ConflictChoice::Skip => {
                                self.skip_node(n);
                                return Ok(());
                            }
                            ConflictChoice::Overwrite if local_is_dir(&target) => merge = true,
                            ConflictChoice::Overwrite => return Err(io_stop("files.exists", name)),
                            _ => {
                                let free = Self::free_local(dir, name).ok_or_else(|| io_stop("files.exists", name))?;
                                target = dir.join(free);
                            }
                        }
                    }
                    if !merge {
                        create_local_dir(&target, *access).await.map_err(|_| io_stop(LOCAL, name))?;
                    }
                    for c in children {
                        self.down_node(c, &target).await?;
                    }
                    Ok(())
                }
                Node::File { src, name, size, mtime, access } => {
                    self.file = name.clone();
                    let mut target = dir.join(name);
                    let mut old = None;
                    if local_exists(&target) {
                        match self.decide(name, false).await? {
                            ConflictChoice::Skip => {
                                self.skip_node(n);
                                return Ok(());
                            }
                            ConflictChoice::Overwrite if local_is_dir(&target) => return Err(io_stop("files.exists", name)),
                            ConflictChoice::Overwrite => old = local_access(&target),
                            _ => {
                                let free = Self::free_local(dir, name).ok_or_else(|| io_stop("files.exists", name))?;
                                target = dir.join(free);
                            }
                        }
                    }
                    debug_assert!(target.starts_with(dir));
                    self.download_file(src, &target, *size, *mtime, *access, old).await?;
                    self.files += 1;
                    Ok(())
                }
            }
        })
    }

    /// Create a new part file next to `target` (`name.rmpart`, `name.1.rmpart`, …); never
    /// opens an existing file, so nothing of the user's is truncated or later deleted.
    async fn create_local_part(&self, target: &Path, remote: Option<Access>, old: Option<Access>) -> R<(PathBuf, tokio::fs::File)> {
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        for i in 0..MAX_KEEP_BOTH {
            let part = target.with_file_name(part_name(&name, i));
            match create_local_file(&part, remote, old).await {
                Ok(f) => return Ok((part, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(io_stop(LOCAL, &self.file)),
            }
        }
        Err(io_stop("files.exists", &self.file))
    }

    async fn download_file(
        &mut self,
        remote: &str,
        target: &Path,
        _size: u64,
        mtime: Option<i64>,
        access: Option<Access>,
        old: Option<Access>,
    ) -> R<()> {
        let mut reader = self.fs.open_read(remote).await.map_err(remote_err(&self.file.clone()))?;
        let (part, mut f) = self.create_local_part(target, access, old).await?;
        let r: R<()> = async {
            self.copy(&mut reader, &mut f, REMOTE, LOCAL).await?;
            f.flush().await.map_err(|_| io_stop(LOCAL, &self.file))?;
            let f = f.into_std().await;
            if let Some(t) = mtime.and_then(|t| u64::try_from(t).ok()) {
                let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(t));
            }
            drop(f);
            tokio::fs::rename(&part, target).await.map_err(|_| io_stop(LOCAL, &self.file))
        }
        .await;
        if r.is_err() {
            let _ = tokio::fs::remove_file(&part).await;
        }
        r
    }

    // ----- upload ----------------------------------------------------------------------

    /// Work on the local disk, which may hang (a network drive): a cancelled upload does not wait for it.
    async fn on_disk<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> R<T> {
        tokio::select! {
            biased;
            _ = self.cancel.wait() => Err(Stop::Cancelled),
            done = tokio::task::spawn_blocking(work) => done.map_err(|_| io_stop(LOCAL, &self.file)),
        }
    }

    /// `remote_dir`: as the server resolved it, so without links. If there is one by now, somebody has
    /// put it there since the user saw the folder.
    async fn upload(&mut self, chosen: Vec<Arc<Chosen>>, remote_dir: String) -> R<()> {
        let cancel = self.cancel.clone();
        let scan = move || {
            let mut left = LeftOut::default();
            let mut nodes = Vec::new();
            for c in chosen {
                if let Some(n) = scan_local(&c, &c.path, &cancel, &mut left, 0)? {
                    nodes.push((c, n));
                }
            }
            Ok::<_, Stop>((nodes, left))
        };
        let (nodes, left) = self.on_disk(scan).await??;
        self.skipped += left.skipped;
        self.links = left.links;
        self.total = nodes.iter().map(|(_, n)| n.size()).sum();
        for (chosen, n) in &nodes {
            self.up_node(chosen, n, &remote_dir).await?;
        }
        Ok(())
    }

    /// What has the name `target` in the folder `dir`. Fails if `dir` itself now leads elsewhere.
    async fn look(&self, dir: &str, target: &str) -> R<Option<Entry>> {
        let (there, in_place) = ask_both(self.fs, self.fs.lstat(target), still_in_place(self.fs, dir)).await;
        in_place.map_err(remote_err(path::file_name(dir)))?;
        match there {
            Ok(e) => Ok(Some(e)),
            Err(FsError::NotFound) => Ok(None),
            Err(e) => Err(remote_err(&self.file)(e)),
        }
    }

    /// A free path in `dir` for a second `name`.
    async fn free_remote(&self, dir: &str, name: &str) -> R<String> {
        for i in 1..=MAX_KEEP_BOTH {
            let c = path::join(dir, &keep_both_name(name, i));
            if self.look(dir, &c).await?.is_none() {
                return Ok(c);
            }
        }
        Err(io_stop("files.exists", name))
    }

    /// `n` is what the user chose, or lies in it. `dir` is a path without links. Whoever may write there
    /// can put a link in place of a folder: so each step first asks whether `dir` still is where it was.
    fn up_node<'b>(&'b mut self, chosen: &'b Arc<Chosen>, n: &'b Node<PathBuf>, dir: &'b str) -> BoxFut<'b, R<()>> {
        Box::pin(async move {
            self.check()?;
            match n {
                Node::Dir { name, children, .. } => {
                    self.file = name.clone();
                    let mut target = path::join(dir, name);
                    let mut merge = false;
                    if let Some(existing) = self.look(dir, &target).await? {
                        match self.decide(name, true).await? {
                            ConflictChoice::Skip => {
                                self.skip_node(n);
                                return Ok(());
                            }
                            ConflictChoice::Overwrite if existing.kind == EntryKind::Dir => merge = true,
                            ConflictChoice::Overwrite => return Err(io_stop("files.exists", name)),
                            _ => target = self.free_remote(dir, name).await?,
                        }
                    }
                    if !merge {
                        self.fs.mkdir(&target).await.map_err(remote_err(name))?;
                    }
                    let target = open_folder(self.fs, dir, &target).await.map_err(remote_err(name))?;
                    for c in children {
                        self.up_node(chosen, c, &target).await?;
                    }
                    Ok(())
                }
                Node::File { src, name, size, mtime, .. } => {
                    self.file = name.clone();
                    let mut target = path::join(dir, name);
                    let mut replaces = None;
                    if let Some(mut existing) = self.look(dir, &target).await? {
                        let asks = self.sticky_file.is_none();
                        let before = if asks { Some(self.access_of(&target, &existing).await) } else { None };
                        match self.decide(name, false).await? {
                            ConflictChoice::Skip => {
                                self.skip_node(n);
                                return Ok(());
                            }
                            ConflictChoice::Overwrite => {
                                // The question may have been open for hours. A file that is gone by now
                                // was still as private as it was.
                                if asks {
                                    existing = self.look(dir, &target).await?.unwrap_or(existing);
                                }
                                if self.never_replaced(&existing) {
                                    return Err(io_stop("files.exists", name));
                                }
                                replaces = self.access_of(&target, &existing).await?;
                                if let Some(before) = before {
                                    replaces = Access::both(before?, replaces);
                                }
                            }
                            _ => target = self.free_remote(dir, name).await?,
                        }
                    }
                    match self.open_local(chosen, src).await? {
                        Some(f) => {
                            self.upload_file(f, &target, *size, *mtime, replaces).await?;
                            self.files += 1;
                        }
                        None => {
                            self.links.add(&chosen.path, src);
                            self.skip_node(n);
                        }
                    }
                    Ok(())
                }
            }
        })
    }

    /// [`Chosen::open`].
    async fn open_local(&self, chosen: &Arc<Chosen>, src: &Path) -> R<Option<tokio::fs::File>> {
        let (chosen, src) = (chosen.clone(), src.to_path_buf());
        match self.on_disk(move || chosen.open(&src)).await? {
            Ok(f) => Ok(f.map(tokio::fs::File::from_std)),
            Err(_) => Err(io_stop(LOCAL, &self.file)),
        }
    }

    /// A folder, and over SCP a link to one too: [`RemoteFs::replace`] would refuse it, but only
    /// after the whole file was sent.
    fn never_replaced(&self, existing: &Entry) -> bool {
        let linked = self.fs.mode() == FsMode::Scp && existing.link_target_kind == Some(EntryKind::Dir);
        existing.kind == EntryKind::Dir || linked
    }

    /// The access that a file in place of `existing` gets: the same, or for a link what the file it
    /// leads to allows in its folders. `None` = the server's default, as for any new file.
    async fn access_of(&self, target: &str, existing: &Entry) -> R<Option<Access>> {
        if existing.kind != EntryKind::Symlink {
            return Ok(Access::of(existing).and_then(|a| a.in_place_of(existing)));
        }
        match self.fs.stat(target).await {
            // Leads to no file (some `ls` show a dangling link itself): nothing to protect.
            Ok(t) if matches!(t.kind, EntryKind::Dir | EntryKind::Symlink) => Ok(None),
            Err(FsError::NotFound) => Ok(None),
            Ok(t) => match Access::of(&t) {
                Some(access) => Ok(self.outside_its_folders(access, target).await?.in_place_of(&t)),
                None => Ok(None),
            },
            Err(e) => Err(remote_err(&self.file)(e)),
        }
    }

    /// `access` of the file behind the link `link`, for a new file in the link's own place: without
    /// what the folders of the old file did not allow. Those that the link lies in as well protect
    /// the new file too. One that cannot be checked counts as closed.
    async fn outside_its_folders(&self, mut access: Access, link: &str) -> R<Access> {
        const CLOSED: Access = Access { mode: 0, uid: None, gid: None };
        let here = self.fs.canonicalize(&path::parent(link)).await;
        let (Ok(here), Ok(file)) = (here, self.fs.real_path(link).await) else { return Ok(access.outside(CLOSED)) };
        let mut dir = path::parent(&file);
        while !path::is_within(&here, &dir) {
            self.check()?;
            let folder = self.fs.lstat(&dir).await.ok().filter(|e| e.kind == EntryKind::Dir);
            access = access.outside(folder.and_then(|e| Access::of(&e)).unwrap_or(CLOSED));
            dir = path::parent(&dir);
        }
        Ok(access)
    }

    /// The file at `target`, which `w` will replace, had the access `then`. If somebody has restricted
    /// it since, `w` must not allow more either.
    async fn follow_access(&self, w: &mut Writer, target: &str, then: Access) -> R<()> {
        let there = match self.fs.lstat(target).await {
            Ok(there) => there,
            Err(FsError::NotFound) => return Ok(()),
            Err(e) => return Err(remote_err(&self.file)(e)),
        };
        let Some(now) = self.access_of(target, &there).await? else { return Ok(()) };
        let least = then.and(now);
        // Over SCP the new file belongs to RAK's login in any case.
        if least.mode == then.mode && (least.uid == then.uid || self.fs.mode() == FsMode::Scp) {
            return Ok(());
        }
        w.set_access(least).await.map_err(|_| io_stop("files.access_changed", &self.file))
    }

    /// Create a new hidden temp file next to `target`; never opens a file or link that is there.
    async fn create_remote_part(&self, target: &str, size: u64, replaces: Option<Access>) -> R<(String, Writer)> {
        let (dir, name) = (path::parent(target), path::file_name(target));
        for i in 0..MAX_KEEP_BOTH {
            let part = path::join(&dir, &remote_part_name(self.fs.mode(), name, i));
            match self.fs.open_write(&part, size, replaces).await {
                Ok(w) => return Ok((part, w)),
                Err(FsError::Exists) => {}
                // SFTP does not say why. What had the name may be gone again: try one more.
                Err(FsError::Io(_)) if i == 0 => {}
                Err(e) => return Err(remote_err(&self.file)(e)),
            }
        }
        Err(io_stop("files.exists", &self.file))
    }

    /// Upload to a hidden temp file and rename it onto `target` only when complete, so
    /// an interrupted upload (cancel, closed tab, lost connection, quit) never leaves a
    /// truncated file under the real name, and an overwritten original survives. If the server
    /// ends up with both under other names, both stay.
    async fn upload_file(
        &mut self,
        mut f: tokio::fs::File,
        target: &str,
        size: u64,
        mtime: Option<i64>,
        replaces: Option<Access>,
    ) -> R<()> {
        let (part, w) = self.create_remote_part(target, size, replaces).await?;
        let sent: R<()> = async {
            let mut w = w;
            self.copy(&mut f, &mut w, LOCAL, REMOTE).await?;
            let cancel = self.cancel.clone();
            let finish = async {
                if let Some(t) = mtime {
                    let _ = w.set_modified(t).await;
                }
                // Over SCP the new file can only be refused. That has time until it is sent: some
                // servers allow no second session meanwhile.
                let scp = self.fs.mode() == FsMode::Scp;
                if let Some(then) = replaces.filter(|_| !scp) {
                    self.follow_access(&mut w, target, then).await?;
                }
                w.shutdown().await.map_err(|_| io_stop(REMOTE, &self.file))?;
                if let Some(then) = replaces.filter(|_| scp) {
                    self.follow_access(&mut w, target, then).await?;
                }
                Ok(())
            };
            tokio::select! {
                biased;
                _ = cancel.wait() => return Err(Stop::Cancelled),
                res = finish => res?,
            }
            drop(w);
            self.check()
        }
        .await;
        let commit = async {
            still_in_place(self.fs, &path::parent(target)).await?;
            self.fs.replace(&part, target).await
        };
        let r = match sent {
            Ok(()) => match commit.await {
                // The part file may be the only one with the new content.
                Err(FsError::BothKept { old, new }) => return Err(io_stop("files.both_kept", &format!("{old}, {new}"))),
                r => r.map_err(remote_err(&self.file)),
            },
            stopped => stopped,
        };
        if r.is_err() {
            let _ = self.fs.remove_file(&part).await;
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::memfs::MemFs;
    use crate::files::path::PART_SUFFIX;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct TestUi {
        events: Mutex<Vec<TransferEvent>>,
        answers: Mutex<VecDeque<ConflictAnswer>>,
        asked: Mutex<Vec<String>>,
    }

    impl TestUi {
        fn with_answers(a: Vec<ConflictAnswer>) -> Arc<TestUi> {
            Arc::new(TestUi { answers: Mutex::new(a.into()), ..Default::default() })
        }
        fn events(&self) -> Vec<TransferEvent> {
            self.events.lock().unwrap().clone()
        }
        fn end_of(&self, id: u64) -> Option<TransferEvent> {
            self.events().into_iter().find(|e| match e {
                TransferEvent::Finished { id: i, .. } | TransferEvent::Failed { id: i, .. } | TransferEvent::Cancelled { id: i } => {
                    *i == id
                }
                _ => false,
            })
        }
        async fn wait_end(&self, id: u64) -> TransferEvent {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(e) = self.end_of(id) {
                    return e;
                }
                assert!(tokio::time::Instant::now() < deadline, "transfer {id} did not end: {:?}", self.events());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        async fn wait_progress(&self, id: u64) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while !self
                .events()
                .iter()
                .any(|e| matches!(e, TransferEvent::Progress { id: i, done_bytes, .. } if *i == id && *done_bytes > 0))
            {
                assert!(tokio::time::Instant::now() < deadline, "no progress");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    #[async_trait]
    impl TransferUi for TestUi {
        fn event(&self, e: TransferEvent) {
            self.events.lock().unwrap().push(e);
        }
        async fn conflict(&self, _transfer: u64, name: &str, _is_dir: bool) -> ConflictAnswer {
            self.asked.lock().unwrap().push(name.to_string());
            let next = self.answers.lock().unwrap().pop_front();
            match next {
                Some(a) => a,
                None => std::future::pending().await,
            }
        }
    }

    fn answer(choice: ConflictChoice, all: bool) -> ConflictAnswer {
        ConflictAnswer { choice, all }
    }

    fn queue(fs: &MemFs, ui: &Arc<TestUi>) -> TransferQueue {
        TransferQueue::new(Arc::new(fs.clone()), ui.clone())
    }

    /// The links that an upload left out because they lead out of its folder.
    fn links_out(e: &TransferEvent) -> (u32, Vec<String>) {
        match e {
            TransferEvent::Finished { links_out, link_names, .. } => {
                (*links_out, link_names.iter().map(|n| n.replace('\\', "/")).collect())
            }
            other => panic!("expected Finished, got {other:?}"),
        }
    }

    /// `false`: Windows did not let this account make a link.
    #[must_use]
    fn link(link: &std::path::Path, to: impl AsRef<std::path::Path>) -> bool {
        #[cfg(unix)]
        return std::os::unix::fs::symlink(to, link).map(|()| true).unwrap();
        #[cfg(windows)]
        {
            let dir = link.parent().unwrap().join(&to).is_dir();
            let made = if dir { std::os::windows::fs::symlink_dir(to, link) } else { std::os::windows::fs::symlink_file(to, link) };
            if made.is_err() {
                println!("skipped: no right to make links");
            }
            made.is_ok()
        }
    }

    fn finished(e: TransferEvent) -> (u32, u32) {
        match e {
            TransferEvent::Finished { files, skipped, .. } => (files, skipped),
            other => panic!("expected Finished, got {other:?}"),
        }
    }

    fn all_files(dir: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        for e in walk(dir) {
            out.push(e.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/"));
        }
        out.sort();
        out
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.push(p.clone());
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
        out
    }

    #[tokio::test]
    async fn download_tree_preserves_structure_and_mtime() {
        let fs = MemFs::new();
        fs.v().put("/d/a.txt", b"hello", 0o644);
        fs.v().put("/d/sub/b.bin", &[7u8; 300_000], 0o644);
        fs.v().set_mtime("/d/a.txt", 1_600_000_000).unwrap();
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (2, 0));
        assert_eq!(all_files(local.path()), ["d", "d/a.txt", "d/sub", "d/sub/b.bin"]);
        assert_eq!(std::fs::read(local.path().join("d/a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(local.path().join("d/sub/b.bin")).unwrap(), vec![7u8; 300_000]);
        let mtime = std::fs::metadata(local.path().join("d/a.txt")).unwrap().modified().unwrap();
        assert_eq!(mtime.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), 1_600_000_000);
        assert!(matches!(ui.events()[0], TransferEvent::Queued { id: i, direction: "down", .. } if i == id));
    }

    #[cfg(unix)]
    fn mode_of(p: &std::path::Path) -> u32 {
        std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(p).unwrap()) & 0o7777
    }

    /// `want` for files or folders, less the umask of whoever runs the tests.
    #[cfg(unix)]
    fn with_umask(want: u32) -> u32 {
        let probe = tempfile::tempdir().unwrap();
        std::fs::create_dir(probe.path().join("d")).unwrap();
        want & mode_of(&probe.path().join("d"))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_allows_no_more_than_the_file_on_the_server() {
        let fs = MemFs::new();
        let files = [
            (0o600, 0o600),
            // The group on the server is not the one here, which has other members.
            (0o640, 0o600),
            (0o660, 0o600),
            (0o644, 0o644),
            (0o664, 0o644),
            (0o666, 0o666),
            (0o400, 0o600),
            (0, 0o600),
            // never a program, and nothing special
            (0o755, 0o644),
            (0o6755, 0o644),
        ];
        for (mode, _) in files {
            fs.v().put(&format!("/d/{mode:o}"), b"x", mode);
        }
        fs.v().symlink("/d/link", "/d/600").unwrap();
        // The user can always write into a downloaded folder.
        let folders = [("open", 0o777, 0o777), ("group", 0o2750, 0o700), ("private", 0o700, 0o700), ("read-only", 0o555, 0o755)];
        for (name, mode, _) in folders {
            fs.v().put(&format!("/d/{name}/f"), b"x", 0o600);
            fs.v().set_access(&format!("/d/{name}"), mode, (1000, 1000)).unwrap();
        }
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (15, 0));
        for (mode, want) in files {
            assert_eq!(mode_of(&local.path().join(format!("d/{mode:o}"))), with_umask(want), "{mode:o}");
        }
        assert_eq!(mode_of(&local.path().join("d/link")), 0o600);
        for (name, mode, want) in folders {
            assert_eq!(mode_of(&local.path().join("d").join(name)), with_umask(want), "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_private_file_is_private_while_it_is_downloaded() {
        let fs = MemFs::new();
        fs.v().put("/key", &vec![1u8; 50 * 1024 * 1024], 0o600);
        fs.knobs.lock().unwrap().delay = Some(Duration::from_millis(2));
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/key".into()], local_dir: local.path().to_path_buf() });
        ui.wait_progress(id).await;
        assert_eq!(mode_of(&local.path().join("key.rmpart")), 0o600);
        q.cancel(id);
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
        assert!(all_files(local.path()).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_overwritten_local_file_keeps_the_stricter_mode() {
        use std::os::unix::fs::PermissionsExt;
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        for (old, remote, want) in [
            (0o600, 0o644, 0o600),
            (0o644, 0o600, 0o600),
            (0o640, 0o604, 0o600),
            (0o400, 0o644, 0o600),
            (0o644, 0o644, 0o644),
            (0o755, 0o644, 0o644),
        ] {
            for linked in [false, true] {
                let (target, behind) = (local.path().join("f"), local.path().join("behind"));
                let _ = (std::fs::remove_file(&target), std::fs::remove_file(&behind));
                let there = if linked { &behind } else { &target };
                std::fs::write(there, b"old").unwrap();
                std::fs::set_permissions(there, std::fs::Permissions::from_mode(old)).unwrap();
                if linked {
                    std::os::unix::fs::symlink(&behind, &target).unwrap();
                }
                fs.v().put("/r/f", b"new", remote);
                let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, false)]);
                let q = queue(&fs, &ui);
                let id = q.enqueue(Job::Download { sources: vec!["/r/f".into()], local_dir: local.path().to_path_buf() });
                assert_eq!(finished(ui.wait_end(id).await), (1, 0));
                assert_eq!(std::fs::read(&target).unwrap(), b"new");
                assert_eq!(mode_of(&target), with_umask(want), "{old:o} replaced by {remote:o}, linked={linked}");
            }
        }
    }

    /// The new file has the user's group or the folder's, not always the one of the old file.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_overwritten_local_file_keeps_the_rights_of_its_group_only_for_that_group() {
        use std::os::unix::fs::PermissionsExt;
        let local = tempfile::tempdir().unwrap();
        let old = local.path().join("old");
        std::fs::write(&old, b"old").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o640)).unwrap();
        let same = local_access(&old).unwrap();
        let other = Access { gid: same.gid.map(|g| g + 1), ..same };
        let remote = |mode| Some(Access { mode, uid: Some(0), gid: Some(0) });
        for (i, (remote, old, want)) in
            [(remote(0o644), same, 0o640), (remote(0o644), other, 0o600), (remote(0o640), same, 0o600), (None, same, 0o640)]
                .into_iter()
                .enumerate()
        {
            let new = local.path().join(i.to_string());
            create_local_file(&new, remote, Some(old)).await.unwrap();
            assert_eq!(mode_of(&new), want, "case {i}");
        }
    }

    /// Not every server tells the mode; then a file is as open as any other new one.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_without_a_mode_gets_the_default() {
        let fs = MemFs::new();
        fs.v().put("/d/f", b"x", 0o600);
        fs.knobs.lock().unwrap().made_up = Some(|_| {
            vec![Entry {
                name: "f".into(),
                kind: EntryKind::File,
                size: 1,
                modified: None,
                mode: None,
                link_target_kind: None,
                uid: None,
                gid: None,
            }]
        });
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(mode_of(&local.path().join("d/f")), with_umask(0o666));
    }

    #[tokio::test]
    async fn upload_tree_creates_dirs_and_files() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let src = local.path().join("proj");
        std::fs::create_dir_all(src.join("src")).unwrap();
        std::fs::write(src.join("README.md"), b"readme").unwrap();
        std::fs::write(src.join("src/main.rs"), b"fn main() {}").unwrap();
        std::fs::write(local.path().join("single.txt"), b"one").unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![src, local.path().join("single.txt")], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (3, 0));
        let v = fs.v();
        assert_eq!(v.read("/home/u/proj/README.md").unwrap(), b"readme");
        assert_eq!(v.read("/home/u/proj/src/main.rs").unwrap(), b"fn main() {}");
        assert_eq!(v.read("/home/u/single.txt").unwrap(), b"one");
    }

    /// A folder that somebody prepared must not send the user's own files along.
    #[tokio::test]
    async fn links_out_of_an_uploaded_folder_are_left_out_and_named() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        for (file, text) in [("id_rsa", "secret"), ("proj/a.txt", "a"), ("proj/sub/b.txt", "b"), ("proj-old/c.txt", "c")] {
            std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
            std::fs::write(at(file), text).unwrap();
        }
        let links = [
            // Stay in the folder.
            ("proj/current", "a.txt".into()),
            ("proj/sub/up", at("proj/a.txt")),
            // Lead out: straight, relative, over another link, into a folder whose name starts the same.
            ("proj/key", at("id_rsa")),
            ("proj/old", at("proj-old/c.txt")),
            ("proj/sub/deep", ["..", "..", "id_rsa"].iter().collect()),
            ("proj/to-key", "key".into()),
            // No file at all.
            ("proj/dir", at("proj-old")),
            ("proj/nothing", "missing".into()),
        ];
        if !links.iter().all(|(l, to)| link(&at(l), to)) {
            return;
        }
        // RAK does not ask whether to overwrite what it leaves out.
        fs.v().put("/home/u/proj/key", b"theirs", 0o644);
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, true)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![at("proj")], remote_dir: "/home/u".into() });
        let end = ui.wait_end(id).await;
        assert_eq!(*ui.asked.lock().unwrap(), ["proj"]);
        let left = ["proj/key", "proj/old", "proj/sub/deep", "proj/to-key"];
        assert_eq!(links_out(&end), (4, left.map(String::from).to_vec()));
        assert_eq!(finished(end), (4, 6));
        assert_eq!(remote_names(&fs, "/home/u/proj"), ["a.txt", "current", "key", "sub"]);
        assert_eq!(fs.v().read("/home/u/proj/key").unwrap(), b"theirs");
        assert_eq!(remote_names(&fs, "/home/u/proj/sub"), ["b.txt", "up"]);
        assert_eq!(fs.v().read("/home/u/proj/current").unwrap(), b"a");
    }

    /// Merely looking at a file on another computer connects to it, and Windows signs in there. Here an
    /// automounter would connect. RAK names such links without having looked: nothing is there, and a
    /// link that leads nowhere is not named.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn links_to_another_computer_are_left_out_without_a_look() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        std::fs::create_dir_all(at("proj/sub")).unwrap();
        std::fs::write(at("proj/a"), "a").unwrap();
        let up = "../".repeat(40);
        let links = [
            ("way", "/net/host.example/share".into()),
            ("proj/b-straight", "/net/host.example/share/x".into()),
            ("proj/c-over-a-link", "b-straight".into()),
            ("proj/d-over-a-link-outside", "../way/x".into()),
            ("proj/e-relative", format!("{up}net/host.example/x")),
            ("proj/sub/f", "/Network/Servers/host.example/x".into()),
            ("proj/g-nowhere", "/nothing/net/x".into()),
            ("proj/h-loop", "h-loop".into()),
        ];
        for (l, to) in &links {
            assert!(link(&at(l), to));
        }
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let end = ui.wait_end(q.enqueue(Job::Upload { sources: vec![at("proj")], remote_dir: "/home/u".into() })).await;
        let named = ["b-straight", "c-over-a-link", "d-over-a-link-outside", "e-relative", "sub/f"];
        assert_eq!(links_out(&end), (5, named.map(|n| format!("proj/{n}")).to_vec()));
        assert_eq!(finished(end), (1, 7));
    }

    /// Whoever chooses a link by itself wants the file behind it. A folder may be reached over one, too.
    #[tokio::test]
    async fn a_chosen_link_and_a_folder_behind_a_link_are_uploaded() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        std::fs::create_dir_all(at("real/proj")).unwrap();
        std::fs::write(at("real/proj/a.txt"), "a").unwrap();
        std::fs::write(at("notes.txt"), "notes").unwrap();
        let links = [("chosen", "notes.txt"), ("way", "real"), ("real/proj/current", "a.txt")];
        if !links.iter().all(|(l, to)| link(&at(l), to)) {
            return;
        }
        let ui = Arc::new(TestUi::default());
        let sources = vec![at("chosen"), at("way").join("proj")];
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() });
        let end = ui.wait_end(id).await;
        assert_eq!(links_out(&end), (0, vec![]));
        assert_eq!(finished(end), (3, 0));
        assert_eq!(fs.v().read("/home/u/chosen").unwrap(), b"notes");
        assert_eq!(fs.v().read("/home/u/proj/current").unwrap(), b"a");
    }

    /// Answers the first question only after `then` has run.
    struct Meanwhile<F>(Arc<TestUi>, F);

    #[async_trait]
    impl<F: Fn() + Send + Sync + 'static> TransferUi for Meanwhile<F> {
        fn event(&self, e: TransferEvent) {
            self.0.event(e);
        }
        async fn conflict(&self, _transfer: u64, _name: &str, _is_dir: bool) -> ConflictAnswer {
            (self.1)();
            answer(ConflictChoice::Overwrite, true)
        }
    }

    /// The folder is read before the first file is sent, and a question can stay open for hours.
    #[tokio::test]
    async fn a_link_put_into_the_folder_during_the_upload_is_left_out_too() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        for (file, text) in [("ssh/id_rsa", "secret"), ("proj/a", "a"), ("proj/b", "b"), ("proj/sub/id_rsa", "mine"), ("proj/z", "z")]
        {
            std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
            std::fs::write(at(file), text).unwrap();
        }
        if !link(&at("probe"), "ssh") {
            return;
        }
        fs.v().put("/home/u/proj/a", b"old", 0o644);
        let (b, sub, secrets) = (at("proj/b"), at("proj/sub"), at("ssh"));
        let swap = move || {
            std::fs::remove_file(&b).unwrap();
            std::fs::remove_dir_all(&sub).unwrap();
            assert!(link(&b, secrets.join("id_rsa")) && link(&sub, &secrets));
        };
        let ui = Arc::new(TestUi::default());
        let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
        // The first question is about the folder itself.
        let id = q.enqueue(Job::Upload { sources: vec![at("proj")], remote_dir: "/home/u".into() });
        let end = ui.wait_end(id).await;
        assert_eq!(links_out(&end), (2, vec!["proj/b".into(), "proj/sub/id_rsa".into()]));
        assert_eq!(finished(end), (2, 2));
        assert_eq!(remote_names(&fs, "/home/u/proj"), ["a", "sub", "z"]);
        assert!(remote_names(&fs, "/home/u/proj/sub").is_empty());
    }

    /// The same for what the user chose, and for a folder above it.
    #[tokio::test]
    async fn a_link_put_in_place_of_what_was_chosen_during_the_upload_is_left_out() {
        for (moved, left) in [("share/proj", "proj/id_rsa"), ("share", "proj/id_rsa"), ("share/note", "note")] {
            let fs = MemFs::new();
            let local = tempfile::tempdir().unwrap();
            let at = |p: &str| local.path().join(p);
            let files = ["first", "home/id_rsa", "home/proj/id_rsa", "home/note", "share/proj/id_rsa", "share/note"];
            for file in files {
                std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
                std::fs::write(at(file), file.split('/').next().unwrap()).unwrap();
            }
            if !link(&at("probe"), "first") {
                return;
            }
            fs.v().put("/home/u/first", b"old", 0o644);
            let (from, aside) = (at(moved), at("aside"));
            // "share" itself becomes a link to "home", what lies in it one to its namesake there.
            let to = if moved == "share" { at("home") } else { at("home").join(at(moved).file_name().unwrap()) };
            let swap = move || {
                std::fs::rename(&from, &aside).unwrap();
                assert!(link(&from, &to));
            };
            let ui = Arc::new(TestUi::default());
            let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
            let sources = ["first", "share/proj", "share/note"].map(at).to_vec();
            let end = ui.wait_end(q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() })).await;
            let (count, names) = links_out(&end);
            assert!(names.contains(&left.to_string()), "{moved}: {names:?}");
            assert_eq!(finished(end), (3 - count, count), "{moved}");
            for sent in ["proj/id_rsa", "note"] {
                let content = fs.v().read(&format!("/home/u/{sent}")).ok();
                let want = (!names.contains(&sent.to_string())).then(|| b"share".to_vec());
                assert_eq!(content, want, "{moved}: {sent}");
            }
        }
    }

    /// Not even then does RAK look at what is on another computer: it would not find anything there and
    /// fail.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn a_link_to_another_computer_put_there_during_the_upload_is_not_followed() {
        for (moved, left) in [("proj/b", "proj/b"), ("proj/sub", "proj/sub/c"), ("above/note", "note"), ("above", "note")] {
            let fs = MemFs::new();
            let local = tempfile::tempdir().unwrap();
            let at = |p: &str| local.path().join(p);
            for file in ["proj/a", "proj/b", "proj/sub/c", "above/note"] {
                std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
                std::fs::write(at(file), file).unwrap();
            }
            fs.v().put("/home/u/proj/a", b"old", 0o644);
            let (from, aside) = (at(moved), at("aside"));
            let swap = move || {
                // Asked twice, about the folder and the file in it.
                if !aside.exists() {
                    std::fs::rename(&from, &aside).unwrap();
                    assert!(link(&from, "/net/host.example/x"));
                }
            };
            let ui = Arc::new(TestUi::default());
            let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
            let sources = ["proj", "above/note"].map(at).to_vec();
            let end = ui.wait_end(q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() })).await;
            assert_eq!(links_out(&end), (1, vec![left.to_string()]), "{moved}");
            assert_eq!(finished(end), (3, 1), "{moved}");
        }
    }

    /// Opening a pipe lasts until somebody else writes to it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_pipe_put_in_place_of_a_file_during_the_upload_does_not_hold_it_up() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        std::fs::create_dir(at("proj")).unwrap();
        for file in ["proj/a", "proj/b", "next"] {
            std::fs::write(at(file), "new").unwrap();
        }
        fs.v().put("/home/u/proj/a", b"old", 0o644);
        let b = at("proj/b");
        let swap = move || {
            let _ = std::fs::remove_file(&b);
            let path = std::ffi::CString::new(b.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        };
        let ui = Arc::new(TestUi::default());
        let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
        let upload = |source| q.enqueue(Job::Upload { sources: vec![at(source)], remote_dir: "/home/u".into() });
        let (first, second) = (upload("proj"), upload("next"));
        let end = ui.wait_end(first).await;
        assert_eq!(end, TransferEvent::Failed { id: first, code: LOCAL.into(), file: Some("b".into()) });
        assert_eq!(finished(ui.wait_end(second).await), (1, 0));
    }

    /// The upload must not end as if only links had been left out, nor the one that waits behind it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_upload_fails_if_the_drive_does() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            println!("skipped: root may look at everything");
            return;
        }
        // The folder RAK may not look into any more, and how the upload that waits ends.
        for (closed, next_fails) in [("x/proj", false), ("x", true)] {
            let fs = MemFs::new();
            let local = tempfile::tempdir().unwrap();
            let at = |p: &str| local.path().join(p);
            for file in ["x/proj/a", "x/proj/b", "x/next/c"] {
                std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
                std::fs::write(at(file), "new").unwrap();
            }
            fs.v().put("/home/u/proj/a", b"old", 0o644);
            let set = |mode| std::fs::set_permissions(at(closed), std::fs::Permissions::from_mode(mode)).unwrap();
            let dir = at(closed);
            let close = move || std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o0)).unwrap();
            let ui = Arc::new(TestUi::default());
            let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), close)));
            let upload = |source| q.enqueue(Job::Upload { sources: vec![at(source)], remote_dir: "/home/u".into() });
            let (first, next) = (upload("x/proj"), upload("x/next"));
            let ends = [ui.wait_end(first).await, ui.wait_end(next).await];
            set(0o700);
            let failed = |id, file: &str| TransferEvent::Failed { id, code: LOCAL.into(), file: Some(file.into()) };
            assert_eq!(ends[0], failed(first, "a"), "{closed}");
            if next_fails {
                assert_eq!(ends[1], failed(next, "next"), "{closed}");
            } else {
                assert_eq!(finished(ends[1].clone()), (1, 0), "{closed}");
            }
            assert_eq!(remote_names(&fs, "/home/u/proj"), ["a"], "{closed}");
        }
    }

    /// An upload may wait for hours until the one before it is done.
    #[test]
    fn a_link_put_in_place_of_what_waits_for_its_upload_is_left_out() {
        // One thread for the disk: it looks at both uploads before it reads the first.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        rt.block_on(put_a_link_in_place_of_what_waits());
    }

    async fn put_a_link_in_place_of_what_waits() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        for file in ["first", "home/note", "home/proj/id_rsa", "home/docs/id_rsa", "note", "proj/a", "share/docs/b", "other"] {
            std::fs::create_dir_all(at(file).parent().unwrap()).unwrap();
            std::fs::write(at(file), file).unwrap();
        }
        if !link(&at("latest"), "first") || !link(&at("way"), "home") {
            return;
        }
        fs.v().put("/home/u/first", b"old", 0o644);
        let dir = local.path().to_path_buf();
        let swap = move || {
            for (from, to) in [("note", "home/note"), ("proj", "home/proj"), ("share", "home"), ("latest", "other")] {
                std::fs::rename(dir.join(from), dir.join(format!("{from}.old"))).unwrap();
                assert!(link(&dir.join(from), dir.join(to)));
            }
            // A link the user chose turns into a folder with a link in it.
            std::fs::rename(dir.join("way"), dir.join("way.old")).unwrap();
            std::fs::create_dir(dir.join("way")).unwrap();
            assert!(link(&dir.join("way/key"), dir.join("home/note")));
        };
        let ui = Arc::new(TestUi::default());
        let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
        let upload = |sources: &[&str]| {
            let sources = sources.iter().map(|s| at(s)).collect();
            q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() })
        };
        let (first, second) = (upload(&["first"]), upload(&["note", "proj", "share/docs", "latest", "way"]));
        assert_eq!(finished(ui.wait_end(first).await), (1, 0));
        let end = ui.wait_end(second).await;
        assert_eq!(links_out(&end), (4, ["note", "proj", "docs", "way"].map(String::from).to_vec()));
        assert_eq!(finished(end), (1, 4));
        assert_eq!(remote_names(&fs, "/home/u"), ["first", "latest"]);
        assert_eq!(fs.v().read("/home/u/latest").unwrap(), b"other");
    }

    /// Windows looks at `sub` for `sub `, but lists and opens what is in `sub `.
    #[cfg(windows)]
    #[tokio::test]
    async fn names_that_windows_cuts_are_left_out() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let (proj, home) = (local.path().join("proj"), local.path().join("home"));
        for dir in [&proj, &home, &proj.join("sub")] {
            std::fs::create_dir(dir).unwrap();
        }
        std::fs::write(proj.join("a"), "a").unwrap();
        std::fs::write(home.join("id_rsa"), "secret").unwrap();
        // Only a path like \\?\C:\… keeps the space.
        let exact = proj.canonicalize().unwrap();
        std::fs::write(exact.join("a "), "hidden").unwrap();
        std::fs::write(exact.join("without a neighbour."), "hidden").unwrap();
        let made = std::os::windows::fs::symlink_dir(home.canonicalize().unwrap(), exact.join("sub ")).is_ok();
        if made {
            // The trap: without the rule the walk goes this way.
            assert!(proj.join("sub ").join("id_rsa").is_file());
            assert!(!proj.join("sub ").is_symlink());
        }
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![proj], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 2 + u32::from(made)));
        assert_eq!(remote_names(&fs, "/home/u/proj"), ["a", "sub"]);
        assert!(remote_names(&fs, "/home/u/proj/sub").is_empty());
    }

    /// Editors save by putting a new file in place of the old one. A chosen link may lead elsewhere by then.
    #[tokio::test]
    async fn a_file_saved_anew_and_a_chosen_link_turned_during_the_upload_are_sent() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        std::fs::create_dir(at("proj")).unwrap();
        for file in ["first", "proj/a", "note", "monday.log", "tuesday.log"] {
            std::fs::write(at(file), "old").unwrap();
        }
        if !link(&at("latest.log"), "monday.log") {
            return;
        }
        fs.v().put("/home/u/first", b"old", 0o644);
        let (dir, turned) = (local.path().to_path_buf(), at("latest.log"));
        let swap = move || {
            for file in ["proj/a", "note", "tuesday.log"] {
                std::fs::write(dir.join("new"), "new").unwrap();
                std::fs::rename(dir.join("new"), dir.join(file)).unwrap();
            }
            std::fs::remove_file(&turned).unwrap();
            assert!(link(&turned, "tuesday.log"));
        };
        let ui = Arc::new(TestUi::default());
        let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), swap)));
        let sources = ["first", "proj", "note", "latest.log"].map(at).to_vec();
        let end = ui.wait_end(q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() })).await;
        assert_eq!(links_out(&end), (0, vec![]));
        assert_eq!(finished(end), (4, 0));
        for sent in ["proj/a", "note", "latest.log"] {
            assert_eq!(fs.v().read(&format!("/home/u/{sent}")).unwrap(), b"new", "{sent}");
        }
    }

    #[tokio::test]
    async fn many_links_out_of_a_folder_are_counted_but_not_all_named() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        std::fs::create_dir(local.path().join("proj")).unwrap();
        std::fs::write(local.path().join("secret"), "secret").unwrap();
        for i in 0..=MAX_LINK_NAMES {
            if !link(&local.path().join(format!("proj/{i:03}")), local.path().join("secret")) {
                return;
            }
        }
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("proj")], remote_dir: "/home/u".into() });
        let (count, names) = links_out(&ui.wait_end(id).await);
        assert_eq!((count as usize, names.len()), (MAX_LINK_NAMES + 1, MAX_LINK_NAMES));
    }

    #[tokio::test]
    async fn download_never_escapes_target_dir() {
        let fs = MemFs::new();
        fs.v().put("/d/CON", b"c", 0o644);
        fs.v().put("/d/x:y", b"x", 0o644);
        let fake = |name: &str| Entry {
            name: name.into(),
            kind: EntryKind::File,
            size: 1,
            modified: None,
            mode: Some(0o100644),
            link_target_kind: None,
            uid: None,
            gid: None,
        };
        fs.knobs.lock().unwrap().extra.insert("/d".into(), vec![fake("../evil"), fake("a/b"), fake("..\\evil2")]);
        let ui = Arc::new(TestUi::default());
        let root = tempfile::tempdir().unwrap();
        let local = root.path().join("target");
        std::fs::create_dir(&local).unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.clone() });
        assert_eq!(finished(ui.wait_end(id).await), (2, 3));
        assert_eq!(all_files(root.path()), ["target", "target/d", "target/d/_CON", "target/d/x_y"]);
    }

    #[tokio::test]
    async fn recursive_download_does_not_follow_dir_symlinks() {
        let fs = MemFs::new();
        fs.v().put("/d/f.txt", b"f", 0o644);
        fs.v().symlink("/d/loop", "/d").unwrap();
        fs.v().put("/target.txt", b"t", 0o644);
        fs.v().symlink("/d/filelink", "/target.txt").unwrap();
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (2, 1));
        assert_eq!(all_files(local.path()), ["d", "d/f.txt", "d/filelink"]);
        assert_eq!(std::fs::read(local.path().join("d/filelink")).unwrap(), b"t");
    }

    #[tokio::test]
    async fn conflict_apply_to_all_asks_once() {
        let fs = MemFs::new();
        let local = tempfile::tempdir().unwrap();
        let mut sources = Vec::new();
        for i in 0..5 {
            let p = local.path().join(format!("f{i}.txt"));
            std::fs::write(&p, b"new").unwrap();
            fs.v().put(&format!("/home/u/f{i}.txt"), b"old", 0o644);
            sources.push(p);
        }
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Skip, true)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources, remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (0, 5));
        assert_eq!(ui.asked.lock().unwrap().len(), 1);
        assert_eq!(fs.v().read("/home/u/f3.txt").unwrap(), b"old");
    }

    fn remote_names(fs: &MemFs, dir: &str) -> Vec<String> {
        fs.v().list(dir).unwrap().into_iter().map(|(n, _)| n).collect()
    }

    #[tokio::test]
    async fn upload_writes_to_hidden_temp_name_until_complete() {
        let fs = MemFs::new();
        fs.knobs.lock().unwrap().delay = Some(Duration::from_millis(1));
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("new.bin"), vec![3u8; 8 * 1024 * 1024]).unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("new.bin")], remote_dir: "/home/u".into() });
        ui.wait_progress(id).await;
        assert_eq!(remote_names(&fs, "/home/u"), [".new.bin.rmpart"], "real name appears only when complete");
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(remote_names(&fs, "/home/u"), ["new.bin"]);
        assert_eq!(fs.v().read("/home/u/new.bin").unwrap().len(), 8 * 1024 * 1024);
    }

    #[tokio::test]
    async fn overwrite_then_cancel_keeps_original() {
        let fs = MemFs::new();
        fs.v().put("/home/u/big.bin", b"original", 0o644);
        fs.knobs.lock().unwrap().delay = Some(Duration::from_millis(2));
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("big.bin"), vec![1u8; 50 * 1024 * 1024]).unwrap();
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, false)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("big.bin")], remote_dir: "/home/u".into() });
        ui.wait_progress(id).await;
        q.cancel(id);
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
        assert_eq!(fs.v().read("/home/u/big.bin").unwrap(), b"original");
        assert_eq!(remote_names(&fs, "/home/u"), ["big.bin"], "temp file removed");
    }

    #[tokio::test]
    async fn existing_remote_temp_name_is_not_clobbered() {
        let fs = MemFs::new();
        fs.v().put("/home/u/.a.txt.rmpart", b"someone else's", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("a.txt"), b"new").unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("a.txt")], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(fs.v().read("/home/u/.a.txt.rmpart").unwrap(), b"someone else's");
        assert_eq!(fs.v().read("/home/u/a.txt").unwrap(), b"new");
    }

    /// Somebody who may write in the folder puts a link where the temp file goes: the next name
    /// is taken. The server's answer does not tell this from a full disk, which ends the job.
    #[tokio::test]
    async fn a_name_that_is_taken_meanwhile_is_not_the_end_of_an_upload() {
        let fs = MemFs::new();
        fs.v().put("/victim", b"keep", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("a.txt"), b"new").unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let upload = || q.enqueue(Job::Upload { sources: vec![local.path().join("a.txt")], remote_dir: "/home/u".into() });

        fs.v().plant = Some(("/home/u/.a.txt.rmpart".into(), "/victim".into()));
        assert_eq!(finished(ui.wait_end(upload()).await), (1, 0));
        assert_eq!(fs.v().read("/victim").unwrap(), b"keep");
        assert_eq!(remote_names(&fs, "/home/u"), [".a.txt.rmpart", "a.txt"], "the link and the uploaded file");
        assert_eq!(fs.v().lstat("/home/u/a.txt").unwrap().kind, crate::files::memfs::vfs::VKind::File);
        fs.v().remove("/home/u/.a.txt.rmpart").unwrap();
        fs.v().remove("/home/u/a.txt").unwrap();

        // The link is gone again when RAK asks what has the name.
        fs.knobs.lock().unwrap().fail_create = 1;
        assert_eq!(finished(ui.wait_end(upload()).await), (1, 0));
        assert_eq!(remote_names(&fs, "/home/u"), ["a.txt"]);
        fs.v().remove("/home/u/a.txt").unwrap();

        fs.knobs.lock().unwrap().fail_create = 5;
        assert!(matches!(ui.wait_end(upload()).await, TransferEvent::Failed { code, .. } if code == "files.remote_io"));
        assert!(remote_names(&fs, "/home/u").is_empty());
        assert_eq!(fs.knobs.lock().unwrap().fail_create, 3, "does not try every name");
    }

    #[tokio::test]
    async fn an_upload_the_server_has_no_room_for_removes_its_part_file() {
        let fs = MemFs::new();
        fs.v().put("/home/u/big.bin", b"original", 0o644);
        fs.knobs.lock().unwrap().fail_write_after = Some(300_000);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("big.bin"), vec![1u8; 1024 * 1024]).unwrap();
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, false)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("big.bin")], remote_dir: "/home/u".into() });
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Failed { code, .. } if code == "files.remote_io"));
        assert_eq!(remote_names(&fs, "/home/u"), ["big.bin"]);
        assert_eq!(fs.v().read("/home/u/big.bin").unwrap(), b"original");
    }

    #[test]
    fn temp_names_over_scp_cannot_be_guessed() {
        assert_eq!(remote_part_name(FsMode::Sftp, "a.txt", 0), ".a.txt.rmpart");
        assert_eq!(remote_part_name(FsMode::Sftp, "a.txt", 2), ".a.txt.2.rmpart");
        let (a, b) = (remote_part_name(FsMode::Scp, "a.txt", 0), remote_part_name(FsMode::Scp, "a.txt", 0));
        assert_ne!(a, b);
        assert!(a.starts_with(".a.txt.") && a.ends_with(PART_SUFFIX) && a.len() == ".a.txt.".len() + 16 + PART_SUFFIX.len(), "{a}");
        // Any name the server takes still has room for the rest.
        assert!(remote_part_name(FsMode::Scp, &"\u{1F600}".repeat(63), 0).len() < 255);
    }

    #[tokio::test]
    async fn existing_local_part_file_is_not_clobbered() {
        let fs = MemFs::new();
        fs.v().put("/r/video.mp4", b"remote", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("video.mp4.rmpart"), b"keep me").unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/r/video.mp4".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(std::fs::read(local.path().join("video.mp4.rmpart")).unwrap(), b"keep me");
        assert_eq!(std::fs::read(local.path().join("video.mp4")).unwrap(), b"remote");
        assert_eq!(all_files(local.path()), ["video.mp4", "video.mp4.rmpart"]);
    }

    #[tokio::test]
    async fn merge_all_for_folders_still_asks_about_files() {
        let fs = MemFs::new();
        fs.v().put("/home/u/proj/a.txt", b"old", 0o644);
        fs.v().put("/home/u/proj/sub/b.txt", b"old", 0o644);
        let local = tempfile::tempdir().unwrap();
        let src = local.path().join("proj");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"new").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"new").unwrap();
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, true), answer(ConflictChoice::Skip, true)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![src], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (0, 2));
        // "proj" (merge, all folders) and "a.txt" (skip, all files); "sub" and "b.txt" follow those answers
        assert_eq!(ui.asked.lock().unwrap().as_slice(), ["proj", "a.txt"]);
        assert_eq!(fs.v().read("/home/u/proj/a.txt").unwrap(), b"old");
        assert_eq!(fs.v().read("/home/u/proj/sub/b.txt").unwrap(), b"old");
    }

    #[tokio::test]
    async fn overwrite_replaces_and_merges_folders() {
        let fs = MemFs::new();
        fs.v().put("/home/u/proj/keep.txt", b"keep", 0o644);
        fs.v().put("/home/u/proj/a.txt", b"old", 0o644);
        let local = tempfile::tempdir().unwrap();
        let src = local.path().join("proj");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"new").unwrap();
        // folder: merge (for all folders); file: overwrite
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, true), answer(ConflictChoice::Overwrite, false)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![src], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(fs.v().read("/home/u/proj/a.txt").unwrap(), b"new");
        assert_eq!(fs.v().read("/home/u/proj/keep.txt").unwrap(), b"keep");
    }

    #[tokio::test]
    async fn keep_both_picks_free_name() {
        let fs = MemFs::new();
        fs.v().put("/home/u/a.txt", b"0", 0o644);
        fs.v().put("/home/u/a (1).txt", b"1", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("a.txt"), b"2").unwrap();
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::KeepBoth, false)]);
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("a.txt")], remote_dir: "/home/u".into() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
        assert_eq!(fs.v().read("/home/u/a (2).txt").unwrap(), b"2");
        assert_eq!(fs.v().read("/home/u/a.txt").unwrap(), b"0");
    }

    /// A name can have 255 bytes; neither the part file nor a second copy gets a longer one.
    #[cfg(unix)]
    #[tokio::test]
    async fn files_with_very_long_names_are_downloaded() {
        let fs = MemFs::new();
        let long = [248, 249, 255].map(|len| "x".repeat(len));
        for name in &long {
            fs.v().put(&format!("/d/{name}"), b"x", 0o644);
        }
        fs.v().put("/d/z", b"z", 0o644);
        let local = tempfile::tempdir().unwrap();
        for want in [4, 8] {
            let ui = TestUi::with_answers(vec![answer(ConflictChoice::Overwrite, true), answer(ConflictChoice::KeepBoth, true)]);
            let q = queue(&fs, &ui);
            let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
            assert_eq!(finished(ui.wait_end(id).await), (4, 0));
            assert_eq!(all_files(&local.path().join("d")).len(), want);
        }
    }

    #[tokio::test]
    async fn keep_both_on_download_and_cancel_answer() {
        let fs = MemFs::new();
        fs.v().put("/r/a.txt", b"remote", 0o644);
        fs.v().put("/r/b.txt", b"remote", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("a.txt"), b"local").unwrap();
        std::fs::write(local.path().join("b.txt"), b"local").unwrap();
        let ui = TestUi::with_answers(vec![answer(ConflictChoice::KeepBoth, false), answer(ConflictChoice::Cancel, false)]);
        let q = queue(&fs, &ui);
        let id =
            q.enqueue(Job::Download { sources: vec!["/r/a.txt".into(), "/r/b.txt".into()], local_dir: local.path().to_path_buf() });
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
        assert_eq!(std::fs::read(local.path().join("a (1).txt")).unwrap(), b"remote");
        assert_eq!(std::fs::read(local.path().join("b.txt")).unwrap(), b"local");
    }

    #[tokio::test]
    async fn cancel_mid_download_removes_part_file() {
        let fs = MemFs::new();
        fs.v().put("/big.bin", &vec![1u8; 50 * 1024 * 1024], 0o644);
        fs.knobs.lock().unwrap().delay = Some(Duration::from_millis(2));
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/big.bin".into()], local_dir: local.path().to_path_buf() });
        ui.wait_progress(id).await;
        q.cancel(id);
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
        assert!(all_files(local.path()).is_empty(), "{:?}", all_files(local.path()));
    }

    #[tokio::test]
    async fn cancel_mid_upload_removes_remote_part() {
        let fs = MemFs::new();
        fs.knobs.lock().unwrap().delay = Some(Duration::from_millis(2));
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("big.bin"), vec![1u8; 50 * 1024 * 1024]).unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("big.bin")], remote_dir: "/home/u".into() });
        ui.wait_progress(id).await;
        q.cancel(id);
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
        assert!(!fs.v().exists("/home/u/big.bin"));
    }

    #[test]
    fn cancel_works_while_the_disk_is_busy() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        rt.block_on(async {
            let (free, busy) = std::sync::mpsc::channel::<()>();
            tokio::task::spawn_blocking(move || busy.recv());
            let fs = MemFs::new();
            let local = tempfile::tempdir().unwrap();
            std::fs::write(local.path().join("a"), "a").unwrap();
            let ui = Arc::new(TestUi::default());
            let q = queue(&fs, &ui);
            let upload = || q.enqueue(Job::Upload { sources: vec![local.path().join("a")], remote_dir: "/home/u".into() });
            let (first, second) = (upload(), upload());
            tokio::task::yield_now().await;
            q.cancel(first);
            assert!(matches!(ui.wait_end(first).await, TransferEvent::Cancelled { .. }));
            free.send(()).unwrap();
            assert_eq!(finished(ui.wait_end(second).await), (1, 0));
        });
    }

    /// The same when it opens the next file, for example on a network drive that hangs.
    #[test]
    fn cancel_works_while_a_file_is_opened() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap();
        rt.block_on(async {
            let fs = MemFs::new();
            fs.v().put("/home/u/a", b"old", 0o644);
            let local = tempfile::tempdir().unwrap();
            std::fs::write(local.path().join("a"), "a").unwrap();
            let (free, busy) = std::sync::mpsc::channel::<()>();
            let busy = Mutex::new(Some(busy));
            let hang = move || {
                let busy = busy.lock().unwrap().take().unwrap();
                tokio::task::spawn_blocking(move || busy.recv());
            };
            let ui = Arc::new(TestUi::default());
            let q = TransferQueue::new(Arc::new(fs.clone()), Arc::new(Meanwhile(ui.clone(), hang)));
            let id = q.enqueue(Job::Upload { sources: vec![local.path().join("a")], remote_dir: "/home/u".into() });
            // Long enough to get to the file.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(ui.end_of(id), None);
            q.cancel(id);
            assert!(matches!(ui.wait_end(id).await, TransferEvent::Cancelled { .. }));
            free.send(()).unwrap();
            assert_eq!(fs.v().read("/home/u/a").unwrap(), b"old");
        });
    }

    #[tokio::test]
    async fn cancel_before_start_and_while_asking() {
        let fs = MemFs::new();
        fs.v().put("/home/u/a.txt", b"old", 0o644);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("a.txt"), b"new").unwrap();
        let ui = Arc::new(TestUi::default()); // never answers
        let q = queue(&fs, &ui);
        let asking = q.enqueue(Job::Upload { sources: vec![local.path().join("a.txt")], remote_dir: "/home/u".into() });
        let waiting = q.enqueue(Job::Upload { sources: vec![local.path().join("a.txt")], remote_dir: "/home/u".into() });
        while ui.asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        q.cancel(waiting);
        q.cancel(asking);
        assert!(matches!(ui.wait_end(asking).await, TransferEvent::Cancelled { .. }));
        assert!(matches!(ui.wait_end(waiting).await, TransferEvent::Cancelled { .. }));
        assert_eq!(fs.v().read("/home/u/a.txt").unwrap(), b"old");
    }

    #[tokio::test]
    async fn failure_moves_on_to_next_job() {
        let fs = MemFs::new();
        fs.v().put("/bad.bin", &vec![0u8; 200_000], 0o644);
        fs.knobs.lock().unwrap().fail_read_after = Some(100_000);
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("ok.txt"), b"ok").unwrap();
        let ui = Arc::new(TestUi::default());
        let q = queue(&fs, &ui);
        let bad = q.enqueue(Job::Download { sources: vec!["/bad.bin".into()], local_dir: local.path().to_path_buf() });
        let good = q.enqueue(Job::Upload { sources: vec![local.path().join("ok.txt")], remote_dir: "/home/u".into() });
        match ui.wait_end(bad).await {
            TransferEvent::Failed { code, file, .. } => {
                assert_eq!(code, "files.remote_io");
                assert_eq!(file.as_deref(), Some("bad.bin"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(finished(ui.wait_end(good).await), (1, 0));
        assert_eq!(all_files(local.path()), ["ok.txt"], "no part file left");
    }

    fn nested(depth: usize) -> String {
        let mut p = String::from("/d");
        for _ in 0..depth {
            p.push_str("/x");
        }
        p
    }

    #[tokio::test]
    async fn download_refuses_endless_nesting() {
        let fs = MemFs::new();
        fs.v().mkdir_all(&nested(MAX_DEPTH + 20));
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Failed { code, .. } if code == "files.too_deep"));
        assert!(all_files(local.path()).is_empty(), "fails during the scan, before writing");
    }

    /// Every folder within the limits of a listing, but never an end of folders.
    #[tokio::test]
    async fn download_refuses_a_tree_that_would_fill_the_memory() {
        let fs = MemFs::new();
        fs.v().mkdir_all("/d");
        fs.knobs.lock().unwrap().made_up = Some(|dir| {
            let (kind, count) = if dir == "/d" { (EntryKind::Dir, 100) } else { (EntryKind::File, 20_000) };
            let entry = |i| Entry {
                name: format!("{i}"),
                kind,
                size: 1,
                modified: None,
                mode: None,
                link_target_kind: None,
                uid: None,
                gid: None,
            };
            (0..count).map(entry).collect()
        });
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d".into()], local_dir: local.path().to_path_buf() });
        // Names the folder the user chose, not the one of the tree where the room ran out.
        let end = ui.wait_end(id).await;
        assert_eq!(end, TransferEvent::Failed { id, code: "files.tree_too_large".into(), file: Some("d".into()) });
        assert!(fs.knobs.lock().unwrap().listed <= 1 + 1_000_000 / 20_000);
        assert!(all_files(local.path()).is_empty(), "fails during the scan, before writing");
    }

    #[tokio::test]
    async fn moderate_nesting_is_fine() {
        let fs = MemFs::new();
        fs.v().put(&format!("{}/f.txt", nested(40)), b"f", 0o644);
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/d/x".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(finished(ui.wait_end(id).await), (1, 0));
    }

    #[tokio::test]
    async fn recursive_delete_refuses_endless_nesting() {
        let fs = MemFs::new();
        fs.v().mkdir_all(&nested(MAX_DEPTH + 20));
        let r = crate::files::fs::remove_recursive(&fs, "/d").await;
        assert_eq!(r.unwrap_err(), FsError::TooDeep);
        assert_eq!(FsError::TooDeep.code(), "files.too_deep");
    }

    #[tokio::test]
    async fn recursive_delete_never_joins_a_path_from_the_listing() {
        let fs = MemFs::new();
        fs.v().put("/d/f.txt", b"f", 0o644);
        fs.v().put("/victim/keep.txt", b"keep", 0o644);
        let forged = |name: &str| Entry {
            name: name.into(),
            kind: EntryKind::Dir,
            size: 0,
            modified: None,
            mode: Some(0o40755),
            link_target_kind: None,
            uid: None,
            gid: None,
        };
        fs.knobs.lock().unwrap().extra.insert("/d".into(), vec![forged("../victim"), forged(".."), forged("")]);
        assert_eq!(crate::files::fs::remove_recursive(&fs, "/d").await.unwrap(), 2, "the forged entries do not exist");
        assert!(!fs.v().exists("/d") && fs.v().exists("/victim/keep.txt"));
    }

    #[tokio::test]
    async fn missing_source_fails_with_code() {
        let fs = MemFs::new();
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let id = q.enqueue(Job::Download { sources: vec!["/nope".into()], local_dir: local.path().to_path_buf() });
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Failed { code, .. } if code == "files.not_found"));
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("nope")], remote_dir: "/home/u".into() });
        assert!(matches!(ui.wait_end(id).await, TransferEvent::Failed { code, .. } if code == "files.local_io"));
    }

    #[tokio::test]
    async fn progress_is_throttled() {
        let fs = MemFs::new();
        fs.v().put("/big.bin", &vec![1u8; 20 * 1024 * 1024], 0o644);
        let ui = Arc::new(TestUi::default());
        let local = tempfile::tempdir().unwrap();
        let q = queue(&fs, &ui);
        let start = std::time::Instant::now();
        let id = q.enqueue(Job::Download { sources: vec!["/big.bin".into()], local_dir: local.path().to_path_buf() });
        ui.wait_end(id).await;
        let ms = start.elapsed().as_millis() as usize;
        let progress: Vec<_> = ui.events().into_iter().filter(|e| matches!(e, TransferEvent::Progress { .. })).collect();
        assert!(progress.len() <= ms / 200 + 2, "{} progress events in {ms} ms", progress.len());
        assert!(
            matches!(progress.last(), Some(TransferEvent::Progress { done_bytes, total_bytes, .. }) if done_bytes == total_bytes && *total_bytes == 20 * 1024 * 1024)
        );
    }

    #[test]
    fn events_serialize_camel_case() {
        let e = TransferEvent::Progress { id: 1, done_bytes: 2, total_bytes: 3, file: "a".into() };
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"type":"progress","id":1,"doneBytes":2,"totalBytes":3,"file":"a"}"#);
        let a: ConflictAnswer = serde_json::from_str(r#"{"choice":"keepboth","all":true}"#).unwrap();
        assert_eq!((a.choice, a.all), (ConflictChoice::KeepBoth, true));
    }
}
