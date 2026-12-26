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
    /// Numeric owner and group, if the server says; for [`Access`], not shown. No group if the
    /// file is known to have an ACL.
    #[serde(skip)]
    pub uid: Option<u32>,
    #[serde(skip)]
    pub gid: Option<u32>,
}

/// Who may do what with a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// Permission bits only: setuid, setgid and sticky never pass to other content.
    pub mode: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl Access {
    /// `None` if the server says nothing about it.
    pub fn of(e: &Entry) -> Option<Access> {
        Some(Access { mode: e.mode? & 0o777, uid: e.uid, gid: e.gid })
    }

    /// The mode for a file that has, or may have, another group. The members of either group are
    /// "others" for the other one, so group and others only keep what both could do.
    pub fn mode_for_another_group(self) -> u32 {
        let both = (self.mode >> 3) & self.mode & 0o7;
        (self.mode & 0o700) | (both << 3) | both
    }

    /// What is left for a file that the folder `dir` no longer protects: who could not enter the
    /// folder could do nothing with the file, whatever its mode.
    pub fn outside(self, dir: Access) -> Access {
        // If the groups differ, the members of either one are "others" for the other one.
        let enter = if dir.gid.is_some() && dir.gid == self.gid { dir.mode } else { dir.mode_for_another_group() };
        let mut mode = self.mode & 0o700;
        for who in [0o070, 0o007] {
            if enter & who & 0o011 != 0 {
                mode |= self.mode & who;
            }
        }
        // Root could give the new file to the old owner, who did not get in for sure either.
        let owner_too = enter & 0o011 == 0o011 || dir.uid == self.uid;
        Access { mode, uid: self.uid.filter(|_| owner_too), ..self }
    }

    /// What both this and `other`, a later look at the same place, allow. Never more than this: whoever
    /// may write in the folder could have put a file there that everybody may read. If the owners differ,
    /// neither of them gets the new file.
    pub fn and(self, other: Access) -> Access {
        let mode = if self.gid == other.gid {
            self.mode & other.mode
        } else {
            self.mode_for_another_group() & other.mode_for_another_group()
        };
        Access { mode, uid: self.uid.filter(|_| self.uid == other.uid), gid: self.gid }
    }

    /// The same if one of the looks may have found nothing to go by (`None`): then a file is as open as
    /// any other new one.
    pub fn both(first: Option<Access>, later: Option<Access>) -> Option<Access> {
        const NEW: Access = Access { mode: 0o644, uid: None, gid: None };
        later.map_or(first, |later| Some(first.unwrap_or(NEW).and(later)))
    }

    /// What of this a file in place of `old` gets. The mode of a device, pipe or socket is about no
    /// content: everybody may write to /dev/null. If everybody may read there, the new file is like
    /// any other new one (`None`), otherwise it is for its owner only.
    pub fn in_place_of(self, old: &Entry) -> Option<Access> {
        // Some servers leave out the type bits.
        if matches!(old.mode.unwrap_or(0) & 0o170000, 0 | 0o100000) {
            return Some(self);
        }
        (self.mode & 0o044 != 0o044).then_some(Access { mode: self.mode & 0o600, ..self })
    }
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
    /// More folders and files below one folder than [`TreeRoom`] has room for.
    TreeTooLarge,
    /// [`RemoteFs::replace`] could neither finish nor undo: the names that the old and the new
    /// file have now.
    BothKept {
        old: String,
        new: String,
    },
    /// The folder, or one above it, no longer is where it was: it was replaced by a link.
    FolderReplaced,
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
            FsError::TreeTooLarge => "files.tree_too_large",
            FsError::BothKept { .. } => "files.both_kept",
            FsError::FolderReplaced => "files.folder_replaced",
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

/// Most entries of a remote tree RAK keeps at the same time, and most bytes of their paths.
/// Each listing has its own limit, but a server can make up any number of folders. Trees of
/// several hundred thousand files fit; a full one takes a few hundred MB of memory.
const MAX_TREE_ENTRIES: usize = 1_000_000;
const MAX_TREE_PATH_BYTES: usize = 256 * 1024 * 1024;

/// What is left of [`MAX_TREE_ENTRIES`] and [`MAX_TREE_PATH_BYTES`] on a walk of a remote tree.
#[derive(Clone, Copy, Debug)]
pub struct TreeRoom {
    entries: usize,
    path_bytes: usize,
}

impl Default for TreeRoom {
    fn default() -> Self {
        TreeRoom { entries: MAX_TREE_ENTRIES, path_bytes: MAX_TREE_PATH_BYTES }
    }
}

impl TreeRoom {
    /// The room left with the listing `list` of the folder `dir`. Skipped entries count too.
    pub fn with(self, dir: &str, list: &[Entry]) -> Result<TreeRoom, FsError> {
        let path_bytes = list.iter().map(|e| dir.len() + 1 + e.name.len()).sum();
        match (self.entries.checked_sub(list.len()), self.path_bytes.checked_sub(path_bytes)) {
            (Some(entries), Some(path_bytes)) => Ok(TreeRoom { entries, path_bytes }),
            _ => Err(FsError::TreeTooLarge),
        }
    }
}

/// A new file on the server while it is written.
#[async_trait]
pub trait RemoteFile: AsyncWrite + Send + Unpin {
    /// After the last write, before `shutdown()`. Through the open file: its path could lead to
    /// another one by now.
    async fn set_modified(&mut self, unix: i64) -> Result<(), FsError>;
    /// The same for what [`RemoteFs::open_write`] calls `replaces`, if that has to be less by now. After
    /// an error the file may allow more than that.
    async fn set_access(&mut self, replaces: Access) -> Result<(), FsError>;
}

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;
pub type Writer = Box<dyn RemoteFile>;

/// A remote file system. All paths are absolute POSIX paths.
#[async_trait]
pub trait RemoteFs: Send + Sync {
    fn mode(&self) -> FsMode;
    /// `"."` = home directory.
    async fn canonicalize(&self, path: &str) -> Result<String, FsError>;
    /// Where the file behind the link `link` really is. Fails if the server does not say it.
    async fn real_path(&self, link: &str) -> Result<String, FsError> {
        let real = self.canonicalize(link).await?;
        // Some servers do not follow links in their answer.
        if self.lstat(&real).await?.kind == EntryKind::Symlink {
            return Err(FsError::Unsupported);
        }
        Ok(real)
    }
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
    /// Rename a finished temp file onto `to`, replacing a file there (upload commit). If that
    /// fails, `to` still is the old file; [`FsError::BothKept`] is the exception.
    async fn replace(&self, from: &str, to: &str) -> Result<(), FsError>;
    async fn remove_file(&self, path: &str) -> Result<(), FsError>;
    /// Only empty directories.
    async fn remove_dir(&self, path: &str) -> Result<(), FsError>;
    /// The folder `dir` and everything below it, without following links. Returns the number
    /// of removed entries; where the server deletes them in one go, the folder counts as one.
    async fn remove_tree(&self, dir: &str) -> Result<u64, FsError>;
    async fn open_read(&self, path: &str) -> Result<Reader, FsError>;
    /// Create a file; `Exists` if anything has that name, also a link. SCP cannot do that and
    /// writes to what is there, so over SCP `path` must be a name nobody else can know. The
    /// file is complete only after a successful `shutdown()`.
    ///
    /// `replaces`: the access of the file whose place it will take. The new one never allows
    /// anybody more, also not while it is written, and gets the same owner, group and mode as
    /// far as the server lets RAK do that; without a `uid` it stays with RAK's login. `None` =
    /// the server's default for new files. An ACL is lost, and SFTP does not show it: then the
    /// mode may allow the group more than the ACL did.
    async fn open_write(&self, path: &str, size: u64, replaces: Option<Access>) -> Result<Writer, FsError>;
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
    remove_dir_at(fs, &real, 0, TreeRoom::default()).await
}

/// `dir` is a path without links in it. `room`: a folder's listing is kept until the folder is
/// gone, so only those of the folders above count, however many files the whole tree has.
fn remove_dir_at<'a>(
    fs: &'a dyn RemoteFs,
    dir: &'a str,
    depth: usize,
    room: TreeRoom,
) -> Pin<Box<dyn Future<Output = Result<u64, FsError>> + Send + 'a>> {
    Box::pin(async move {
        if depth >= MAX_DEPTH {
            return Err(FsError::TooDeep);
        }
        let mut n = 0;
        let list = fs.list(dir).await?;
        let room = room.with(dir, &list)?;
        // A name with a path in it is no entry of this folder (forged, see `RemoteFs::list`):
        // joined, it could lead anywhere, so it is never deleted.
        for child in list.into_iter().filter(|c| path::valid_remote_name(&c.name)) {
            let p = path::join(dir, &child.name);
            // Removing a file never follows it, so its kind in the listing will do (saves the
            // round trip the check costs). Only `lstat` tells a folder from a link to one.
            let file = matches!(child.kind, EntryKind::File | EntryKind::Symlink);
            if !file && fs.lstat(&p).await?.kind == EntryKind::Dir {
                n += remove_dir_at(fs, &p, depth + 1, room).await?;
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
pub async fn still_in_place(fs: &dyn RemoteFs, dir: &str) -> Result<(), FsError> {
    // Some servers end the path of a folder with a slash.
    if fs.canonicalize(dir).await?.trim_end_matches('/') == dir.trim_end_matches('/') {
        Ok(())
    } else {
        Err(FsError::FolderReplaced)
    }
}

/// Ask the server two things in this order, over SFTP without waiting for the first answer. Over SCP
/// each question is a session of its own, and some servers allow only one at a time.
pub async fn ask_both<A, B>(fs: &dyn RemoteFs, a: impl Future<Output = A>, b: impl Future<Output = B>) -> (A, B) {
    match fs.mode() {
        FsMode::Sftp => tokio::join!(a, b),
        FsMode::Scp => (a.await, b.await),
    }
}

/// The path of the folder `path`, which lies right in `dir`, as the server has it. Fails if it is a link
/// or leads elsewhere; `dir` is a path without links, and so is the answer.
pub async fn open_folder(fs: &dyn RemoteFs, dir: &str, path: &str) -> Result<String, FsError> {
    let (real, there) = ask_both(fs, fs.canonicalize(path), fs.lstat(path)).await;
    let real = real?;
    // Not just any folder in `dir`: a link may have been there for the first question only.
    let name = path::file_name(&real);
    let here = path::may_be_same_name(name, path::file_name(path)) && path::join(dir, name) == real.trim_end_matches('/');
    if here && there?.kind != EntryKind::Symlink {
        Ok(real)
    } else {
        Err(FsError::FolderReplaced)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::memfs::MemFs;

    fn files(count: usize, name_len: usize) -> Vec<Entry> {
        let name = "x".repeat(name_len);
        let entry =
            Entry { name, kind: EntryKind::File, size: 1, modified: None, mode: None, link_target_kind: None, uid: None, gid: None };
        vec![entry; count]
    }

    #[test]
    fn another_group_gets_nothing_new() {
        for (mode, want) in
            [(0o600, 0o600), (0o640, 0o600), (0o644, 0o644), (0o664, 0o644), (0o775, 0o755), (0o604, 0o600), (0o400, 0o400)]
        {
            let access = Access { mode, uid: None, gid: None };
            assert_eq!(access.mode_for_another_group(), want, "{mode:o}");
        }
    }

    #[test]
    fn a_later_look_only_takes_away() {
        let access = |mode, uid, gid| Access { mode, uid: Some(uid), gid: Some(gid) };
        for (first, later, mode, uid) in [
            (access(0o644, 1, 1), access(0o600, 1, 1), 0o600, Some(1)),
            (access(0o600, 1, 1), access(0o666, 1, 1), 0o600, Some(1)),
            (access(0o640, 1, 1), access(0o604, 1, 1), 0o600, Some(1)),
            // Another group: its members were "others" before.
            (access(0o640, 1, 1), access(0o640, 1, 2), 0o600, Some(1)),
            (access(0o644, 1, 1), access(0o664, 1, 2), 0o644, Some(1)),
            (access(0o600, 1, 1), access(0o666, 2, 2), 0o600, None),
            (access(0o640, 1, 1), access(0o640, 2, 1), 0o640, None),
        ] {
            assert_eq!(first.and(later), Access { mode, uid, gid: Some(1) }, "{first:?} {later:?}");
        }
        let one = access(0o600, 1, 1);
        assert_eq!((Access::both(None, None), Access::both(Some(one), None)), (None, Some(one)));
        for (later, mode) in [(0o666, 0o644), (0o600, 0o600)] {
            let new = Access { mode, uid: None, gid: None };
            assert_eq!(Access::both(None, Some(access(later, 2, 2))), Some(new), "{later:o}");
        }
    }

    #[test]
    fn who_could_not_enter_the_folder_gets_nothing_outside() {
        let file = Access { mode: 0o644, uid: Some(1), gid: Some(1) };
        let outside = |mode, uid, gid| {
            let a = file.outside(Access { mode, uid, gid });
            (a.mode, a.uid)
        };
        let (me, other) = (Some(1), Some(2));
        for (mode, uid, gid, want) in [
            (0o755, other, other, (0o644, me)),
            (0o711, None, None, (0o644, me)),
            (0o750, me, me, (0o640, me)),
            (0o750, me, other, (0o600, me)),
            (0o750, other, me, (0o640, None)),
            (0o705, me, me, (0o604, me)),
            (0o705, me, other, (0o600, me)),
            (0o766, me, me, (0o600, me)),
            (0o700, other, other, (0o600, None)),
            (0, None, None, (0o600, None)),
        ] {
            assert_eq!(outside(mode, uid, gid), want, "{mode:o} of {uid:?}, {gid:?}");
        }
        // Not even if the server names no group for either.
        let nameless = Access { gid: None, ..file };
        assert_eq!(nameless.outside(Access { mode: 0o750, uid: me, gid: None }).mode, 0o600);
    }

    #[test]
    fn only_a_file_passes_its_mode_on() {
        let in_place_of = |mode| {
            let old = Entry {
                name: "x".into(),
                kind: EntryKind::from_mode(mode),
                size: 0,
                modified: None,
                mode: Some(mode),
                link_target_kind: None,
                uid: Some(1),
                gid: Some(1),
            };
            Access::of(&old).unwrap().in_place_of(&old).map(|a| a.mode)
        };
        assert_eq!(in_place_of(0o100666), Some(0o666));
        // No type bits: nothing says that this is no file.
        assert_eq!(in_place_of(0o640), Some(0o640));
        for (mode, want) in
            [(0o020666, None), (0o140777, None), (0o010604, Some(0o600)), (0o060660, Some(0o600)), (0o010200, Some(0o200))]
        {
            assert_eq!(in_place_of(mode), want, "{mode:o}");
        }
    }

    #[test]
    fn a_tree_of_many_files_fits() {
        let dir = format!("/{}", "d".repeat(150));
        let mut room = TreeRoom::default();
        for _ in 0..9 {
            room = room.with(&dir, &files(MAX_LIST_ENTRIES, 40)).unwrap();
        }
        assert_eq!(room.with("/d", &files(MAX_LIST_ENTRIES + 1, 1)).unwrap_err(), FsError::TreeTooLarge);
        assert_eq!(FsError::TreeTooLarge.code(), "files.tree_too_large");
    }

    /// The path of a folder counts for each of its entries: a download keeps it for each.
    #[test]
    fn long_paths_fill_the_room_too() {
        let dir = format!("/{}", "d".repeat(200_000));
        assert!(TreeRoom::default().with(&dir, &files(1_000, 1)).is_ok());
        assert_eq!(TreeRoom::default().with(&dir, &files(2_000, 1)).unwrap_err(), FsError::TreeTooLarge);
    }

    #[tokio::test]
    async fn recursive_delete_holds_only_the_folders_it_is_in() {
        let fs = MemFs::new();
        for i in 0..20 {
            fs.v().put(&format!("/d/{i}/a/b"), b"", 0o644);
        }
        // Enough for `/d` with one of its folders and that one's folder, not for all of them.
        let room = |entries| TreeRoom { entries, path_bytes: 1000 };
        assert_eq!(remove_dir_at(&fs, "/d", 0, room(21)).await.unwrap_err(), FsError::TreeTooLarge);
        assert!(fs.v().exists("/d/0/a/b"));
        assert_eq!(remove_dir_at(&fs, "/d", 0, room(22)).await.unwrap(), 61);
        assert!(!fs.v().exists("/d"));
    }
}
