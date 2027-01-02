//! Loading and saving a vault file safely.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::access::Access;
use crate::audit::{self, AuditAction, AuditKind, PendingEntry};
use crate::format::{
    decode, decode_with_dek, decode_with_kek, encode, new_header, next_revision, Header, MAX_FIRST_REVISION, MAX_REVISION_STEP,
    PAYLOAD_OFFSET, TAG_LEN, TEAM_VERSION,
};
use crate::merge::{self, merge, MergeConflict, Picks, RecordKind};
use crate::model::{now_ms, Uuid, Writer};
use crate::plain_file::{self, Link};
use crate::transient::{self, injected, Op, Patience};
use crate::unlock_key::{KeyCheck, UnlockKey};
use crate::writelock::{self, WriteLock};
use crate::{KdfParams, VaultData, VaultError};

/// Largest vault file RAK reads or writes. Whoever may write to the share can put a file of any
/// size there, and every PC with the vault open reads it within seconds: without a limit it
/// would fill their memory. Real vaults stay far below: 2,000 sessions and a full change log
/// (50,000 entries) take about 25 MB. A save above the limit is refused, so RAK never
/// writes a vault it would not open again.
pub const MAX_VAULT_BYTES: u64 = 256 * 1024 * 1024;

/// Leftover temp files older than this are removed when a vault is opened.
const STALE_TMP_AGE: Duration = Duration::from_secs(3600);

/// Links followed one after the other from the path a vault is opened by to its file; Linux stops
/// at as many.
const MAX_LINKS: usize = 40;

/// The writer until [`UnlockedVault::set_writer`] is called, and an unknown one.
const UNKNOWN_WRITER: &str = "?";

/// A decrypted vault. Dropping it wipes the data key.
pub struct UnlockedVault {
    /// As the caller opened it: what the user knows the vault by.
    path: PathBuf,
    /// The file itself, where `path` was a link to it ([`link_target`]). Everything is read and
    /// written here, so a rename replaces the vault and never the link.
    file: PathBuf,
    header: Header,
    dek: Zeroizing<[u8; 32]>,
    /// SHA-256 of the file bytes as last read or written by us.
    loaded_hash: [u8; 32],
    /// The content of the file as last read or written by us: the base of a merge.
    base: VaultData,
    /// `Benutzer@Rechner`, for `modified_by`, `last_writer` and the write lock.
    writer: String,
    /// Size and modification time of the file as last read or written by us.
    stamp: Option<FileStamp>,
    /// The newest state of this file the caller saw before (its high-water mark), if it
    /// is above our own; see [`UnlockedVault::floor`]. Gone with the first state we read or write
    /// after it: that is at or above it, or it does not count for that one.
    floor: Option<Floor>,
    /// Vault-level audit events waiting for the next successful write.
    events: Vec<PendingEntry>,
    /// Copied into the own-change entries of the next successful write whose record is in
    /// the set (see [`UnlockedVault::set_change_note`]).
    change_note: Option<(String, HashSet<Uuid>)>,
    pub data: VaultData,
}

fn vault_event(action: AuditAction, note: Option<String>) -> PendingEntry {
    PendingEntry { action, kind: AuditKind::Vault, record: None, name: String::new(), fields: Vec::new(), note }
}

/// The newest state of a vault file seen on this PC: its high-water mark. A file below it
/// was put back to an older state ([`Floor::refuses`]). Nothing secret: a revision and a
/// fingerprint of the data key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    pub revision: u64,
    /// [`key_fingerprint`] of the file's data key.
    pub key: [u8; 32],
}

impl Floor {
    fn of(h: &Header) -> Floor {
        Floor { revision: h.revision, key: key_fingerprint(&h.salt, &h.kdf) }
    }

    /// Whether this floor counts for the file at `file`. No vault gets so far above an older copy
    /// by its writes: somebody gave a file such a revision, and this PC took it over (RAK 1.9.5 and
    /// older took any). If it counted, the good file put back would be older here, and the state
    /// written above the floor to take it over ([`UnlockedVault::write_back`]) would be refused by
    /// the PCs that never saw the raised file. The limit is a small part of [`MAX_REVISION_STEP`],
    /// so several PCs can write above floors that count, one after the other, and those PCs still
    /// follow.
    pub fn counts_for(&self, file: &Floor) -> bool {
        self.revision.saturating_sub(file.revision) < MAX_REVISION_STEP / 16
    }

    /// Whether the file at `file` is below this floor: a lower revision (with any key), or
    /// the same revision with another key. Every writer takes the larger revision plus one
    /// under the write lock, so a file that was only written to since is never refused,
    /// also not after a password change (new key, higher revision).
    pub fn refuses(&self, file: &Floor) -> bool {
        self.counts_for(file) && (file.revision < self.revision || (file.revision == self.revision && file.key != self.key))
    }

    /// Whether a PC takes the file at `file` whose newest state seen is `floor` (`None`: first
    /// contact). Below it: [`VaultError::RolledBack`]. A revision no writer gets to from there
    /// ([`MAX_REVISION_STEP`], [`MAX_FIRST_REVISION`]) is [`VaultError::Corrupt`]: anybody with the
    /// master password can write one, and it must not become the state to keep. A floor that does
    /// not count for the file still tells that this PC knows the vault at such revisions.
    pub fn check(floor: Option<Floor>, file: &Floor) -> Result<(), VaultError> {
        let highest = floor.map_or(MAX_FIRST_REVISION, |f| f.revision.saturating_add(MAX_REVISION_STEP));
        match floor {
            Some(f) if f.refuses(file) => Err(f.rolled_back(file)),
            _ if file.revision > highest => Err(VaultError::Corrupt),
            _ => Ok(()),
        }
    }

    fn rolled_back(&self, file: &Floor) -> VaultError {
        VaultError::RolledBack { file: file.revision, mark: self.revision, other_key: file.key != self.key }
    }
}

/// Fingerprint of a data key: SHA-256 over the salt and the KDF parameters of the header,
/// which change with every new key (password change) and with nothing else. No secret
/// goes in, and the fingerprint reveals none.
pub fn key_fingerprint(salt: &[u8; 32], kdf: &KdfParams) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(kdf.m_cost_kib.to_le_bytes());
    h.update(kdf.t_cost.to_le_bytes());
    h.update(kdf.p_cost.to_le_bytes());
    h.finalize().into()
}

/// Revision and key fingerprint of a vault file, from its header alone: no password, no
/// key derivation.
pub fn peek(bytes: &[u8]) -> Result<Floor, VaultError> {
    Header::parse(bytes).map(|h| Floor::of(&h))
}

/// [`peek`] of the file at `path`, of which only the header is read (as patiently as
/// [`read_patiently`]). `None`: no vault RAK would open lies there. An error: it could not be read, or a
/// newer RAK wrote it, so it may be any vault.
pub fn peek_file(path: &Path, link: Link) -> Result<Option<Floor>, VaultError> {
    let header = || {
        let Some(file) = plain_file::open_once(path, link)? else { return Ok(None) };
        if file.metadata()?.len() > MAX_VAULT_BYTES {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        file.take((PAYLOAD_OFFSET + TAG_LEN) as u64).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    };
    let bytes = match transient::retry(Op::Read, header) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        other => other?,
    };
    match bytes.map(|b| peek(&b)) {
        Some(Err(e @ VaultError::UnsupportedVersion(_))) => Err(e),
        header => Ok(header.and_then(Result::ok)),
    }
}

/// Whether the file `bytes` is a team vault still below format 4 (written by RAK 1.4): its
/// next write converts it, and RAK 1.4 cannot open it then. Told from the header alone.
pub fn is_old_team_file(bytes: &[u8]) -> bool {
    matches!(Header::parse(bytes), Ok(h) if h.version == TEAM_VERSION)
}

/// What a save did besides writing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveOutcome {
    /// Someone else had saved meanwhile and their changes were merged in: the file's last
    /// writer (`"?"` if unknown).
    pub merged_from: Option<String>,
    /// Deleted records the merge brought back because something still refers to them, and
    /// folders it moved back because crossing moves made a loop.
    pub restored: Vec<(RecordKind, String)>,
}

/// The key for a new master password: fresh salt and data key, derived with Argon2 ahead of
/// [`UnlockedVault::change_password_to`]. Deriving is the slow part, so a caller can do it
/// without holding its own locks. Dropping it wipes the data key.
pub struct NewKey {
    header: Header,
    dek: Zeroizing<[u8; 32]>,
}

impl NewKey {
    pub fn derive(password: &str, kdf: KdfParams) -> Result<NewKey, VaultError> {
        let (header, dek) = new_header(password, kdf)?;
        Ok(NewKey { header, dek })
    }
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey").finish_non_exhaustive()
    }
}

/// Result of [`UnlockedVault::refresh_from`].
#[derive(Debug, PartialEq)]
pub enum Refreshed {
    /// Nothing taken over.
    Unchanged,
    /// `data` is the file's state now; `by` is its last writer (`None` if it has none,
    /// e.g. written by RAK 1.0/1.1).
    Updated { by: Option<Writer> },
}

/// Size and modification time of a file: a cheap way to notice that it changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    len: u64,
    modified: SystemTime,
}

pub fn file_stamp(path: &Path) -> io::Result<FileStamp> {
    let m = fs::metadata(path)?;
    Ok(FileStamp { len: m.len(), modified: m.modified()? })
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault").field("path", &self.path).finish_non_exhaustive()
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s: OsString = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn bak_path(path: &Path) -> PathBuf {
    with_suffix(path, ".bak")
}

/// The file the vault path `path` leads to: `path` itself, unless its last component is a link.
/// Links in the folders above are left to the system, also where they lead elsewhere later. A
/// link that leads to no file, or that the system does not follow, is an error.
fn link_target(path: &Path) -> io::Result<PathBuf> {
    let mut at = path.to_path_buf();
    for _ in 0..=MAX_LINKS {
        match fs::symlink_metadata(&at) {
            Ok(m) if m.is_symlink() => {}
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => return Ok(at),
        }
        // Windows follows no link that lies on a share unless it is told to: anybody who can write
        // there could lead RAK to a file of this PC. `read_link` alone tells the way all the same.
        fs::metadata(&at)?;
        let to = fs::read_link(&at)?;
        // A relative link counts from the folder it really lies in: Windows takes a `..` after a
        // linked folder off the text of the path.
        let dir = at.parent().unwrap_or(Path::new(""));
        at = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()).join(to);
    }
    Err(io::Error::other("too many links"))
}

/// Write `bytes` to a random temp file next to `path`, flush it to disk and rename it
/// over `path`. On any error the temp file is removed and `path` is left untouched. A rename
/// that a virus scanner or sync client blocks for a moment is tried again (see
/// [`crate::transient`]).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_with(path, None, bytes, || Ok(()))
}

/// [`write_atomic`] with the permissions `access` instead of the default ones, asking `ready`
/// right before each attempt to rename: an error there leaves `path` untouched as well. Asked
/// again before every retry, so a file that changed while a scanner held it is noticed then.
fn write_atomic_with<E: From<io::Error>>(
    path: &Path,
    access: Option<&Access>,
    bytes: &[u8],
    mut ready: impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(io::Error::other)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = with_suffix(path, &format!(".tmp-{hex}"));
    let result = (|| -> Result<(), E> {
        let mut f = access.map_or_else(|| File::create_new(&tmp), |a| a.create(&tmp))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let mut patience = Patience::new();
        loop {
            ready()?;
            match injected(Op::Rename).and_then(|()| fs::rename(&tmp, path)) {
                Ok(()) => return Ok(()),
                Err(e) if patience.again(Op::Rename, &e) => {}
                Err(e) => return Err(e.into()),
            }
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The whole file at `path`; `None` if it holds more than `max` bytes (then at most one more
/// is read, also of a file that grows meanwhile) or is no plain file. A link is followed.
fn read_at_most(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    Ok(open_at_most(path, max)?.map(|(_, bytes)| bytes))
}

/// [`read_at_most`] and the file that the bytes come from.
fn open_at_most(path: &Path, max: u64) -> io::Result<Option<(File, Vec<u8>)>> {
    let Some(file) = plain_file::open_once(path, Link::Follow)? else { return Ok(None) };
    let len = file.metadata()?.len();
    if len > max {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len as usize)?;
    (&file).take(max + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= max).then_some((file, bytes)))
}

/// The bytes of the vault file (or a copy or backup of one) at `path`. One larger than
/// [`MAX_VAULT_BYTES`], or something that is no plain file, is no vault of ours:
/// [`VaultError::Corrupt`], without reading it.
pub fn read_vault_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    read_at_most(path, MAX_VAULT_BYTES)?.ok_or(VaultError::Corrupt)
}

/// [`read_vault_file`], tried again for up to two seconds while a scanner or sync client holds
/// the file.
pub fn read_patiently(path: &Path) -> Result<Vec<u8>, VaultError> {
    transient::retry(Op::Read, || read_at_most(path, MAX_VAULT_BYTES))?.ok_or(VaultError::Corrupt)
}

#[cfg(test)]
thread_local! {
    /// Tests: runs once just before the final rename of a save or password change, e.g. to
    /// let a colleague take the write lock over or save meanwhile.
    static BEFORE_RENAME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_rename() {
    if let Some(f) = BEFORE_RENAME.with(|h| h.borrow_mut().take()) {
        f();
    }
}

#[cfg(not(test))]
fn before_rename() {}

/// Right before the final rename (and before each retry of it): we still hold the write
/// lock, and the file is still `previous`, the state we read (and merged against) under it.
/// A writer that hung for longer than the stale limit may have lost the lock to a colleague
/// who saved meanwhile; it must not put an older state back. Otherwise
/// [`VaultError::Busy`]: nothing is written and the change stays in memory, so a retry
/// merges it with the newer file.
///
/// This narrows the lost-update window of a save to the moment between this read and the
/// rename. File systems offer no compare-and-swap rename that would close it; a writer that
/// keeps to the write lock never lands in it.
fn still_ours(path: &Path, lock: &WriteLock, previous: &[u8]) -> Result<(), VaultError> {
    before_rename();
    lock.check_held()?;
    match read_patiently(path) {
        Ok(now) if now == previous => Ok(()),
        _ => Err(VaultError::Busy { holder: UNKNOWN_WRITER.into() }),
    }
}

/// Write `bytes` to `path`, which must not exist. The name is reserved first with
/// `create_new` (atomic, also on SMB shares), so a file that appears there meanwhile is never
/// replaced; then the content goes in like any write, a temp file renamed over the empty
/// reservation. On any error the reservation is removed again, if it is still empty.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    File::create_new(path)?;
    write_reserved(path, None, bytes)
}

/// [`write_new`] for a file that is nobody's but the user's (macOS and Linux).
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let access = Access::of(&options.open(path)?)?;
    write_reserved(path, Some(&access), bytes)
}

/// The second half of [`write_new`]: `path` is the empty reservation.
fn write_reserved(path: &Path, access: Option<&Access>, bytes: &[u8]) -> Result<(), VaultError> {
    let reserved = || -> Result<(), VaultError> {
        match fs::metadata(path) {
            Ok(m) if m.len() == 0 => Ok(()),
            // Someone wrote into our reservation or replaced it: theirs now.
            _ => Err(VaultError::Io(io::Error::from(io::ErrorKind::AlreadyExists))),
        }
    };
    let result = write_atomic_with(path, access, bytes, reserved);
    if result.is_err() && reserved().is_ok() {
        let _ = fs::remove_file(path);
    }
    result
}

/// Remove `<name>.tmp-*` files next to `path` that are older than [`STALE_TMP_AGE`].
fn remove_stale_tmp_files(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { return };
    let prefix = format!("{}.tmp-", name.to_string_lossy());
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        if !e.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_TMP_AGE);
        if old {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Conflicts for the caller. Where the other side's author is unknown (they deleted the
/// record), the file's last writer stands in.
fn merge_conflict(mut conflicts: Vec<MergeConflict>, theirs: &VaultData) -> VaultError {
    let last = theirs.last_writer.as_ref().map(|w| w.who.clone());
    for c in conflicts.iter_mut().filter(|c| c.theirs_by.is_none()) {
        c.theirs_by.clone_from(&last);
    }
    VaultError::MergeConflict(conflicts)
}

impl UnlockedVault {
    fn loaded(
        path: &Path,
        file: PathBuf,
        header: Header,
        dek: Zeroizing<[u8; 32]>,
        bytes: &[u8],
        data: VaultData,
        stamp: Option<FileStamp>,
    ) -> UnlockedVault {
        UnlockedVault {
            path: path.to_path_buf(),
            file,
            header,
            dek,
            loaded_hash: sha256(bytes),
            base: data.clone(),
            writer: UNKNOWN_WRITER.into(),
            stamp,
            floor: None,
            events: Vec::new(),
            change_note: None,
            data,
        }
    }

    /// Create a new, empty vault at `path`. Fails if the file already exists.
    pub fn create(path: &Path, password: &str, kdf: KdfParams) -> Result<UnlockedVault, VaultError> {
        Self::create_with(path, password, kdf, VaultData::default())
    }

    /// Create a new vault at `path` holding `data`, in the format version it needs (with a
    /// `vault_id`: a team vault from the start). Fails if the file already exists.
    pub fn create_with(path: &Path, password: &str, kdf: KdfParams, data: VaultData) -> Result<UnlockedVault, VaultError> {
        let (header, dek) = new_header(password, kdf)?;
        let header = header.for_data(&data)?;
        let bytes = encode(&header, &dek, &data)?;
        write_new(path, &bytes)?;
        Ok(Self::loaded(path, path.to_path_buf(), header, dek, &bytes, data, file_stamp(path).ok()))
    }

    pub fn open(path: &Path, password: &str) -> Result<UnlockedVault, VaultError> {
        Self::open_above(path, password, None, None)
    }

    /// [`Self::open`] on a PC that saw this file before: `floor` is the newest state it saw
    /// there (`None`: first contact). A file below it is [`VaultError::RolledBack`], one far above
    /// it [`VaultError::Corrupt`] ([`Floor::check`]), told from the header alone before any key
    /// derivation, so an earlier master password is not even tried. `accept_revision`: the
    /// user confirmed taking over the older file at exactly this revision (then
    /// [`Self::write_back`] puts it above the floor); a file below the floor at any other
    /// revision, or with another key, is refused all the same, with its own values. The vault
    /// keeps `floor`.
    pub fn open_above(
        path: &Path,
        password: &str,
        floor: Option<Floor>,
        accept_revision: Option<u64>,
    ) -> Result<UnlockedVault, VaultError> {
        Self::open_above_by(path, password, |_| floor, accept_revision)
    }

    /// [`Self::open_above`] where the floor depends on which vault lies at `path`: `floor` is
    /// asked with the state of the file that is opened then ([`peek`]).
    pub fn open_above_by(
        path: &Path,
        password: &str,
        floor: impl FnOnce(&Floor) -> Option<Floor>,
        accept_revision: Option<u64>,
    ) -> Result<UnlockedVault, VaultError> {
        Self::open_checked(path, floor, accept_revision, |bytes| decode(bytes, password))
    }

    /// [`Self::open_above_by`] with the vault key's [`UnlockKey`] instead of the master
    /// password (biometric unlock, spec 21): the same checks in the same order, the floor
    /// before the key is tried; only the key derivation is left out. A key of another (an
    /// earlier) master password is [`VaultError::WrongPasswordOrCorrupt`].
    pub fn open_above_with_key(
        path: &Path,
        key: &UnlockKey,
        floor: impl FnOnce(&Floor) -> Option<Floor>,
        accept_revision: Option<u64>,
    ) -> Result<UnlockedVault, VaultError> {
        Self::open_checked(path, floor, accept_revision, |bytes| decode_with_kek(bytes, key.expose()))
    }

    fn open_checked(
        path: &Path,
        floor: impl FnOnce(&Floor) -> Option<Floor>,
        accept_revision: Option<u64>,
        decode: impl FnOnce(&[u8]) -> Result<(Header, Zeroizing<[u8; 32]>, VaultData), VaultError>,
    ) -> Result<UnlockedVault, VaultError> {
        let file = transient::retry(Op::Read, || link_target(path))?;
        // Stamp first: should the file change while we read, the next poll reads it again.
        let stamp = file_stamp(&file).ok();
        let bytes = read_patiently(&file)?;
        let theirs = peek(&bytes)?;
        let floor = floor(&theirs);
        match Floor::check(floor, &theirs) {
            Err(VaultError::RolledBack { other_key: false, .. }) if accept_revision == Some(theirs.revision) => {}
            checked => checked?,
        }
        let (header, dek, data) = decode(&bytes)?;
        // Only beside a vault of ours: a link in its place could lead to any file of this PC.
        remove_stale_tmp_files(&file);
        let mut v = Self::loaded(path, file, header, dek, &bytes, data, stamp);
        v.set_floor(floor);
        Ok(v)
    }

    /// What checks a master password against the key this vault uses now (spec 21).
    pub fn key_check(&self) -> KeyCheck {
        KeyCheck::of(&self.header)
    }

    /// The path the vault was opened by, for showing it and knowing it again.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The vault file itself: [`Self::path`], or where that led to when the vault was opened if
    /// it is a link to the file. The `.bak` and the lock files lie beside this one.
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// This vault, opened from [`Self::file`] of `old`, instead of `old`: it keeps the path that
    /// one was opened by, and its file.
    pub fn in_place_of(self, old: &UnlockedVault) -> UnlockedVault {
        UnlockedVault { path: old.path.clone(), file: old.file.clone(), ..self }
    }

    /// The format version of the file as we last read or wrote it (every write makes it
    /// the current one: 4, or 5 with serial/Hyper-V sessions).
    pub fn file_version(&self) -> u16 {
        self.header.version
    }

    /// The format version the next write produces: 4, or 5 when the data holds a serial or
    /// Hyper-V session (what [`Self::file_version`] returns after that write).
    pub fn next_file_version(&self) -> u16 {
        self.header.for_data(&self.data).map_or(self.header.version, |h| h.version)
    }

    /// Tests: create a vault file at `path` holding `data` in the older format `version`
    /// (1 to 3), as an earlier RAK left it. Fails if the file already exists.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn create_at_version(
        path: &Path,
        password: &str,
        kdf: KdfParams,
        data: VaultData,
        version: u16,
    ) -> Result<UnlockedVault, VaultError> {
        let (header, dek) = new_header(password, kdf)?;
        let header = Header { version, ..header };
        let bytes = encode(&header, &dek, &data)?;
        write_new(path, &bytes)?;
        Ok(Self::loaded(path, path.to_path_buf(), header, dek, &bytes, data, file_stamp(path).ok()))
    }

    /// Tests: give the vault file at `path` the revision `revision`, as anybody with the master
    /// password can. Returns its bytes.
    #[cfg(any(test, feature = "test-util"))]
    #[doc(hidden)]
    pub fn set_revision_of(path: &Path, password: &str, revision: u64) -> Result<Vec<u8>, VaultError> {
        let (header, dek, data) = decode(&read_vault_file(path)?, password)?;
        let bytes = encode(&Header { revision, ..header }, &dek, &data)?;
        fs::write(path, &bytes)?;
        Ok(bytes)
    }

    /// The newest state of this file the caller saw before (its high-water mark, e.g. kept
    /// in the local settings); `None` if there is none. One that does not count for the state last
    /// read or written ([`Floor::counts_for`]) is dropped: it must not count once the vault gets
    /// nearer to it.
    pub fn set_floor(&mut self, floor: Option<Floor>) {
        let own = Floor::of(&self.header);
        self.floor = floor.filter(|f| f.counts_for(&own));
    }

    /// The lowest file state this vault accepts: the higher of the floor it was given and
    /// the state it last read or wrote itself. Refresh, save, reopen and password change
    /// refuse a file below it with [`VaultError::RolledBack`]. After each of them it is the
    /// state to keep as the new high-water mark.
    pub fn floor(&self) -> Floor {
        let own = Floor::of(&self.header);
        match self.floor {
            Some(f) if f.revision > own.revision => f,
            _ => own,
        }
    }

    /// [`key_fingerprint`] of the data key this vault reads and writes with. It changes with a
    /// password change or a reopen with a colleague's new password, and with nothing else.
    pub fn key_fingerprint(&self) -> [u8; 32] {
        key_fingerprint(&self.header.salt, &self.header.kdf)
    }

    /// [`Floor::check`] of the file `bytes` against [`Self::floor`]. A file whose header cannot be
    /// read is left to the caller, as before.
    fn check_floor(&self, bytes: &[u8]) -> Result<(), VaultError> {
        peek(bytes).map_or(Ok(()), |theirs| Floor::check(Some(self.floor()), &theirs))
    }

    /// `Benutzer@Rechner` written into `modified_by`, `last_writer` and the write lock.
    pub fn set_writer(&mut self, who: String) {
        self.writer = who;
    }

    /// Size and modification time of the file as we last read or wrote it.
    pub fn stamp(&self) -> Option<FileStamp> {
        self.stamp
    }

    /// The content of the file as we last read or wrote it: the base of the next merge.
    /// `data` minus `base` is the own change not saved yet.
    pub fn base(&self) -> &VaultData {
        &self.base
    }

    /// The file's bytes and its permissions, which every file written in its place gets.
    fn read_file(&self) -> Result<(Vec<u8>, Access), VaultError> {
        let (file, bytes) = transient::retry(Op::Read, || open_at_most(&self.file, MAX_VAULT_BYTES))
            .map_err(|e| if e.kind() == io::ErrorKind::NotFound { VaultError::Missing } else { e.into() })?
            .ok_or(VaultError::Corrupt)?;
        Ok((bytes, Access::of(&file)?))
    }

    /// Fails with [`VaultError::Conflict`] if the file changed since we read it, or
    /// [`VaultError::Missing`] if it is gone.
    fn current_file_unchanged(&self) -> Result<(Vec<u8>, Access), VaultError> {
        let on_disk = self.read_file()?;
        if sha256(&on_disk.0) != self.loaded_hash {
            return Err(VaultError::Conflict);
        }
        Ok(on_disk)
    }

    /// Whether the file on disk is a team vault: version 3 (1.4) says so itself; from version 4
    /// on every file has the same version, so the payload says (readable only with our key).
    fn their_file_is_team(&self, bytes: &[u8], header: &Result<Header, VaultError>) -> bool {
        match header {
            Ok(h) if h.version == TEAM_VERSION => true,
            Ok(h) if h.version > TEAM_VERSION => {
                self.same_key(h) && decode_with_dek(bytes, &self.dek).is_ok_and(|(_, d)| d.vault_id.is_some())
            }
            _ => false,
        }
    }

    /// Whether a file header uses this vault's data key. Salt and KDF parameters change
    /// with every new key (password change), so they identify it.
    fn same_key(&self, h: &Header) -> bool {
        h.salt == self.header.salt && h.kdf == self.header.kdf
    }

    /// The write lock `<vault>.writing`. A vanished folder (USB stick removed) is
    /// [`VaultError::Missing`], as for the file itself.
    fn write_lock(&self) -> Result<WriteLock, VaultError> {
        match writelock::acquire(&self.file, &self.writer, writelock::TIMEOUT) {
            Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Err(VaultError::Missing),
            other => other,
        }
    }

    /// Memory in step with the file just written (still under the write lock). The audit
    /// events and the change note it carried are done.
    fn written(&mut self, header: Header, bytes: &[u8]) {
        self.header = header;
        self.floor = None;
        self.loaded_hash = sha256(bytes);
        self.base = self.data.clone();
        self.stamp = file_stamp(&self.file).ok();
        self.events.clear();
        self.change_note = None;
    }

    /// A vault-level audit event (password changed, restored, format upgraded, import
    /// summary, policy changed, check acknowledged, ...). It waits until the next successful
    /// write and is chained there; a failed write keeps it queued.
    pub fn push_event(&mut self, e: PendingEntry) {
        self.events.push(e);
    }

    /// Takes back the newest queued event, e.g. when the caller undoes the change it
    /// describes after a failed write.
    pub fn retract_last_event(&mut self) -> Option<PendingEntry> {
        self.events.pop()
    }

    /// A note (e.g. `"import"`) for the own-change entries of the next successful write
    /// whose record is one of `records`, and for no other: a change made by hand while the
    /// noted one waits for its save is logged without it. Cleared by that write; `None`
    /// clears it now.
    pub fn set_change_note(&mut self, note: Option<String>, records: HashSet<Uuid>) {
        self.change_note = note.map(|n| (n, records));
    }

    /// Whether vault-level audit events wait for the next successful write.
    pub fn has_pending_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Append this PC's entries to `data.audit` (the log as it will be written: the file's,
    /// or ours without a merge), all with `self.writer` and `now`: own changes from `base`
    /// to `data` (with the change note), the queued events, then `extra` (events of this
    /// write only). Then the log is pruned with `data`'s policy and the `Pruned` entry
    /// chained too ([`audit::seal`]). Under the write lock, before encoding; the queue is
    /// cleared only once the file is written ([`Self::written`]).
    fn seal_audit(&self, data: &mut VaultData, now: i64, extra: Vec<PendingEntry>) {
        let mut entries = audit::own_changes(&self.base, data, &self.data);
        if let Some((note, records)) = &self.change_note {
            for e in entries.iter_mut().filter(|e| e.record.is_some_and(|r| records.contains(&r))) {
                e.note = Some(note.clone());
            }
        }
        entries.extend(self.events.iter().cloned());
        entries.extend(extra);
        let policy = data.audit_policy.clone().unwrap_or_default();
        audit::seal(&mut data.audit, entries, &policy, &self.writer, now);
    }

    /// The state in memory as it is to be written without a merge: the log is the one we
    /// last read or wrote.
    fn unmerged(&self) -> VaultData {
        let mut d = self.data.clone();
        d.audit.clone_from(&self.base.audit);
        d
    }

    /// [`Self::save_with`] without picks.
    pub fn save(&mut self) -> Result<SaveOutcome, VaultError> {
        self.save_with(&Picks::new())
    }

    /// Save under the write lock and keep the previous file as `.bak`.
    ///
    /// Is the file still what we last read or wrote, it is simply replaced. Otherwise
    /// someone else saved meanwhile: a file with another data key fails with
    /// [`VaultError::PasswordChanged`]; a vault without `vault_id` fails with
    /// [`VaultError::Conflict`] as in 1.1, unless the file has become a team vault (a
    /// colleague converted it); a team vault is merged record by record with the file and
    /// written, and takes over the file's `vault_id`. Records both sides changed
    /// differently fail with [`VaultError::MergeConflict`] until `picks` decides them;
    /// `data` keeps the own change then. Records new or changed since the last read get `modified_by`. Should
    /// the write lock have been lost meanwhile (we hung past its stale limit), or the file
    /// have changed anyway, nothing is written: [`VaultError::Busy`]. A file below or far above
    /// [`Self::floor`] is neither merged nor overwritten ([`Floor::check`]).
    pub fn save_with(&mut self, picks: &Picks) -> Result<SaveOutcome, VaultError> {
        let lock = self.write_lock()?;
        let (previous, access) = self.read_file()?;
        self.check_floor(&previous)?;
        merge::stamp_changes(&self.base, &mut self.data, &self.writer);
        let mut outcome = SaveOutcome::default();
        let mut revision = self.header.revision;
        let mut merged = None;
        if sha256(&previous) != self.loaded_hash {
            // Another data key: a colleague changed the master password, whether the vault is
            // a team vault or not (as `refresh_from` reports it).
            let their_header = Header::parse(&previous);
            if their_header.as_ref().is_ok_and(|h| !self.same_key(h)) {
                return Err(VaultError::PasswordChanged);
            }
            // Without `vault_id` this is the 1.1 conflict, unless a colleague made the file a
            // team vault meanwhile (rollout day): then it is merged like a team save, and the
            // merge takes over their `vault_id`.
            if self.data.vault_id.is_none() && !self.their_file_is_team(&previous, &their_header) {
                return Err(VaultError::Conflict);
            }
            their_header?;
            let (their_header, theirs) = decode_with_dek(&previous, &self.dek)?;
            let m = merge(&self.base, &self.data, &theirs, picks).map_err(|c| merge_conflict(c, &theirs))?;
            // At or above ours, or ours does not count for it ([`Self::check_floor`]).
            revision = their_header.revision;
            let from = theirs.last_writer.map_or_else(|| UNKNOWN_WRITER.to_string(), |w| w.who);
            outcome = SaveOutcome { merged_from: Some(from), restored: m.restored };
            merged = Some(m.data);
        }
        // The merge keeps the file's log; without one it is ours as last read or written.
        let mut data = merged.unwrap_or_else(|| self.unmerged());
        let now = now_ms();
        data.last_writer = Some(Writer { who: self.writer.clone(), at_ms: now });
        self.seal_audit(&mut data, now, Vec::new());
        let mut header = self.header.for_data(&data)?;
        header.revision = next_revision(revision)?;
        let bytes = encode(&header, &self.dek, &data)?;
        write_atomic_with(&bak_path(&self.file), Some(&access), &previous, || Ok::<_, io::Error>(()))?;
        write_atomic_with(&self.file, Some(&access), &bytes, || still_ours(&self.file, &lock, &previous))?;
        self.data = data;
        self.written(header, &bytes);
        Ok(outcome)
    }

    /// Whether the state in memory differs from the file's as last read or written by us
    /// (a change not yet on the disk).
    pub fn has_own_change(&self) -> bool {
        self.data != self.base
    }

    /// Whether `bytes` are exactly the file as last read or written by us.
    pub fn is_last_read(&self, bytes: &[u8]) -> bool {
        sha256(bytes) == self.loaded_hash
    }

    /// Take over the file's state, read by the caller without any lock (`bytes`, at
    /// `stamp`): `data` and the merge base become its content. No key derivation, so
    /// this is quick.
    ///
    /// [`Refreshed::Unchanged`] and nothing taken over: the same content as last read or
    /// written (only the stamp is kept), bytes older than our own last save or password
    /// change (read before it finished), or an own change not saved yet. A file with
    /// another data key (a colleague changed the master password):
    /// [`VaultError::PasswordChanged`]. A file below [`Self::floor`] that is still on disk
    /// as read: [`VaultError::RolledBack`]; one far above it: [`VaultError::Corrupt`].
    pub fn refresh_from(&mut self, bytes: &[u8], stamp: FileStamp) -> Result<Refreshed, VaultError> {
        let hash = sha256(bytes);
        if hash == self.loaded_hash {
            self.stamp = Some(stamp);
            return Ok(Refreshed::Unchanged);
        }
        let their_header = Header::parse(bytes)?;
        let floor = self.floor();
        let theirs = Floor::of(&their_header);
        // Every writer takes the larger revision plus one under the write lock, so these
        // bytes were either read before our own last write finished (the file has moved
        // on since: no news, the next poll sees it), or the file was put back to an
        // older state. Only the content tells: the stamp may not change within one
        // tick of a share's clock.
        if theirs.revision <= floor.revision && read_vault_file(&self.file).ok().as_deref() != Some(bytes) {
            return Ok(Refreshed::Unchanged);
        }
        Floor::check(Some(floor), &theirs)?;
        if !self.same_key(&their_header) {
            return Err(VaultError::PasswordChanged);
        }
        if self.data != self.base {
            return Ok(Refreshed::Unchanged);
        }
        let (their_header, data) = decode_with_dek(bytes, &self.dek)?;
        self.header.revision = their_header.revision;
        // A colleague's save may have moved the file to another format version.
        self.header.version = their_header.version;
        self.floor = None;
        self.loaded_hash = hash;
        self.stamp = Some(stamp);
        self.base = data.clone();
        self.data = data;
        Ok(Refreshed::Updated { by: self.data.last_writer.clone() })
    }

    /// Open the file again with its new master password (a colleague changed it) and keep
    /// working with its key. The own unsaved change is merged onto the file's state, with
    /// the state before as base. Should that conflict, [`VaultError::MergeConflict`] is
    /// returned: the new key is in use anyway and `data` keeps the own change, so
    /// [`Self::save_with`] resolves it. A wrong password changes nothing, nor does a file
    /// below [`Self::floor`] ([`VaultError::RolledBack`], before the password is tried).
    pub fn reopen(&mut self, password: &str) -> Result<(), VaultError> {
        let fresh = match UnlockedVault::open_above(&self.file, password, Some(self.floor()), None) {
            Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Err(VaultError::Missing),
            other => other,
        }?;
        self.reopen_with(fresh)
    }

    /// [`Self::reopen`] with [`Self::file`] already opened with the new password (`fresh`, by
    /// [`Self::open_above`] with [`Self::floor`]), e.g. without the caller's own lock held
    /// while the key was derived. `fresh` must be this vault's file; should the floor have
    /// risen meanwhile above the file read, [`VaultError::RolledBack`] and nothing changes.
    pub fn reopen_with(&mut self, fresh: UnlockedVault) -> Result<(), VaultError> {
        if fresh.path != self.file {
            return Err(VaultError::Conflict);
        }
        Floor::check(Some(self.floor()), &Floor::of(&fresh.header))?;
        let UnlockedVault { header, dek, loaded_hash, base: theirs, stamp, .. } = fresh;
        self.header = header;
        self.floor = None;
        self.dek = dek;
        // Without an own change the file's state is taken as it is, like in `refresh_from`: a
        // merge may repair it (an entry twice, a lost folder), and that would count as an own
        // change nobody saves, so the poll took nothing over any more.
        self.data = if self.has_own_change() {
            merge(&self.base, &self.data, &theirs, &Picks::new()).map_err(|c| merge_conflict(c, &theirs))?.data
        } else {
            theirs.clone()
        };
        self.base = theirs;
        self.loaded_hash = loaded_hash;
        self.stamp = stamp;
        Ok(())
    }

    /// "Meinen Stand zurückschreiben": the file was put back below [`Self::floor`], or the
    /// vault was opened from such a file on purpose ([`Self::open_above`]). The state in
    /// memory is written under the write lock with the current key and the revision
    /// max(floor, file) + 1, so every PC takes it as the newest. It is not merged with that
    /// file (its differences are nobody's changes), and that file does not become the
    /// `.bak`. The same check before the rename as in [`Self::save_with`].
    ///
    /// Is the file no longer below the floor (a colleague wrote back first), this is a
    /// normal [`Self::save`], merging with their state instead of overwriting it.
    pub fn write_back(&mut self) -> Result<SaveOutcome, VaultError> {
        let lock = self.write_lock()?;
        let (previous, access) = self.read_file()?;
        let theirs = peek(&previous)?;
        let floor = self.floor();
        if !floor.refuses(&theirs) {
            drop(lock);
            return self.save();
        }
        merge::stamp_changes(&self.base, &mut self.data, &self.writer);
        // The log in memory is kept: it is a superset of the older file's.
        let mut data = self.data.clone();
        let now = now_ms();
        data.last_writer = Some(Writer { who: self.writer.clone(), at_ms: now });
        self.seal_audit(&mut data, now, vec![vault_event(AuditAction::WrittenBack, None)]);
        let mut header = self.header.for_data(&data)?;
        header.revision = next_revision(floor.revision.max(theirs.revision))?;
        let bytes = encode(&header, &self.dek, &data)?;
        write_atomic_with(&self.file, Some(&access), &bytes, || still_ours(&self.file, &lock, &previous))?;
        self.data = data;
        self.written(header, &bytes);
        Ok(SaveOutcome::default())
    }

    /// "Aus Sicherung wiederherstellen": sessions, folders, central credentials and known
    /// hosts become those of `backup` (file revision `revision`). The vault keeps its own
    /// `vault_id` (and key) and its current audit log, the newer chain; a `Restored` event
    /// with the revision as note is queued. Nothing is written yet.
    pub fn replace_content(&mut self, backup: VaultData, revision: u64) {
        let VaultData { folders, sessions, known_hosts, credentials, .. } = backup;
        self.data.folders = folders;
        self.data.sessions = sessions;
        self.data.known_hosts = known_hosts;
        self.data.credentials = credentials;
        self.push_event(vault_event(AuditAction::Restored, Some(revision.to_string())));
    }

    /// Write the current state (encrypted with the same key) to a new file.
    pub fn save_as_copy(&self, dest: &Path) -> Result<(), VaultError> {
        write_new(dest, &self.encode_copy()?)
    }

    /// [`Self::save_as_copy`] that only the user may read (macOS and Linux): RAK makes this one
    /// unasked, and the vault may be private.
    pub fn save_recovery_copy(&self, dest: &Path) -> Result<(), VaultError> {
        write_private(dest, &self.encode_copy()?)
    }

    fn encode_copy(&self) -> Result<Vec<u8>, VaultError> {
        let header = Header { revision: self.copy_revision(), ..self.header.for_data(&self.data)? };
        encode(&header, &self.dek, &self.data)
    }

    /// The revision of a copy in a file of its own: the vault's. Where that is one no vault gets to
    /// by its writes, it starts again like a new vault, so that a first contact takes the copy.
    fn copy_revision(&self) -> u64 {
        Some(self.header.revision).filter(|r| *r <= MAX_REVISION_STEP).unwrap_or_default()
    }

    /// New salt, new data key, everything re-encrypted. The `.bak` is rewritten with the
    /// new key too, so the old password opens nothing any more. If the `.bak` cannot be
    /// rewritten it is deleted; if even that fails, [`VaultError::BackupNotRotated`] is
    /// returned — the main file and this vault already use the new password then. Runs
    /// under the write lock like [`Self::save_with`], with the same checks: the file below
    /// [`Self::floor`] is [`VaultError::RolledBack`], else changed since we read it
    /// [`VaultError::Conflict`]. The new revision is the file's plus one, as for any write.
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        self.change_password_to(NewKey::derive(new_password, kdf)?)
    }

    /// [`Self::change_password`] with the new key derived ahead ([`NewKey::derive`]).
    pub fn change_password_to(&mut self, key: NewKey) -> Result<(), VaultError> {
        let lock = self.write_lock()?;
        let (on_disk, access) = self.read_file()?;
        self.check_floor(&on_disk)?;
        if sha256(&on_disk) != self.loaded_hash {
            return Err(VaultError::Conflict);
        }
        let NewKey { header: fresh, dek } = key;
        let mut data = self.unmerged();
        let now = now_ms();
        // Like any write: colleagues see who wrote the file last, and when.
        data.last_writer = Some(Writer { who: self.writer.clone(), at_ms: now });
        // The event carries no value of any kind, and is chained only with this write.
        self.seal_audit(&mut data, now, vec![vault_event(AuditAction::PasswordChanged, None)]);
        let mut header = fresh.for_data(&data)?;
        header.revision = next_revision(self.header.revision)?;
        let bytes = encode(&header, &dek, &data)?;
        write_atomic_with(&self.file, Some(&access), &bytes, || still_ours(&self.file, &lock, &on_disk))?;
        // From here on the file on disk uses the new key: keep memory in step first.
        self.dek = dek;
        self.data = data;
        self.written(header, &bytes);

        let bak_file = bak_path(&self.file);
        let bak = encode(&self.header, &self.dek, &self.data)?;
        if write_atomic_with(&bak_file, Some(&access), &bak, || Ok::<_, io::Error>(())).is_err() {
            match fs::remove_file(&bak_file) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(VaultError::BackupNotRotated),
            }
        }
        Ok(())
    }

    /// Re-encrypt a standalone copy under a new password (new salt, new data key), in
    /// place and without a `.bak`. At any revision: RAK 1.9.5 and older gave a copy that of the
    /// vault, also a raised one, and the caller deletes a copy that keeps the old password. The
    /// new revision is one above [`Self::copy_revision`], so a first contact takes it.
    pub fn rekey_file(path: &Path, old_password: &str, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        let v = UnlockedVault::open_above_by(path, old_password, |file| Some(*file), None)?;
        let (_, access) = v.current_file_unchanged()?;
        let (fresh, dek) = new_header(new_password, kdf)?;
        let mut header = fresh.for_data(&v.data)?;
        header.revision = next_revision(v.copy_revision())?;
        let bytes = encode(&header, &dek, &v.data)?;
        write_atomic_with(&v.file, Some(&access), &bytes, || Ok::<_, io::Error>(()))?;
        Ok(())
    }

    /// Copy the encrypted vault file as it is on disk to `dest` (at another revision only where
    /// [`Self::copy_revision`] says so).
    pub fn export_backup(&self, dest: &Path) -> Result<(), VaultError> {
        let (mut bytes, _) = self.current_file_unchanged()?;
        let revision = self.copy_revision();
        if revision != self.header.revision {
            bytes = encode(&Header { revision, ..self.header.clone() }, &self.dek, &self.base)?;
        }
        write_new(dest, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, Uuid};

    fn team(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let p = dir.join("team.rmvault");
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_with(&p, "pw", KdfParams::MIN, data).unwrap();
        p
    }

    fn opened_by(p: &Path, who: &str) -> UnlockedVault {
        let mut v = UnlockedVault::open(p, "pw").unwrap();
        v.set_writer(who.into());
        v
    }

    fn folder(name: &str) -> Folder {
        Folder { id: Uuid::new_v4(), parent: None, name: name.into(), modified_ms: 1, modified_by: None, icon: None, color: None }
    }

    fn names(d: &VaultData) -> Vec<String> {
        let mut n: Vec<String> = d.folders.iter().map(|f| f.name.clone()).collect();
        n.sort();
        n
    }

    /// What a PC that never saw a vault takes at most, and how far above its mark one that did.
    const FIRST: u64 = 1 << 40;
    const STEP: u64 = 1 << 32;
    /// A mark this far above a file does not count for it.
    const FAR: u64 = 1 << 28;
    /// The highest revision a write gives.
    const TOP: u64 = 1 << 62;

    /// The team vault at `p` with the revision `revision`, as anybody with the master password
    /// can write it. Returns its bytes.
    fn at_revision(p: &Path, revision: u64) -> Vec<u8> {
        UnlockedVault::set_revision_of(p, "pw", revision).unwrap()
    }

    #[test]
    fn a_revision_far_above_the_known_state_is_a_damaged_file() {
        let dir = tempfile::tempdir().unwrap();
        for revision in [STEP + 2, FIRST, FIRST + 1, 1 << 53, TOP - STEP, TOP, TOP + 1, 1 << 63, (1 << 63) + 1, u64::MAX] {
            let p = team(&dir.path().join(revision.to_string()));
            let mut a = opened_by(&p, "a@pc1");
            a.save().unwrap();
            let (seen, good) = (a.floor(), fs::read(&p).unwrap());
            assert_eq!(seen.revision, 1);
            let bytes = at_revision(&p, revision);
            fs::remove_file(bak_path(&p)).unwrap();

            // Nothing takes it over: the poll, a save that would merge with it, any other write.
            assert!(matches!(a.refresh_from(&bytes, file_stamp(&p).unwrap()), Err(VaultError::Corrupt)), "{revision}");
            a.data.folders.push(folder("mine"));
            assert!(matches!(a.save(), Err(VaultError::Corrupt)), "{revision}");
            assert!(matches!(a.write_back(), Err(VaultError::Corrupt)), "{revision}");
            assert!(a.change_password("other", KdfParams::MIN).is_err(), "{revision}");
            assert!(matches!(a.reopen("pw"), Err(VaultError::Corrupt)), "{revision}");
            // An open on a PC that saw the vault before, also of the file the user confirmed.
            for accepted in [None, Some(revision)] {
                let r = UnlockedVault::open_above(&p, "pw", Some(seen), accepted);
                assert!(matches!(r, Err(VaultError::Corrupt)), "{revision}, {accepted:?}");
            }
            assert_eq!(a.floor(), seen, "{revision}: the state it saw stays");
            assert_eq!(fs::read(&p).unwrap(), bytes, "{revision}: nothing written");
            assert!(!bak_path(&p).exists() && tmp_files(p.parent().unwrap()).is_empty(), "{revision}");
            // First contact.
            let first = UnlockedVault::open(&p, "pw");
            assert_eq!(first.is_ok(), revision <= FIRST, "{revision}: {first:?}");

            // The good file is back: the own change is saved onto it, one revision above.
            fs::write(&p, &good).unwrap();
            a.save().unwrap();
            assert_eq!(peek(&fs::read(&p).unwrap()).unwrap().revision, 2, "{revision}");
        }
    }

    #[test]
    fn a_file_with_another_key_and_a_far_revision_does_not_ask_for_its_password() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        opened_by(&p, "b@pc2").change_password("other", KdfParams::MIN).unwrap();
        let bytes = UnlockedVault::set_revision_of(&p, "other", FIRST).unwrap();
        assert!(matches!(a.refresh_from(&bytes, file_stamp(&p).unwrap()), Err(VaultError::Corrupt)));
        assert!(matches!(a.save(), Err(VaultError::Corrupt)));
        assert!(matches!(a.reopen("other"), Err(VaultError::Corrupt)));
        assert!(a.reopen("pw").is_err());
        assert_eq!(a.floor().revision, 0);
    }

    #[test]
    fn a_pc_that_was_away_for_long_still_takes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        for revision in [100_000, STEP] {
            let p = team(&dir.path().join(revision.to_string()));
            let (mut a, mut b) = (opened_by(&p, "a@pc1"), opened_by(&p, "b@pc2"));
            let seen = a.floor();
            let bytes = at_revision(&p, revision);
            assert!(UnlockedVault::open_above(&p, "pw", Some(seen), None).is_ok(), "{revision}");
            assert!(matches!(a.refresh_from(&bytes, file_stamp(&p).unwrap()), Ok(Refreshed::Updated { .. })), "{revision}");
            assert_eq!(a.floor().revision, revision);
            b.data.folders.push(folder("mine"));
            b.save().unwrap();
            assert_eq!(b.floor().revision, revision + 1, "merged with it");
        }
    }

    #[test]
    fn a_mark_far_above_a_good_file_does_not_block_it() {
        // The state a PC keeps after it took a file with such a revision over.
        let dir = tempfile::tempdir().unwrap();
        for revision in [FAR, FAR + 1, FAR + 2, STEP, STEP + 50, FIRST + 1, 1 << 50, TOP - FIRST, TOP, TOP + 1, 1 << 63, u64::MAX] {
            let p = team(&dir.path().join(revision.to_string()));
            let good = fs::read(&p).unwrap();
            let mark = Floor { revision, ..peek(&good).unwrap() };
            let mut v = UnlockedVault::open_above(&p, "pw", Some(mark), None).unwrap();
            assert_eq!(v.floor().revision, 0, "{revision}: the mark to keep from now on");
            // Nor does it come back while the vault gets nearer to it.
            for next in 1..4 {
                v.save().unwrap();
                assert_eq!(v.floor().revision, next, "{revision}");
            }
            v.reopen("pw").unwrap();
        }
        let p = team(&dir.path().join("near"));
        let mark = Floor { revision: FAR - 1, ..peek(&fs::read(&p).unwrap()).unwrap() };
        let r = UnlockedVault::open_above(&p, "pw", Some(mark), None);
        assert!(matches!(r, Err(VaultError::RolledBack { .. })), "a nearer one counts: {r:?}");
    }

    #[test]
    fn a_good_file_put_back_while_the_vault_is_open_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        for revision in [FAR, FAR + 1, FAR + 2, STEP, 1 << 50, TOP, u64::MAX] {
            for how in ["poll", "save", "reopen"] {
                let case = format!("{revision}-{how}");
                let p = team(&dir.path().join(&case));
                let good = fs::read(&p).unwrap();
                let forged = at_revision(&p, revision);
                let mut v = UnlockedVault::open_above(&p, "pw", Some(peek(&forged).unwrap()), None).unwrap();
                fs::write(&p, &good).unwrap();
                let stamp = file_stamp(&p).unwrap();
                match how {
                    "poll" => assert!(matches!(v.refresh_from(&good, stamp), Ok(Refreshed::Updated { .. })), "{case}"),
                    "reopen" => v.reopen("pw").unwrap(),
                    _ => v.data.folders.push(folder("mine")),
                }
                if how != "save" {
                    assert_eq!(v.floor().revision, 0, "{case}: the mark to keep from now on");
                }
                for _ in 0..3 {
                    v.save().unwrap_or_else(|e| panic!("{case}: {e:?}"));
                }
                assert_eq!(v.floor().revision, 3, "{case}");
                assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data).len(), usize::from(how == "save"), "{case}");
            }
        }
    }

    #[test]
    fn bytes_from_before_a_large_step_are_not_taken_once_the_file_moved_on() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let read_before = fs::read(&p).unwrap();
        let mut v = opened_by(&p, "a@pc1");
        let forged = at_revision(&p, STEP);
        assert!(matches!(v.refresh_from(&forged, file_stamp(&p).unwrap()), Ok(Refreshed::Updated { .. })));
        assert_eq!(v.refresh_from(&read_before, file_stamp(&p).unwrap()).unwrap(), Refreshed::Unchanged);
        assert_eq!(v.floor().revision, STEP);
    }

    #[test]
    fn a_vault_with_a_high_revision_goes_on_where_it_is_known() {
        // Written while an earlier RAK took it over, and used since.
        let dir = tempfile::tempdir().unwrap();
        for high in [FIRST + 5, 1 << 50, TOP - 5, TOP + 5, u64::MAX] {
            let p = team(&dir.path().join(high.to_string()));
            let before = at_revision(&p, high - 1);
            let mark = peek(&at_revision(&p, high)).unwrap();
            let mut a = UnlockedVault::open_above(&p, "pw", Some(mark), None).unwrap();
            let mut b = UnlockedVault::open_above(&p, "pw", Some(mark), None).unwrap();
            a.data.folders.push(folder("from-a"));
            // Above the highest revision it can only be read.
            assert_eq!(a.save().is_ok(), high < TOP, "{high}");
            if high < TOP {
                let bytes = fs::read(&p).unwrap();
                assert!(matches!(b.refresh_from(&bytes, file_stamp(&p).unwrap()), Ok(Refreshed::Updated { .. })), "{high}");
                // An older file is still older, and taken over on purpose it is the newest for all.
                fs::write(&p, &before).unwrap();
                assert!(matches!(b.save(), Err(VaultError::RolledBack { .. })), "{high}");
                a.write_back().unwrap();
                assert_eq!(a.floor().revision, high + 2);
                let bytes = fs::read(&p).unwrap();
                assert!(matches!(b.refresh_from(&bytes, file_stamp(&p).unwrap()), Ok(Refreshed::Updated { .. })), "{high}");
                // Raised once more, it is back at the state from before.
                let known = fs::read(&p).unwrap();
                let forged = at_revision(&p, high + STEP);
                assert!(matches!(b.refresh_from(&forged, file_stamp(&p).unwrap()), Ok(Refreshed::Updated { .. })), "{high}");
                fs::write(&p, &known).unwrap();
                assert!(UnlockedVault::open_above(&p, "pw", Some(b.floor()), None).is_ok(), "{high}");
            }
            // A PC that does not know it cannot tell; a copy starts again and opens everywhere.
            assert!(matches!(UnlockedVault::open(&p, "pw"), Err(VaultError::Corrupt)), "{high}");
            let copy = p.with_file_name("copy.rmvault");
            a.save_as_copy(&copy).unwrap();
            let mut v = UnlockedVault::open(&copy, "pw").unwrap();
            assert_eq!(names(&v.data), ["from-a"], "{high}");
            v.save().unwrap();
            let export = p.with_file_name("export.rmvault");
            UnlockedVault::open_above(&p, "pw", Some(a.floor()), None).unwrap().export_backup(&export).unwrap();
            UnlockedVault::open(&export, "pw").unwrap().save().unwrap();
            // Put in place of the vault, it is the vault for the PCs that know it as well.
            fs::copy(&export, &p).unwrap();
            assert!(UnlockedVault::open_above(&p, "pw", Some(a.floor()), None).is_ok(), "{high}");
        }
    }

    #[test]
    fn a_copy_of_any_revision_gets_a_new_password() {
        // RAK 1.9.5 and older wrote a copy with the revision of the vault, however high that was.
        let dir = tempfile::tempdir().unwrap();
        for revision in [0, STEP, STEP + 1, FIRST + 1, TOP - 1, TOP, TOP + 1, u64::MAX] {
            let p = team(&dir.path().join(revision.to_string()));
            let mut v = opened_by(&p, "a@pc1");
            v.data.folders.push(folder("mine"));
            v.save().unwrap();
            at_revision(&p, revision);
            UnlockedVault::rekey_file(&p, "pw", "new", KdfParams::MIN).unwrap_or_else(|e| panic!("{revision}: {e:?}"));
            assert!(matches!(UnlockedVault::open(&p, "pw"), Err(VaultError::WrongPasswordOrCorrupt)), "{revision}");
            // Any PC takes it, and it can be written.
            let mut v = UnlockedVault::open(&p, "new").unwrap();
            assert_eq!(names(&v.data), ["mine"], "{revision}");
            assert_eq!(v.floor().revision, if revision <= STEP { revision + 1 } else { 1 }, "{revision}");
            v.save().unwrap();
        }
    }

    #[test]
    fn no_write_goes_above_the_highest_revision() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let older = at_revision(&p, TOP - 1);
        let bytes = at_revision(&p, TOP);
        let mark = peek(&bytes).unwrap();
        let mut a = UnlockedVault::open_above(&p, "pw", Some(mark), None).unwrap();
        assert_eq!(a.floor().revision, TOP);
        a.data.folders.push(folder("neu"));
        assert!(matches!(a.save(), Err(VaultError::Corrupt)));
        assert!(matches!(a.change_password("other", KdfParams::MIN), Err(VaultError::Corrupt)));
        assert_eq!(fs::read(&p).unwrap(), bytes, "nothing written");
        fs::write(&p, &older).unwrap();
        assert!(matches!(a.write_back(), Err(VaultError::Corrupt)));
        assert_eq!(fs::read(&p).unwrap(), older, "nothing written");
        // The last one that still goes.
        let mut b = UnlockedVault::open_above(&p, "pw", Some(peek(&older).unwrap()), None).unwrap();
        b.save().unwrap();
        assert_eq!(b.floor().revision, TOP);
        assert!(UnlockedVault::open_above(&p, "pw", Some(b.floor()), None).is_ok());
    }

    fn tmp_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect()
    }

    /// Run `f` once just before the next final rename on this thread.
    fn on_rename(f: impl FnOnce() + 'static) {
        BEFORE_RENAME.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    /// The writer that hangs: a save or a password change.
    fn write(v: &mut UnlockedVault, change_password: bool) -> Result<(), VaultError> {
        if change_password {
            v.change_password("neu", KdfParams::MIN)
        } else {
            v.save().map(|_| ())
        }
    }

    /// Make the file at `p` `len` bytes long, without writing them where the disk allows it.
    fn grow(p: &Path, len: u64) {
        fs::OpenOptions::new().write(true).open(p).unwrap().set_len(len).unwrap();
    }

    #[test]
    fn a_file_is_read_up_to_the_limit_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        fs::write(&p, b"abc").unwrap();
        assert_eq!(read_at_most(&p, 3).unwrap().unwrap(), b"abc");
        assert_eq!(read_at_most(&p, 2).unwrap(), None);
        assert_eq!(read_at_most(&dir.path().join("missing"), 3).unwrap_err().kind(), io::ErrorKind::NotFound);
        // Says it is empty but is not, like a file that grows while it is read.
        #[cfg(target_os = "linux")]
        assert_eq!(read_at_most(Path::new("/proc/self/status"), 10).unwrap(), None);
    }

    /// Opening a pipe without a writer waits for one, forever.
    #[cfg(unix)]
    #[test]
    fn a_pipe_in_place_of_the_vault_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.rmvault");
        assert!(std::process::Command::new("mkfifo").arg(&p).status().unwrap().success());
        let (tx, rx) = std::sync::mpsc::channel();
        // On another thread, so a wait fails the test instead of hanging it.
        std::thread::spawn(move || {
            tx.send(read_vault_file(&p).map(|_| ())).unwrap();
            tx.send(UnlockedVault::open(&p, "pw").map(|_| ())).unwrap();
        });
        for _ in 0..2 {
            let r = rx.recv_timeout(Duration::from_secs(20)).expect("does not wait for a writer");
            assert!(matches!(r, Err(VaultError::Corrupt)), "{r:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_behind_a_link_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let link = dir.path().join("link.rmvault");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_vault_file(&link).unwrap(), fs::read(&p).unwrap());
        assert!(UnlockedVault::open(&link, "pw").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_vault_behind_a_link_is_written_where_the_link_leads() {
        use std::os::unix::fs::symlink;
        for way in ["absolute", "relative", "chain", "relative, in a linked folder"] {
            let dir = tempfile::tempdir().unwrap();
            let (share, home) = (dir.path().join("share"), dir.path().join("deep/home"));
            let p = team(&share);
            fs::create_dir_all(&home).unwrap();
            let link = home.join("mine.rmvault");
            let mut opened = link.clone();
            match way {
                "absolute" => symlink(&p, &link).unwrap(),
                "chain" => {
                    symlink("second", &link).unwrap();
                    symlink(dir.path().join("third"), home.join("second")).unwrap();
                    symlink("share/team.rmvault", dir.path().join("third")).unwrap();
                }
                _ => symlink("../../share/team.rmvault", &link).unwrap(),
            }
            if way == "relative, in a linked folder" {
                symlink(&home, dir.path().join("short")).unwrap();
                opened = dir.path().join("short/mine.rmvault");
            }
            let before = fs::read(&p).unwrap();
            let mut v = opened_by(&opened, "a@pc1");
            assert_eq!(v.path(), opened, "{way}: shown as it was opened");
            v.data.folders.push(folder("from-a"));
            v.save().unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_symlink(), "{way}: the link stays");
            assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data), ["from-a"], "{way}");
            assert_eq!(fs::read(bak_path(&p)).unwrap(), before, "{way}: the .bak lies beside the vault");
            v.change_password("other", KdfParams::MIN).unwrap();
            for f in [&p, &opened, &bak_path(&p)] {
                assert!(UnlockedVault::open(f, "pw").is_err(), "{way}: the old password opens nothing, {f:?}");
                assert!(UnlockedVault::open(f, "other").is_ok(), "{way}, {f:?}");
            }
            // Written back and opened again, too.
            fs::write(&p, &before).unwrap();
            v.write_back().unwrap();
            v.reopen("other").unwrap();
            assert_eq!(names(&UnlockedVault::open(&p, "other").unwrap().data), ["from-a"], "{way}");
            let mut beside: Vec<_> = fs::read_dir(&share).unwrap().map(|e| e.unwrap().file_name()).collect();
            beside.sort();
            assert_eq!(beside, ["team.rmvault", "team.rmvault.bak"], "{way}: no lock or temp file is left");
            let links = if way == "chain" { 2 } else { 1 };
            assert_eq!(fs::read_dir(&home).unwrap().count(), links, "{way}: nothing beside the link");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_exchanged_while_the_vault_is_open_does_not_move_the_writes() {
        use std::os::unix::fs::symlink;
        for users_link in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let p = team(dir.path());
            let (link, other) = (dir.path().join("mine.rmvault"), dir.path().join("other.rmvault"));
            symlink(&p, &link).unwrap();
            let mut v = opened_by(&link, "a@pc1");
            // The user's link, or the place of the vault itself, leads to another file now. It has
            // the same content: only its place tells it from the vault.
            fs::copy(&p, &other).unwrap();
            let exchanged = if users_link { &link } else { &p };
            fs::remove_file(exchanged).unwrap();
            symlink(&other, exchanged).unwrap();
            let before = fs::read(&other).unwrap();
            v.data.folders.push(folder("from-a"));
            v.save().unwrap();
            v.change_password("other", KdfParams::MIN).unwrap();
            assert_eq!(fs::read(&other).unwrap(), before, "users_link: {users_link}");
            assert!(fs::symlink_metadata(&p).unwrap().is_file(), "users_link: {users_link}");
            assert_eq!(names(&UnlockedVault::open(&p, "other").unwrap().data), ["from-a"], "users_link: {users_link}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_that_lead_nowhere_are_an_error() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = ["a", "b"].map(|n| dir.path().join(n));
        symlink(&a, &b).unwrap();
        symlink(&b, &a).unwrap();
        assert!(matches!(UnlockedVault::open(&a, "pw"), Err(VaultError::Io(_))));
        fs::remove_file(&a).unwrap();
        assert!(matches!(UnlockedVault::open(&b, "pw"), Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "nothing made");
    }

    /// Like a link on a share that Windows does not follow: `read_link` tells all the same where it
    /// leads.
    #[cfg(unix)]
    #[test]
    fn a_link_the_system_does_not_follow_is_an_error() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let at = |i: usize| dir.path().join(format!("link-{i}"));
        symlink(".", dir.path().join("here")).unwrap();
        symlink(&p, at(0)).unwrap();
        // Two links each: too many for the system, though not on the way to the file alone.
        for i in 1..=30 {
            symlink(format!("here/link-{}", i - 1), at(i)).unwrap();
        }
        assert!(UnlockedVault::open(&at(5), "pw").is_ok());
        assert!(fs::read(at(30)).is_err(), "the system does not follow it");
        let r = UnlockedVault::open(&at(30), "pw");
        assert!(matches!(r, Err(VaultError::Io(_))), "{r:?}");
    }

    #[test]
    fn a_file_above_the_limit_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let v = opened_by(&p, "a@pc1");
        assert_eq!(peek_file(&p, Link::Follow).unwrap(), Some(v.floor()));
        // Its header is still intact, so only the size can tell.
        grow(&p, MAX_VAULT_BYTES + 1);
        assert_eq!(peek_file(&p, Link::Follow).unwrap(), None);
        assert!(matches!(UnlockedVault::open(&p, "pw"), Err(VaultError::Corrupt)));
        assert!(matches!(v.export_backup(&dir.path().join("copy.rmvault")), Err(VaultError::Corrupt)));
    }

    #[test]
    fn a_vault_too_large_to_be_read_again_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut v = opened_by(&p, "a@pc1");
        let before = fs::read(&p).unwrap();
        v.data.credentials.push(crate::Credential {
            id: Uuid::new_v4(),
            name: "c".into(),
            username: "u".into(),
            password: crate::Secret::new("p".into()),
            notes: "x".repeat(MAX_VAULT_BYTES as usize),
            modified_ms: 0,
            modified_by: None,
        });
        match v.save() {
            Err(VaultError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::FileTooLarge),
            other => panic!("{other:?}"),
        }
        assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
        assert!(tmp_files(dir.path()).is_empty() && !bak_path(&p).exists());
    }

    #[test]
    fn stolen_lock_is_detected_before_rename() {
        for change_password in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let p = team(dir.path());
            let mut a = opened_by(&p, "a@pc1");
            a.data.folders.push(folder("from-a"));
            let before = fs::read(&p).unwrap();
            // A hangs past the stale limit after reading; B takes the write lock over.
            let lock = writelock::writing_path(&p);
            let taken = lock.clone();
            on_rename(move || fs::write(&taken, "b@pc2\n42\n2\n").unwrap());

            match write(&mut a, change_password) {
                Err(VaultError::Busy { holder }) => assert_eq!(holder, "b@pc2"),
                other => panic!("{other:?}"),
            }
            assert_eq!(fs::read(&p).unwrap(), before, "nothing renamed over the file");
            assert_eq!(fs::read_to_string(&lock).unwrap(), "b@pc2\n42\n2\n", "B's lock stays");
            assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
            assert_eq!(names(&a.data), ["from-a"], "the change stays in memory");

            // B is done: the retry writes it.
            fs::remove_file(&lock).unwrap();
            write(&mut a, change_password).unwrap();
            let pw = if change_password { "neu" } else { "pw" };
            assert_eq!(names(&UnlockedVault::open(&p, pw).unwrap().data), ["from-a"]);
        }
    }

    #[test]
    fn file_changed_under_us_is_detected_before_rename() {
        for change_password in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let p = team(dir.path());
            let original = fs::read(&p).unwrap();
            let mut a = opened_by(&p, "a@pc1");
            a.data.folders.push(folder("from-a"));
            // B's save, landing while A hangs after reading the file (A's lock unchanged).
            let mut b = opened_by(&p, "b@pc2");
            b.data.folders.push(folder("from-b"));
            b.save().unwrap();
            let newer = fs::read(&p).unwrap();
            fs::write(&p, &original).unwrap();
            let (target, landed) = (p.clone(), newer.clone());
            on_rename(move || fs::write(&target, &landed).unwrap());

            let r = write(&mut a, change_password);
            assert!(matches!(r, Err(VaultError::Busy { .. })), "{r:?}");
            assert_eq!(fs::read(&p).unwrap(), newer, "B's save is not overwritten");
            assert!(!writelock::writing_path(&p).exists(), "A's own lock is released");
            assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
            assert_eq!(names(&a.data), ["from-a"], "the change stays in memory");

            // The retry merges with B's state.
            a.save().unwrap();
            assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data), ["from-a", "from-b"]);
        }
    }

    /// A scanner or sync client holding the file for a moment.
    fn busy() -> io::Error {
        transient::transient_error()
    }

    /// A lasting error (not retried).
    fn broken() -> io::Error {
        io::Error::other("lasting")
    }

    #[test]
    fn a_file_blocked_for_a_moment_is_saved_after_retrying() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let before = fs::read(&p).unwrap();
        let mut a = opened_by(&p, "a@pc1");
        a.data.folders.push(folder("from-a"));
        // Reading the file under the write lock, then the vault's rename (after the .bak's).
        transient::fail_next(Op::Read, busy);
        transient::pass_next(Op::Rename);
        for _ in 0..3 {
            transient::fail_next(Op::Rename, busy);
        }
        a.save().unwrap();
        transient::clear_faults();
        assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data), ["from-a"]);
        assert_eq!(fs::read(bak_path(&p)).unwrap(), before, "the .bak is the previous file");
        assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
        assert!(!writelock::writing_path(&p).exists());
    }

    /// A password change leaves a copy alone that seems to have another key.
    #[test]
    fn a_copy_blocked_for_a_moment_still_shows_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let v = opened_by(&team(dir.path()), "a@pc1");
        let waited = std::rc::Rc::new(std::cell::Cell::new(false));
        let w = waited.clone();
        transient::fail_next(Op::Read, move || {
            w.set(true);
            busy()
        });
        assert_eq!(peek_file(v.file(), Link::Refuse).unwrap(), Some(v.floor()));
        transient::clear_faults();
        assert!(waited.get());
    }

    #[test]
    fn a_header_that_cannot_be_read_is_no_other_vault() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        assert_eq!(peek_file(&dir.path().join("gone"), Link::Refuse).unwrap(), None);
        assert_eq!(peek_file(dir.path(), Link::Follow).unwrap(), None);
        transient::fail_next(Op::Read, broken);
        assert!(matches!(peek_file(&p, Link::Refuse), Err(VaultError::Io(_))));
        // A newer RAK's, with whatever key.
        let mut bytes = fs::read(&p).unwrap();
        bytes[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        fs::write(&p, &bytes).unwrap();
        assert!(matches!(peek_file(&p, Link::Refuse), Err(VaultError::UnsupportedVersion(_))));
        fs::write(&p, "something else").unwrap();
        assert_eq!(peek_file(&p, Link::Refuse).unwrap(), None);
    }

    #[test]
    fn a_lasting_error_is_reported_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let before = fs::read(&p).unwrap();
        let mut a = opened_by(&p, "a@pc1");
        a.data.folders.push(folder("from-a"));
        transient::pass_next(Op::Rename);
        transient::fail_next(Op::Rename, broken);
        transient::fail_next(Op::Rename, || panic!("not tried again"));
        let start = std::time::Instant::now();
        let r = a.save();
        transient::clear_faults();
        assert!(matches!(r, Err(VaultError::Io(_))), "{r:?}");
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
        assert_eq!(fs::read(&p).unwrap(), before);
        assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
    }

    #[test]
    fn a_file_blocked_for_good_is_given_up_after_about_two_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let before = fs::read(&p).unwrap();
        let mut a = opened_by(&p, "a@pc1");
        a.data.folders.push(folder("from-a"));
        transient::pass_next(Op::Rename);
        for _ in 0..50 {
            transient::fail_next(Op::Rename, busy);
        }
        let start = std::time::Instant::now();
        let r = a.save();
        transient::clear_faults();
        assert!(matches!(r, Err(VaultError::Io(_))), "{r:?}");
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(1500) && took < Duration::from_secs(5), "{took:?}");
        assert_eq!(fs::read(&p).unwrap(), before, "nothing replaced");
        assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
        assert!(!writelock::writing_path(&p).exists(), "the write lock is released");
        assert_eq!(names(&a.data), ["from-a"], "the change stays in memory");
        a.save().unwrap();
        assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data), ["from-a"]);
    }

    #[test]
    fn a_save_landing_while_the_rename_waits_is_not_overwritten() {
        for change_password in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let p = team(dir.path());
            let original = fs::read(&p).unwrap();
            let mut a = opened_by(&p, "a@pc1");
            a.data.folders.push(folder("from-a"));
            let mut b = opened_by(&p, "b@pc2");
            b.data.folders.push(folder("from-b"));
            b.save().unwrap();
            let newer = fs::read(&p).unwrap();
            fs::write(&p, &original).unwrap();
            // A's rename is blocked once, and meanwhile B's save lands (a writer that ignores
            // the write lock, as RAK 1.1 did). A save renames its .bak first.
            if !change_password {
                transient::pass_next(Op::Rename);
            }
            let (target, landed) = (p.clone(), newer.clone());
            transient::fail_next(Op::Rename, move || {
                fs::write(&target, &landed).unwrap();
                busy()
            });

            let r = write(&mut a, change_password);
            transient::clear_faults();
            assert!(matches!(r, Err(VaultError::Busy { .. })), "{r:?}");
            assert_eq!(fs::read(&p).unwrap(), newer, "B's save is not overwritten");
            assert!(!writelock::writing_path(&p).exists());
            assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
            assert_eq!(names(&a.data), ["from-a"], "the change stays in memory");
            a.save().unwrap();
            assert_eq!(names(&UnlockedVault::open(&p, "pw").unwrap().data), ["from-a", "from-b"]);
        }
    }

    #[test]
    fn a_new_file_reserves_its_name_before_the_content_goes_in() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let v = opened_by(&p, "a@pc1");
        let copy = dir.path().join("copy.rmvault");
        // While the content is written, nobody else can create the file.
        let target = copy.clone();
        transient::fault_next(Op::Rename, move || {
            let other = File::create_new(&target).map(|_| ());
            assert_eq!(other.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            None
        });
        v.save_as_copy(&copy).unwrap();
        transient::clear_faults();
        assert!(UnlockedVault::open(&copy, "pw").is_ok());
        // An existing file is refused and left as it is.
        assert!(matches!(v.save_as_copy(&copy), Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists));
        assert!(UnlockedVault::open(&copy, "pw").is_ok());
    }

    #[test]
    fn a_new_file_that_fails_leaves_nothing_behind_and_never_replaces_another() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let v = opened_by(&p, "a@pc1");
        let copy = dir.path().join("copy.rmvault");
        transient::fail_next(Op::Rename, broken);
        assert!(v.save_as_copy(&copy).is_err());
        transient::clear_faults();
        assert!(!copy.exists(), "the reservation is removed");
        assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));

        // Somebody writes into the reservation while a scanner holds our temp file: theirs.
        let target = copy.clone();
        transient::fail_next(Op::Rename, move || {
            fs::write(&target, b"theirs").unwrap();
            busy()
        });
        let r = v.save_as_copy(&copy);
        transient::clear_faults();
        assert!(matches!(r, Err(VaultError::Io(ref e)) if e.kind() == io::ErrorKind::AlreadyExists), "{r:?}");
        assert_eq!(fs::read(&copy).unwrap(), b"theirs");
        assert!(tmp_files(dir.path()).is_empty(), "{:?}", tmp_files(dir.path()));
    }

    #[test]
    fn a_key_derived_ahead_changes_the_password() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        let before = a.key_fingerprint();
        let key = NewKey::derive("neu", KdfParams::MIN).unwrap();
        a.change_password_to(key).unwrap();
        assert_ne!(a.key_fingerprint(), before);
        assert_eq!(a.key_fingerprint(), UnlockedVault::open(&p, "neu").unwrap().key_fingerprint());
        assert!(UnlockedVault::open(&p, "pw").is_err());
    }

    #[test]
    fn reopen_with_a_file_read_below_the_floor_risen_meanwhile_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        let mut b = opened_by(&p, "b@pc2");
        b.change_password("neu", KdfParams::MIN).unwrap();
        let fresh = UnlockedVault::open_above(&p, "neu", Some(a.floor()), None).unwrap();
        let before = a.key_fingerprint();
        // Meanwhile this PC learnt of a newer state than the file read.
        let file = fresh.floor();
        a.set_floor(Some(Floor { revision: file.revision + 1, ..file }));
        assert!(matches!(a.reopen_with(fresh), Err(VaultError::RolledBack { .. })));
        assert_eq!(a.key_fingerprint(), before, "still the old key");
        // Read again at the floor's level: taken.
        a.set_floor(None);
        let fresh = UnlockedVault::open_above(&p, "neu", Some(a.floor()), None).unwrap();
        a.reopen_with(fresh).unwrap();
        assert_eq!(a.key_fingerprint(), UnlockedVault::open(&p, "neu").unwrap().key_fingerprint());
    }

    #[test]
    fn file_version_follows_reads_and_writes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("old.rmvault");
        let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
        UnlockedVault::create_at_version(&p, "pw", KdfParams::MIN, data, 3).unwrap();
        let mut a = opened_by(&p, "a@pc1");
        let mut b = opened_by(&p, "b@pc2");
        assert_eq!((a.file_version(), b.file_version()), (3, 3));
        a.data.folders.push(folder("x"));
        a.save().unwrap();
        assert_eq!(a.file_version(), 4, "every write is format 4");
        // Taken over from a colleague's save: the version of the file read.
        let bytes = fs::read(&p).unwrap();
        assert!(matches!(b.refresh_from(&bytes, file_stamp(&p).unwrap()).unwrap(), Refreshed::Updated { .. }));
        assert_eq!(b.file_version(), 4);
        assert_eq!(UnlockedVault::open(&p, "pw").unwrap().file_version(), 4);
    }
}
