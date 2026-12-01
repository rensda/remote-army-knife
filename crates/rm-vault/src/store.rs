//! Loading and saving a vault file safely.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::changelog;
use crate::format::{decode, decode_with_dek, encode, new_header, Header};
use crate::merge::{self, merge, MergeConflict, Picks, RecordKind};
use crate::model::{now_ms, Uuid, Writer};
use crate::writelock::{self, WriteLock};
use crate::{KdfParams, VaultData, VaultError};

/// Leftover temp files older than this are removed when a vault is opened.
const STALE_TMP_AGE: Duration = Duration::from_secs(3600);

/// The writer until [`UnlockedVault::set_writer`] is called, and an unknown one.
const UNKNOWN_WRITER: &str = "?";

/// A decrypted vault. Dropping it wipes the data key.
pub struct UnlockedVault {
    path: PathBuf,
    header: Header,
    dek: Zeroizing<[u8; 32]>,
    /// SHA-256 of the file bytes as last read or written by us.
    loaded_hash: [u8; 32],
    /// The content of the file as last read or written by us: the base of a merge.
    base: VaultData,
    /// After [`Self::replace_content_from`]: the replaced content, against which the change
    /// list is computed (so the replacement does not log every record), until the next write.
    /// Valid only while `data.changes` still holds the `Restored` entry with this id (a caller
    /// that puts `data` back to an earlier state drops it).
    log_base: Option<(Uuid, VaultData)>,
    /// `Benutzer@Rechner`, for `modified_by`, `last_writer` and the write lock.
    writer: String,
    /// Size and modification time of the file as last read or written by us.
    stamp: Option<FileStamp>,
    /// The newest state of this file the caller saw before (its high-water mark), if it
    /// is above our own; see [`UnlockedVault::floor`].
    floor: Option<Floor>,
    pub data: VaultData,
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

    /// Whether the file at `file` is below this floor: a lower revision (with any key), or
    /// the same revision with another key. Every writer takes the larger revision plus one
    /// under the write lock, so a file that was only written to since is never refused,
    /// also not after a password change (new key, higher revision).
    pub fn refuses(&self, file: &Floor) -> bool {
        file.revision < self.revision || (file.revision == self.revision && file.key != self.key)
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

/// What a save did besides writing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveOutcome {
    /// Someone else had saved meanwhile and their changes were merged in: the file's last
    /// writer (`"?"` if unknown).
    pub merged_from: Option<String>,
    /// Deleted records the merge brought back because something still refers to them, and
    /// folders it moved back because crossing moves made a loop.
    pub restored: Vec<(RecordKind, String)>,
    /// This save wrote format version 4 over a file of an older version: older RAK versions
    /// can no longer open the vault (told once in the status bar).
    pub became_v4: bool,
}

/// Whether writing `header` over the file `previous` switches it to format version 4.
fn became_v4(previous: &[u8], header: &Header) -> bool {
    header.version == 4 && Header::parse(previous).is_ok_and(|h| h.version < 4)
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

/// Write `bytes` to a random temp file next to `path`, flush it to disk and rename it
/// over `path`. On any error the temp file is removed and `path` is left untouched.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_with(path, bytes, || Ok(()))
}

/// [`write_atomic`], asking `ready` right before the rename: an error there leaves `path`
/// untouched as well.
fn write_atomic_with<E: From<io::Error>>(
    path: &Path,
    bytes: &[u8],
    ready: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(io::Error::other)?;
    let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = with_suffix(path, &format!(".tmp-{hex}"));
    let result = (|| -> Result<(), E> {
        let mut f = File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        ready()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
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

/// Right before the final rename: we still hold the write lock, and the file is still
/// `previous`, the state we read (and merged against) under it. A writer that hung for
/// longer than the stale limit may have lost the lock to a colleague who saved meanwhile;
/// it must not put an older state back. Otherwise [`VaultError::Busy`]: nothing is written
/// and the change stays in memory, so a retry merges it with the newer file.
fn still_ours(path: &Path, lock: &WriteLock, previous: &[u8]) -> Result<(), VaultError> {
    before_rename();
    lock.check_held()?;
    match fs::read(path) {
        Ok(now) if now == previous => Ok(()),
        _ => Err(VaultError::Busy { holder: UNKNOWN_WRITER.into() }),
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if path.exists() {
        return Err(VaultError::Io(io::Error::from(io::ErrorKind::AlreadyExists)));
    }
    write_atomic(path, bytes)?;
    Ok(())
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
        header: Header,
        dek: Zeroizing<[u8; 32]>,
        bytes: &[u8],
        data: VaultData,
        stamp: Option<FileStamp>,
    ) -> UnlockedVault {
        UnlockedVault {
            path: path.to_path_buf(),
            header,
            dek,
            loaded_hash: sha256(bytes),
            base: data.clone(),
            log_base: None,
            writer: UNKNOWN_WRITER.into(),
            stamp,
            floor: None,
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
        Ok(Self::loaded(path, header, dek, &bytes, data, file_stamp(path).ok()))
    }

    pub fn open(path: &Path, password: &str) -> Result<UnlockedVault, VaultError> {
        Self::open_above(path, password, None, None)
    }

    /// [`Self::open`] on a PC that saw this file before: `floor` is the newest state it saw
    /// there (`None`: first contact, nothing is checked). A file below it is
    /// [`VaultError::RolledBack`], told from the header alone before any key derivation, so
    /// an earlier master password is not even tried. `accept_revision`: the user confirmed
    /// taking over the older file at exactly this revision (then [`Self::write_back`] puts
    /// it above the floor); a file below the floor at any other revision, or with another
    /// key, is refused all the same, with its own values. The vault keeps `floor`.
    pub fn open_above(
        path: &Path,
        password: &str,
        floor: Option<Floor>,
        accept_revision: Option<u64>,
    ) -> Result<UnlockedVault, VaultError> {
        remove_stale_tmp_files(path);
        // Stamp first: should the file change while we read, the next poll reads it again.
        let stamp = file_stamp(path).ok();
        let bytes = fs::read(path)?;
        if let Some(f) = floor {
            let theirs = peek(&bytes)?;
            let confirmed = accept_revision == Some(theirs.revision) && theirs.key == f.key;
            if f.refuses(&theirs) && !confirmed {
                return Err(f.rolled_back(&theirs));
            }
        }
        let (header, dek, data) = decode(&bytes, password)?;
        let mut v = Self::loaded(path, header, dek, &bytes, data, stamp);
        v.floor = floor;
        Ok(v)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The newest state of this file the caller saw before (its high-water mark, e.g. kept
    /// in the local settings); `None` if there is none.
    pub fn set_floor(&mut self, floor: Option<Floor>) {
        self.floor = floor;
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

    /// [`VaultError::RolledBack`] if the file `bytes` is below [`Self::floor`]. A file whose
    /// header cannot be read is left to the caller, as before.
    fn refuse_below_floor(&self, bytes: &[u8]) -> Result<(), VaultError> {
        let floor = self.floor();
        match peek(bytes) {
            Ok(theirs) if floor.refuses(&theirs) => Err(floor.rolled_back(&theirs)),
            _ => Ok(()),
        }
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

    fn read_file(&self) -> Result<Vec<u8>, VaultError> {
        match fs::read(&self.path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(VaultError::Missing),
            Err(e) => Err(e.into()),
        }
    }

    /// Fails with [`VaultError::Conflict`] if the file changed since we read it, or
    /// [`VaultError::Missing`] if it is gone.
    fn current_file_unchanged(&self) -> Result<Vec<u8>, VaultError> {
        let on_disk = self.read_file()?;
        if sha256(&on_disk) != self.loaded_hash {
            return Err(VaultError::Conflict);
        }
        Ok(on_disk)
    }

    /// Whether a file header uses this vault's data key. Salt and KDF parameters change
    /// with every new key (password change), so they identify it.
    fn same_key(&self, h: &Header) -> bool {
        h.salt == self.header.salt && h.kdf == self.header.kdf
    }

    /// The write lock `<vault>.writing`. A vanished folder (USB stick removed) is
    /// [`VaultError::Missing`], as for the file itself.
    fn write_lock(&self) -> Result<WriteLock, VaultError> {
        match writelock::acquire(&self.path, &self.writer, writelock::TIMEOUT) {
            Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Err(VaultError::Missing),
            other => other,
        }
    }

    /// Add the own change since `base` to the change list (team vaults only; the list is
    /// what makes a vault format version 4).
    fn log_changes(&mut self) {
        if self.data.vault_id.is_some() {
            let restored = self.log_base.as_ref().filter(|(id, _)| self.data.changes.iter().any(|c| c.id == *id));
            let reference = restored.map_or(&self.base, |(_, d)| d);
            changelog::record(reference, &mut self.data, &self.writer, now_ms());
        }
    }

    /// Memory in step with the file just written (still under the write lock).
    fn written(&mut self, header: Header, bytes: &[u8]) {
        self.header = header;
        self.loaded_hash = sha256(bytes);
        self.base = self.data.clone();
        self.log_base = None;
        self.stamp = file_stamp(&self.path).ok();
    }

    /// [`Self::save_with`] without picks.
    pub fn save(&mut self) -> Result<SaveOutcome, VaultError> {
        self.save_with(&Picks::new())
    }

    /// Save under the write lock and keep the previous file as `.bak`.
    ///
    /// Is the file still what we last read or wrote, it is simply replaced. Otherwise
    /// someone else saved meanwhile: a vault without `vault_id` fails with
    /// [`VaultError::Conflict`] as in 1.1, unless the file's content has become a team
    /// vault (a colleague converted it; decided from the decoded data, not the version); a team vault is merged record by record with the file and
    /// written, and takes over the file's `vault_id`. Records both sides changed
    /// differently fail with [`VaultError::MergeConflict`] until `picks` decides them;
    /// `data` keeps the own change then. Records new or changed since the last read get `modified_by`. Should
    /// the write lock have been lost meanwhile (we hung past its stale limit), or the file
    /// have changed anyway, nothing is written: [`VaultError::Busy`]. A file below
    /// [`Self::floor`] is neither merged nor overwritten: [`VaultError::RolledBack`].
    pub fn save_with(&mut self, picks: &Picks) -> Result<SaveOutcome, VaultError> {
        let lock = self.write_lock()?;
        let previous = self.read_file()?;
        self.refuse_below_floor(&previous)?;
        merge::stamp_changes(&self.base, &mut self.data, &self.writer);
        self.log_changes();
        let mut outcome = SaveOutcome::default();
        let mut revision = self.header.revision;
        let mut merged = None;
        if sha256(&previous) != self.loaded_hash {
            // Without `vault_id` this is the 1.1 conflict, unless a colleague made the file a
            // team vault meanwhile (rollout day): then it is merged like a team save, and the
            // merge takes over their `vault_id`.
            let their_header = match Header::parse(&previous) {
                Ok(h) => h,
                Err(_) if self.data.vault_id.is_none() => return Err(VaultError::Conflict),
                Err(e) => return Err(e),
            };
            if !self.same_key(&their_header) {
                return Err(VaultError::PasswordChanged);
            }
            let (their_header, theirs) = decode_with_dek(&previous, &self.dek)?;
            if self.data.vault_id.is_none() && theirs.vault_id.is_none() {
                return Err(VaultError::Conflict);
            }
            let mut m = merge(&self.base, &self.data, &theirs, picks).map_err(|c| merge_conflict(c, &theirs))?;
            let known: HashSet<Uuid> = self.base.changes.iter().map(|c| c.id).collect();
            let pending: HashSet<Uuid> = self.data.changes.iter().map(|c| c.id).filter(|id| !known.contains(id)).collect();
            changelog::drop_overruled(&mut m.data, &self.data, &pending, picks);
            revision = revision.max(their_header.revision);
            let from = theirs.last_writer.map_or_else(|| UNKNOWN_WRITER.to_string(), |w| w.who);
            outcome = SaveOutcome { merged_from: Some(from), restored: m.restored, ..SaveOutcome::default() };
            merged = Some(m.data);
        }
        let data = merged.as_mut().unwrap_or(&mut self.data);
        data.last_writer = Some(Writer { who: self.writer.clone(), at_ms: now_ms() });
        // Version 4 with folder icons or a change list, 3 for a team vault, 2 with central
        // credentials, else 1 (see format.rs).
        let mut header = self.header.for_data(data)?;
        header.revision = revision + 1;
        outcome.became_v4 = became_v4(&previous, &header);
        let bytes = encode(&header, &self.dek, data)?;
        write_atomic(&bak_path(&self.path), &previous)?;
        write_atomic_with(&self.path, &bytes, || still_ours(&self.path, &lock, &previous))?;
        if let Some(m) = merged {
            self.data = m;
        }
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
    /// as read: [`VaultError::RolledBack`].
    pub fn refresh_from(&mut self, bytes: &[u8], stamp: FileStamp) -> Result<Refreshed, VaultError> {
        let hash = sha256(bytes);
        if hash == self.loaded_hash {
            self.stamp = Some(stamp);
            return Ok(Refreshed::Unchanged);
        }
        let their_header = Header::parse(bytes)?;
        let floor = self.floor();
        let theirs = Floor::of(&their_header);
        if floor.refuses(&theirs) {
            // Every writer takes the larger revision plus one under the write lock, so these
            // bytes were either read before our own last write finished (the file has moved
            // on since: no news, the next poll sees it), or the file was put back to an
            // older state. Only the content tells: the stamp may not change within one
            // tick of a share's clock.
            if fs::read(&self.path).ok().as_deref() != Some(bytes) {
                return Ok(Refreshed::Unchanged);
            }
            return Err(floor.rolled_back(&theirs));
        }
        if !self.same_key(&their_header) {
            return Err(VaultError::PasswordChanged);
        }
        if self.data != self.base {
            return Ok(Refreshed::Unchanged);
        }
        let (their_header, data) = decode_with_dek(bytes, &self.dek)?;
        self.header.revision = their_header.revision;
        self.loaded_hash = hash;
        self.stamp = Some(stamp);
        self.base = data.clone();
        self.log_base = None;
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
        let stamp = file_stamp(&self.path).ok();
        let bytes = self.read_file()?;
        let floor = self.floor();
        let file = peek(&bytes)?;
        if floor.refuses(&file) {
            return Err(floor.rolled_back(&file));
        }
        let (header, dek, theirs) = decode(&bytes, password)?;
        self.header = header;
        self.dek = dek;
        let m = merge(&self.base, &self.data, &theirs, &Picks::new()).map_err(|c| merge_conflict(c, &theirs))?;
        self.data = m.data;
        self.base = theirs;
        self.log_base = None;
        self.loaded_hash = sha256(&bytes);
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
        let previous = self.read_file()?;
        let theirs = peek(&previous)?;
        let floor = self.floor();
        if !floor.refuses(&theirs) {
            drop(lock);
            return self.save();
        }
        merge::stamp_changes(&self.base, &mut self.data, &self.writer);
        self.log_changes();
        self.data.last_writer = Some(Writer { who: self.writer.clone(), at_ms: now_ms() });
        let mut header = self.header.for_data(&self.data)?;
        header.revision = floor.revision.max(theirs.revision).saturating_add(1);
        let outcome = SaveOutcome { became_v4: became_v4(&previous, &header), ..SaveOutcome::default() };
        let bytes = encode(&header, &self.dek, &self.data)?;
        write_atomic_with(&self.path, &bytes, || still_ours(&self.path, &lock, &previous))?;
        self.written(header, &bytes);
        Ok(outcome)
    }

    /// "Aus Sicherung wiederherstellen": sessions, folders, central credentials and known
    /// hosts become those of `backup`. The vault keeps its own `vault_id` (and key); nothing
    /// is written yet.
    /// A team vault gets a `Restored` entry in its change list, named `name` (the backup's
    /// file name); the replaced records get no entries of their own.
    pub fn replace_content_from(&mut self, backup: VaultData, name: &str) {
        let VaultData { folders, sessions, known_hosts, credentials, .. } = backup;
        self.data.folders = folders;
        self.data.sessions = sessions;
        self.data.known_hosts = known_hosts;
        self.data.credentials = credentials;
        // Only team vaults keep a change list (it makes the file version 4); a personal
        // vault keeps its format.
        if self.data.vault_id.is_some() {
            let id = changelog::restored(&mut self.data, &self.writer, now_ms(), name);
            self.log_base = Some((id, self.data.clone()));
        }
    }

    /// Write the current state (encrypted with the same key) to a new file.
    pub fn save_as_copy(&self, dest: &Path) -> Result<(), VaultError> {
        let bytes = encode(&self.header.for_data(&self.data)?, &self.dek, &self.data)?;
        write_new(dest, &bytes)
    }

    /// New salt, new data key, everything re-encrypted. The `.bak` is rewritten with the
    /// new key too, so the old password opens nothing any more. If the `.bak` cannot be
    /// rewritten it is deleted; if even that fails, [`VaultError::BackupNotRotated`] is
    /// returned — the main file and this vault already use the new password then. Runs
    /// under the write lock like [`Self::save_with`], with the same checks: the file below
    /// [`Self::floor`] is [`VaultError::RolledBack`], else changed since we read it
    /// [`VaultError::Conflict`]. The new revision is the file's plus one, as for any write.
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        let lock = self.write_lock()?;
        let on_disk = self.read_file()?;
        self.refuse_below_floor(&on_disk)?;
        if sha256(&on_disk) != self.loaded_hash {
            return Err(VaultError::Conflict);
        }
        let (fresh, dek) = new_header(new_password, kdf)?;
        let mut header = fresh.for_data(&self.data)?;
        header.revision = self.header.revision + 1;
        let bytes = encode(&header, &dek, &self.data)?;
        write_atomic_with(&self.path, &bytes, || still_ours(&self.path, &lock, &on_disk))?;
        // From here on the file on disk uses the new key: keep memory in step first.
        self.dek = dek;
        self.written(header, &bytes);

        let bak_file = bak_path(&self.path);
        let bak = encode(&self.header, &self.dek, &self.data)?;
        if write_atomic(&bak_file, &bak).is_err() {
            match fs::remove_file(&bak_file) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(VaultError::BackupNotRotated),
            }
        }
        Ok(())
    }

    /// Whether the vault file at `path` uses this vault's key, e.g. a copy made with
    /// [`Self::save_as_copy`] (the wrapped key itself differs between format versions).
    /// Unreadable files: `false`.
    pub fn shares_key_with(&self, path: &Path) -> bool {
        fs::read(path).ok().and_then(|b| Header::parse(&b).ok()).is_some_and(|h| self.same_key(&h))
    }

    /// Re-encrypt a standalone copy under a new password (new salt, new data key), in
    /// place and without a `.bak`.
    pub fn rekey_file(path: &Path, old_password: &str, new_password: &str, kdf: KdfParams) -> Result<(), VaultError> {
        let v = UnlockedVault::open(path, old_password)?;
        let (fresh, dek) = new_header(new_password, kdf)?;
        let mut header = fresh.for_data(&v.data)?;
        header.revision = v.header.revision + 1;
        let bytes = encode(&header, &dek, &v.data)?;
        write_atomic(path, &bytes)?;
        Ok(())
    }

    /// Copy the encrypted vault file as it is on disk to `dest`.
    pub fn export_backup(&self, dest: &Path) -> Result<(), VaultError> {
        let bytes = self.current_file_unchanged()?;
        write_new(dest, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Folder, Uuid};

    fn team(dir: &Path) -> PathBuf {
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
        Folder { id: Uuid::new_v4(), parent: None, name: name.into(), modified_ms: 1, modified_by: None, icon: None }
    }

    fn names(d: &VaultData) -> Vec<String> {
        let mut n: Vec<String> = d.folders.iter().map(|f| f.name.clone()).collect();
        n.sort();
        n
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

    fn version_of_file(p: &Path) -> (u16, Vec<u8>) {
        let bytes = fs::read(p).unwrap();
        (Header::parse(&bytes).unwrap().version, bytes)
    }

    #[test]
    fn folder_icon_makes_version_4_and_old_reader_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.data.folders.push(Folder { icon: Some("server".into()), ..folder("a") });
        v.save().unwrap();
        let (version, bytes) = version_of_file(&p);
        assert_eq!(version, 4);
        assert!(matches!(Header::parse_with_max(&bytes, 3), Err(VaultError::UnsupportedVersion(4))));
    }

    #[test]
    fn unknown_icon_key_survives_a_save() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.data.folders.push(Folder { icon: Some("rack".into()), ..folder("a") });
        v.save().unwrap();
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.save().unwrap();
        let v = UnlockedVault::open(&p, "pw").unwrap();
        assert_eq!(v.data.folders[0].icon.as_deref(), Some("rack"));
    }

    #[test]
    fn version_3_vault_opened_and_saved_with_icon_becomes_4() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        assert_eq!(version_of_file(&p).0, 3);
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.data.folders.push(Folder { icon: Some("server".into()), ..folder("a") });
        v.save().unwrap();
        assert_eq!(version_of_file(&p).0, 4);
        let v = UnlockedVault::open(&p, "pw").unwrap();
        assert_eq!(v.data.folders[0].icon.as_deref(), Some("server"));
    }

    #[test]
    fn save_reports_the_switch_to_version_4_once() {
        let dir = tempfile::tempdir().unwrap();
        // team vault: version 3 → 4 with the first logged change
        let p = team(dir.path());
        let mut v = opened_by(&p, "a@pc1");
        v.save().unwrap();
        assert!(!v.save().unwrap().became_v4, "nothing changed: still version 3");
        v.data.folders.push(folder("a"));
        assert!(v.save().unwrap().became_v4);
        assert_eq!(version_of_file(&p).0, 4);
        v.data.folders.push(folder("b"));
        assert!(!v.save().unwrap().became_v4, "already version 4");
        // a colleague merging onto the version-4 file is told nothing
        let mut b = opened_by(&p, "b@pc2");
        v.data.folders.push(folder("c"));
        v.save().unwrap();
        b.data.folders.push(folder("d"));
        let out = b.save().unwrap();
        assert!(out.merged_from.is_some());
        assert!(!out.became_v4);

        // non-team vault: version 1 → 4 with a folder icon
        let p1 = dir.path().join("plain.rmvault");
        UnlockedVault::create(&p1, "pw", KdfParams::MIN).unwrap();
        let mut v = opened_by(&p1, "a@pc1");
        v.data.folders.push(folder("x"));
        assert!(!v.save().unwrap().became_v4);
        v.data.folders[0].icon = Some("server".into());
        assert!(v.save().unwrap().became_v4);
        assert_eq!(version_of_file(&p1).0, 4);
        v.data.folders[0].name = "y".into();
        assert!(!v.save().unwrap().became_v4);
        // and through a write-back
        let p2 = dir.path().join("plain2.rmvault");
        UnlockedVault::create(&p2, "pw", KdfParams::MIN).unwrap();
        let mut v = opened_by(&p2, "a@pc1");
        v.data.folders.push(Folder { icon: Some("rack".into()), ..folder("z") });
        assert!(v.write_back().unwrap().became_v4);
    }

    #[test]
    fn change_list_makes_version_4_and_password_change_keeps_it_openable() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.data.changes.push(crate::model::Change {
            id: Uuid::new_v4(),
            at_ms: 1,
            who: "a".into(),
            record: crate::RecordKind::Vault,
            record_id: Uuid::new_v4(),
            name: "v".into(),
            action: crate::model::ChangeAction::Changed,
            fields: vec![],
        });
        v.change_password("neu", KdfParams::MIN).unwrap();
        assert_eq!(version_of_file(&p).0, 4);
        assert_eq!(UnlockedVault::open(&p, "neu").unwrap().data.changes.len(), 1);
    }

    #[test]
    fn vault_without_icons_and_changes_keeps_old_version() {
        // a save without any change logs nothing, so the format stays
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut v = UnlockedVault::open(&p, "pw").unwrap();
        v.save().unwrap();
        assert_eq!(version_of_file(&p).0, 3);
        let p1 = dir.path().join("plain.rmvault");
        UnlockedVault::create(&p1, "pw", KdfParams::MIN).unwrap();
        let mut v = UnlockedVault::open(&p1, "pw").unwrap();
        v.save().unwrap();
        assert_eq!(version_of_file(&p1).0, 1);
        // a non-team vault logs no changes (R6): an ordinary change keeps version 1
        v.data.folders.push(folder("neu"));
        v.save().unwrap();
        assert_eq!(version_of_file(&p1).0, 1);
        assert!(UnlockedVault::open(&p1, "pw").unwrap().data.changes.is_empty());
    }

    #[test]
    fn restore_on_non_team_vault_keeps_old_version_and_logs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("plain.rmvault");
        UnlockedVault::create(&p, "pw", KdfParams::MIN).unwrap();
        let mut v = opened_by(&p, "a@pc1");
        v.replace_content_from(backup_content(), "sicherung");
        assert!(v.data.changes.is_empty());
        v.write_back().unwrap();
        assert_eq!(version_of_file(&p).0, 1);
        let d = opened_by(&p, "c@pc3").data;
        assert!(d.changes.is_empty(), "{:?}", d.changes);
        assert_eq!(d.sessions.len(), 3);

        // with central credentials it stays version 2
        let mut v = opened_by(&p, "a@pc1");
        let cred = crate::model::Credential {
            id: Uuid::new_v4(),
            name: "c".into(),
            username: "u".into(),
            password: crate::Secret::new("pw".into()),
            notes: String::new(),
            modified_ms: 1,
            modified_by: None,
        };
        v.data.credentials.push(cred);
        v.save().unwrap();
        assert_eq!(version_of_file(&p).0, 2);
        let backup = VaultData { credentials: v.data.credentials.clone(), ..backup_content() };
        v.replace_content_from(backup, "sicherung");
        v.write_back().unwrap();
        assert_eq!(version_of_file(&p).0, 2);
        assert!(opened_by(&p, "c@pc3").data.changes.is_empty());
    }

    #[test]
    fn non_team_vault_with_icon_still_reports_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("plain.rmvault");
        UnlockedVault::create(&p, "pw", KdfParams::MIN).unwrap();
        let mut a = UnlockedVault::open(&p, "pw").unwrap();
        let mut b = UnlockedVault::open(&p, "pw").unwrap();
        b.data.folders.push(Folder { icon: Some("server".into()), ..folder("b") });
        b.save().unwrap();
        a.data.folders.push(Folder { icon: Some("rack".into()), ..folder("a") });
        assert!(matches!(a.save(), Err(VaultError::Conflict)));
    }

    fn web(name: &str) -> crate::model::Session {
        use crate::model::{Auth, Protocol, SessionOptions};
        crate::model::Session {
            id: Uuid::new_v4(),
            folder: None,
            name: name.into(),
            protocol: Protocol::Ssh,
            host: format!("{name}.example"),
            port: 22,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        }
    }

    #[test]
    fn concurrent_saves_keep_each_change_once() {
        use crate::model::ChangeAction;
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let (w1, w2) = (web("web01"), web("web02"));
        let mut seed = opened_by(&p, "seed@pc0");
        seed.data.sessions = vec![w1.clone(), w2.clone()];
        seed.save().unwrap();

        let mut a = opened_by(&p, "a@pc1");
        let mut b = opened_by(&p, "b@pc2");
        a.data.sessions[0].host = "neu.example".into();
        a.save().unwrap();
        b.data.sessions[1].notes = "wichtig".into();
        let out = b.save().unwrap();
        assert_eq!(out.merged_from.as_deref(), Some("a@pc1"));

        let d = opened_by(&p, "c@pc3").data;
        let of = |id: Uuid| d.changes.iter().filter(|c| c.record_id == id && c.action == ChangeAction::Changed).collect::<Vec<_>>();
        assert_eq!(of(w1.id).len(), 1);
        assert_eq!(of(w1.id)[0].fields, ["host"]);
        assert_eq!(of(w2.id).len(), 1);
        assert_eq!(of(w2.id)[0].fields, ["notes"]);
        let ids: std::collections::HashSet<_> = d.changes.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), d.changes.len());
        assert_eq!(d.changes.len(), 4, "two creations by seed, two changes");
    }

    #[test]
    fn failed_save_does_not_log_twice() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        a.data.folders.push(folder("x"));
        let before = fs::read(&p).unwrap();
        fs::write(writelock::writing_path(&p), "b@pc2\n42\n2\n").unwrap();
        assert!(a.save().is_err());
        fs::remove_file(writelock::writing_path(&p)).unwrap();
        assert_eq!(fs::read(&p).unwrap(), before);
        a.save().unwrap();
        assert_eq!(opened_by(&p, "c@pc3").data.changes.len(), 1);
    }

    #[test]
    fn restore_from_backup_adds_restored_entry_and_keeps_log() {
        use crate::model::ChangeAction;
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        a.data.sessions.push(web("alt"));
        a.save().unwrap();
        let vault_id = a.data.vault_id;
        let older = a.data.changes.clone();
        assert_eq!(older.len(), 1);

        let backup = VaultData {
            folders: vec![folder("f1"), folder("f2")],
            sessions: vec![web("b1"), web("b2"), web("b3")],
            ..VaultData::default()
        };
        a.replace_content_from(backup, "tresor-2026-11-01");
        a.write_back().unwrap();

        let d = opened_by(&p, "c@pc3").data;
        assert_eq!(d.changes.len(), 2, "no entries for the replaced content: {:?}", d.changes);
        assert_eq!(d.changes[0], older[0]);
        let last = d.changes.last().unwrap();
        assert_eq!((last.action, last.record, Some(last.record_id)), (ChangeAction::Restored, RecordKind::Vault, vault_id));
        assert_eq!(last.name, "tresor-2026-11-01");
        assert_eq!(d.sessions.len(), 3);

        // a normal change afterwards is logged against the restored content
        let mut a = opened_by(&p, "a@pc1");
        a.data.sessions[0].host = "x".into();
        a.save().unwrap();
        assert_eq!(a.data.changes.len(), 3);
    }

    fn backup_content() -> VaultData {
        VaultData { sessions: vec![web("b1"), web("b2"), web("b3")], folders: vec![folder("f1")], ..VaultData::default() }
    }

    #[test]
    fn rolled_back_restore_logs_only_the_next_own_change() {
        use crate::model::ChangeAction;
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        a.data.sessions.push(web("alt"));
        a.save().unwrap();
        let before = a.data.clone();
        a.replace_content_from(backup_content(), "sicherung");
        a.data = before; // what the service does when the write failed
        a.data.sessions[0].notes = "n".into();
        a.save().unwrap();
        let d = opened_by(&p, "c@pc3").data;
        assert_eq!(d.changes.len(), 2, "{:?}", d.changes);
        let last = d.changes.last().unwrap();
        assert_eq!((last.action, last.name.as_str(), last.fields.clone()), (ChangeAction::Changed, "alt", vec!["notes".to_string()]));
    }

    #[test]
    fn refresh_after_rolled_back_restore_does_not_log_foreign_changes() {
        let dir = tempfile::tempdir().unwrap();
        let p = team(dir.path());
        let mut a = opened_by(&p, "a@pc1");
        a.data.sessions.push(web("alt"));
        a.save().unwrap();
        let before = a.data.clone();
        a.replace_content_from(backup_content(), "sicherung");
        a.data = before;
        let mut b = opened_by(&p, "b@pc2");
        b.data.folders.push(folder("von-b"));
        b.save().unwrap();
        let bytes = fs::read(&p).unwrap();
        let stamp = file_stamp(&p).unwrap();
        assert!(matches!(a.refresh_from(&bytes, stamp).unwrap(), Refreshed::Updated { .. }));
        a.data.sessions[0].notes = "n".into();
        a.save().unwrap();
        let d = opened_by(&p, "c@pc3").data;
        let own: Vec<_> = d.changes.iter().filter(|c| c.who == "a@pc1").collect();
        assert_eq!(own.len(), 2, "creation of alt and the notes change only: {:?}", d.changes);
        assert_eq!(d.changes.iter().filter(|c| c.name == "von-b").count(), 1);
    }
}
