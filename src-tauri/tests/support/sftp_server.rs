//! SFTP subsystem for the test server, backed by the in-memory [`Vfs`].
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString, Status, StatusCode, Version,
};

use super::vfs::{Fault, Meta, Modes, VErr, Vfs};

const POSIX_RENAME: &str = "posix-rename@openssh.com";

pub type SharedVfs = Arc<Mutex<Vfs>>;

enum Open {
    File(String),
    Dir { entries: Vec<(String, Meta)>, sent: bool },
}

pub struct SftpHandler {
    vfs: SharedVfs,
    handles: HashMap<String, Open>,
    next: u64,
}

impl SftpHandler {
    pub fn new(vfs: SharedVfs) -> Self {
        SftpHandler { vfs, handles: HashMap::new(), next: 0 }
    }

    fn handle(&mut self, open: Open) -> String {
        self.next += 1;
        let h = format!("h{}", self.next);
        self.handles.insert(h.clone(), open);
        h
    }

    fn vfs(&self) -> std::sync::MutexGuard<'_, Vfs> {
        self.vfs.lock().unwrap()
    }

    fn change(&self, path: &str, a: &FileAttributes) -> Result<(), StatusCode> {
        let mut v = self.vfs();
        if let Some(t) = a.mtime {
            v.set_mtime(path, i64::from(t)).map_err(code)?;
        }
        if v.modes == Modes::Fixed && (a.permissions.is_some() || a.uid.is_some()) {
            return Err(StatusCode::OpUnsupported);
        }
        if let Some(mode) = a.permissions {
            v.chmod(path, mode & 0o7777).map_err(code)?;
        }
        if let (Some(uid), Some(gid), true) = (a.uid, a.gid, v.modes != Modes::KeepsOwner) {
            v.chown(path, (uid, gid)).map_err(code)?;
        }
        Ok(())
    }

    /// `change`, a request named `op` for `path`, unless the test wants something to go wrong.
    fn unless_faulty(&self, op: &str, path: &str, change: impl FnOnce(&mut Vfs) -> Result<(), VErr>) -> Result<(), StatusCode> {
        let mut v = self.vfs();
        match v.fault.and_then(|f| f(op, path)) {
            None => change(&mut v).map_err(code),
            Some(Fault::Refused) => Err(StatusCode::Failure),
            Some(Fault::DoneAllTheSame) => change(&mut v).map_err(code).and(Err(StatusCode::Failure)),
        }
    }

    fn attrs(&self, m: &Meta) -> FileAttributes {
        let silent = self.vfs().modes == Modes::Silent;
        let known = |n| (!silent).then_some(n);
        FileAttributes { uid: known(m.uid), gid: known(m.gid), permissions: known(m.mode), ..attrs(m) }
    }
}

fn code(e: VErr) -> StatusCode {
    match e {
        VErr::NotFound => StatusCode::NoSuchFile,
        VErr::Denied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

fn attrs(m: &Meta) -> FileAttributes {
    FileAttributes {
        size: Some(m.size),
        uid: Some(m.uid),
        user: None,
        gid: Some(m.gid),
        group: None,
        permissions: Some(m.mode),
        atime: Some(m.mtime as u32),
        mtime: Some(m.mtime as u32),
    }
}

fn ok(id: u32) -> Status {
    Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
}

fn key(h: &SftpHandle) -> String {
    String::from_utf8_lossy(h.as_bytes()).to_string()
}

impl russh_sftp::server::Handler for SftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _version: u32, _ext: HashMap<String, String>) -> Result<Version, Self::Error> {
        let mut version = Version::new();
        if self.vfs().posix_rename {
            version.extensions.insert(POSIX_RENAME.into(), "1".into());
        }
        Ok(version)
    }

    async fn extended(&mut self, id: u32, request: String, data: Vec<u8>) -> Result<Packet, Self::Error> {
        if request != POSIX_RENAME || !self.vfs().posix_rename {
            return Err(StatusCode::OpUnsupported);
        }
        // Two strings, each after its length.
        let mut rest = &data[..];
        let mut string = || {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let (s, tail) = tail.split_at_checked(u32::from_be_bytes(*len) as usize)?;
            rest = tail;
            Some(String::from_utf8_lossy(s).into_owned())
        };
        let (Some(from), Some(to)) = (string(), string()) else { return Err(StatusCode::BadMessage) };
        self.unless_faulty("posix-rename", &from, |v| v.mv(&from, &to, true))?;
        Ok(Packet::Status(ok(id)))
    }

    async fn open(&mut self, id: u32, filename: SftpString, pflags: OpenFlags, attrs: FileAttributes) -> Result<Handle, Self::Error> {
        {
            let mut v = self.vfs();
            if pflags.contains(OpenFlags::CREATE) {
                let mode = attrs.permissions.filter(|_| v.modes != Modes::Fixed).unwrap_or(0o666);
                v.create(&filename, pflags.contains(OpenFlags::EXCLUDE), mode).map_err(code)?;
            } else {
                v.read(&filename).map_err(code)?;
            }
        }
        let h = self.handle(Open::File(filename));
        Ok(Handle { id, handle: h.into() })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&key(&handle));
        Ok(ok(id))
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(&key(&handle)) else { return Err(StatusCode::Failure) };
        let data = self.vfs().read_at(path, offset, len as usize).map_err(code)?;
        if data.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Data { id, data })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(&key(&handle)) else { return Err(StatusCode::Failure) };
        let path = path.clone();
        self.vfs().write_at(&path, offset, &data).map_err(code)?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let m = self.vfs().lstat(&path).map_err(code)?;
        Ok(Attrs { id, attrs: self.attrs(&m) })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let m = self.vfs().stat(&path).map_err(code)?;
        Ok(Attrs { id, attrs: self.attrs(&m) })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(&key(&handle)) else { return Err(StatusCode::Failure) };
        let m = self.vfs().stat(path).map_err(code)?;
        Ok(Attrs { id, attrs: self.attrs(&m) })
    }

    async fn setstat(&mut self, id: u32, path: SftpString, a: FileAttributes) -> Result<Status, Self::Error> {
        self.vfs().setstat_paths.push(path.clone());
        self.change(&path, &a)?;
        Ok(ok(id))
    }

    async fn fsetstat(&mut self, id: u32, handle: SftpHandle, a: FileAttributes) -> Result<Status, Self::Error> {
        let Some(Open::File(path)) = self.handles.get(&key(&handle)) else { return Err(StatusCode::Failure) };
        self.change(path, &a)?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let mut entries = self.vfs().list(&path).map_err(code)?;
        let dot = self.vfs().stat(&path).map_err(code)?;
        entries.insert(0, (".".into(), dot.clone()));
        entries.insert(1, ("..".into(), dot.clone()));
        entries.extend(self.vfs().forged_name.clone().filter(|(dir, _)| *dir == path).map(|(_, name)| (name, dot)));
        let h = self.handle(Open::Dir { entries, sent: false });
        Ok(Handle { id, handle: h.into() })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some(Open::Dir { entries, sent }) = self.handles.get_mut(&key(&handle)) else {
            return Err(StatusCode::Failure);
        };
        if self.vfs.lock().unwrap().endless_listing {
            let m = entries[0].1.clone();
            self.next += 1;
            let n = self.next;
            let files = (0..1000).map(|i| File { filename: format!("f{n}-{i}"), longname: String::new(), attrs: attrs(&m) });
            return Ok(Name { id, files: files.collect() });
        }
        if *sent {
            return Err(StatusCode::Eof);
        }
        *sent = true;
        let entries = std::mem::take(entries);
        let files = entries.iter().map(|(n, m)| File { filename: n.clone(), longname: n.clone(), attrs: self.attrs(m) }).collect();
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        self.unless_faulty("remove", &filename, |v| v.remove(&filename))?;
        Ok(ok(id))
    }

    async fn mkdir(&mut self, id: u32, path: SftpString, _a: FileAttributes) -> Result<Status, Self::Error> {
        self.vfs().mkdir(&path).map_err(code)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        self.vfs().rmdir(&path).map_err(code)?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let hides_targets = self.vfs().hides_targets && path.starts_with('/');
        let p = if hides_targets { path } else { self.vfs().realpath(&path).map_err(code)? };
        Ok(Name { id, files: vec![File::dummy(p)] })
    }

    async fn rename(&mut self, id: u32, from: SftpString, to: SftpString) -> Result<Status, Self::Error> {
        self.unless_faulty("rename", &from, |v| v.rename(&from, &to))?;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let t = self.vfs().read_link(&path).map_err(code)?;
        Ok(Name { id, files: vec![File::dummy(t)] })
    }

    async fn symlink(&mut self, id: u32, link: SftpString, target: SftpString) -> Result<Status, Self::Error> {
        self.vfs().symlink(&link, &target).map_err(code)?;
        Ok(ok(id))
    }
}
