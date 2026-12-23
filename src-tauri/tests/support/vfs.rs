//! In-memory POSIX-like file system for the SFTP/SCP test servers and the transfer tests.
//! Pure `std`, so the library's unit tests can include it via `#[path]` as well.
//! (A real temp directory would not do: Windows has no POSIX modes and needs extra
//! rights for symlinks.)
#![allow(dead_code)]

use std::collections::BTreeMap;

pub const HOME: &str = "/home/u";
const MAX_LINK_DEPTH: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VKind {
    File,
    Dir,
    Link,
}

#[derive(Clone, Debug)]
pub enum Node {
    File { data: Vec<u8>, mode: u32, mtime: i64 },
    Dir { children: BTreeMap<String, Node>, mode: u32, mtime: i64 },
    Link { target: String, mtime: i64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub kind: VKind,
    pub size: u64,
    /// Including the type bits (`0o100644`, `0o40755`, `0o120777`).
    pub mode: u32,
    pub mtime: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VErr {
    NotFound,
    Denied,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
}

impl Node {
    fn meta(&self) -> Meta {
        match self {
            Node::File { data, mode, mtime } => {
                Meta { kind: VKind::File, size: data.len() as u64, mode: 0o100000 | mode, mtime: *mtime }
            }
            Node::Dir { mode, mtime, .. } => Meta { kind: VKind::Dir, size: 4096, mode: 0o40000 | mode, mtime: *mtime },
            Node::Link { target, mtime } => Meta { kind: VKind::Link, size: target.len() as u64, mode: 0o120777, mtime: *mtime },
        }
    }
}

pub struct Vfs {
    root: Node,
    /// Paths (and everything below them) that answer "permission denied".
    pub deny: Vec<String>,
    /// Modification time given to new entries.
    pub now: i64,
    /// A hostile server: folder listings never end (SFTP READDIR never says EOF, `ls -lan`
    /// writes lines until the client goes away).
    pub endless_listing: bool,
    /// A hostile server: the SFTP listing of the folder `.0` also has a folder named `.1`.
    pub forged_name: Option<(String, String)>,
    /// Somebody else on the server: right after the next removed file, the folder `.0` is
    /// moved away and a symlink to `.1` takes its place.
    pub swap: Option<(String, String)>,
}

impl Default for Vfs {
    fn default() -> Self {
        let mut v = Vfs {
            root: Node::Dir { children: BTreeMap::new(), mode: 0o755, mtime: 0 },
            deny: vec![],
            now: 1_700_000_000,
            endless_listing: false,
            forged_name: None,
            swap: None,
        };
        v.mkdir_all(HOME);
        v
    }
}

/// Split an absolute or home-relative path into components, resolving `.` and `..`
/// lexically (symlinks are handled by `resolve`).
fn components(path: &str) -> Vec<String> {
    let full = if path.starts_with('/') { path.to_string() } else { format!("{HOME}/{path}") };
    let mut out: Vec<String> = Vec::new();
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c.to_string()),
        }
    }
    out
}

fn join_components(c: &[String]) -> String {
    if c.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", c.join("/"))
    }
}

impl Vfs {
    fn denied(&self, comps: &[String]) -> bool {
        let p = join_components(comps);
        self.deny.iter().any(|d| p == *d || p.starts_with(&format!("{d}/")))
    }

    /// Canonical components of `path`, following symlinks (the last one only if `follow`).
    fn resolve(&self, path: &str, follow: bool) -> Result<Vec<String>, VErr> {
        let mut todo: Vec<String> = components(path);
        todo.reverse();
        let mut done: Vec<String> = Vec::new();
        let mut depth = 0;
        while let Some(c) = todo.pop() {
            if c == ".." {
                done.pop();
                continue;
            }
            let mut cur = &self.root;
            for d in &done {
                cur = match cur {
                    Node::Dir { children, .. } => children.get(d).ok_or(VErr::NotFound)?,
                    _ => return Err(VErr::NotDir),
                };
            }
            let next = match cur {
                Node::Dir { children, .. } => children.get(&c),
                _ => return Err(VErr::NotDir),
            };
            let last = todo.is_empty();
            match next {
                Some(Node::Link { target, .. }) if !last || follow => {
                    depth += 1;
                    if depth > MAX_LINK_DEPTH {
                        return Err(VErr::NotFound);
                    }
                    let base = if target.starts_with('/') { vec![] } else { done.clone() };
                    let mut t = base;
                    for part in target.split('/') {
                        match part {
                            "" | "." => {}
                            p => t.push(p.to_string()),
                        }
                    }
                    // restart from the root with the link target, then the rest
                    let mut rest: Vec<String> = t;
                    rest.reverse();
                    todo.extend(rest);
                    done.clear();
                    // `t` was absolute: re-resolve from the root
                }
                Some(_) => done.push(c),
                None if last => done.push(c),
                None => return Err(VErr::NotFound),
            }
        }
        if self.denied(&done) {
            return Err(VErr::Denied);
        }
        Ok(done)
    }

    fn node(&self, comps: &[String]) -> Result<&Node, VErr> {
        let mut cur = &self.root;
        for c in comps {
            cur = match cur {
                Node::Dir { children, .. } => children.get(c).ok_or(VErr::NotFound)?,
                _ => return Err(VErr::NotDir),
            };
        }
        Ok(cur)
    }

    fn node_mut(&mut self, comps: &[String]) -> Result<&mut Node, VErr> {
        let mut cur = &mut self.root;
        for c in comps {
            cur = match cur {
                Node::Dir { children, .. } => children.get_mut(c).ok_or(VErr::NotFound)?,
                _ => return Err(VErr::NotDir),
            };
        }
        Ok(cur)
    }

    fn dir_children_mut(&mut self, comps: &[String]) -> Result<&mut BTreeMap<String, Node>, VErr> {
        match self.node_mut(comps)? {
            Node::Dir { children, .. } => Ok(children),
            _ => Err(VErr::NotDir),
        }
    }

    /// Parent components + last name, with the parent resolved through symlinks.
    fn split(&self, path: &str) -> Result<(Vec<String>, String), VErr> {
        let comps = components(path);
        let Some((name, parent)) = comps.split_last() else { return Err(VErr::Exists) };
        let parent = self.resolve(&join_components(parent), true)?;
        if self.denied(&parent) {
            return Err(VErr::Denied);
        }
        Ok((parent, name.clone()))
    }

    // ----- queries ---------------------------------------------------------------------

    pub fn realpath(&self, path: &str) -> Result<String, VErr> {
        let c = self.resolve(path, true)?;
        self.node(&c)?;
        Ok(join_components(&c))
    }

    pub fn stat(&self, path: &str) -> Result<Meta, VErr> {
        let c = self.resolve(path, true)?;
        Ok(self.node(&c)?.meta())
    }

    pub fn lstat(&self, path: &str) -> Result<Meta, VErr> {
        let c = self.resolve(path, false)?;
        Ok(self.node(&c)?.meta())
    }

    pub fn list(&self, dir: &str) -> Result<Vec<(String, Meta)>, VErr> {
        let c = self.resolve(dir, true)?;
        match self.node(&c)? {
            Node::Dir { children, .. } => Ok(children.iter().map(|(n, node)| (n.clone(), node.meta())).collect()),
            _ => Err(VErr::NotDir),
        }
    }

    pub fn read_link(&self, path: &str) -> Result<String, VErr> {
        let c = self.resolve(path, false)?;
        match self.node(&c)? {
            Node::Link { target, .. } => Ok(target.clone()),
            _ => Err(VErr::NotFound),
        }
    }

    pub fn read(&self, path: &str) -> Result<Vec<u8>, VErr> {
        let c = self.resolve(path, true)?;
        match self.node(&c)? {
            Node::File { data, .. } => Ok(data.clone()),
            Node::Dir { .. } => Err(VErr::IsDir),
            Node::Link { .. } => Err(VErr::NotFound),
        }
    }

    pub fn read_at(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, VErr> {
        let data = self.read(path)?;
        let start = (offset as usize).min(data.len());
        let end = (start + len).min(data.len());
        Ok(data[start..end].to_vec())
    }

    pub fn exists(&self, path: &str) -> bool {
        self.lstat(path).is_ok()
    }

    // ----- changes ---------------------------------------------------------------------

    /// Create an empty file or truncate an existing one.
    pub fn create(&mut self, path: &str, truncate: bool) -> Result<(), VErr> {
        if matches!(self.lstat(path), Ok(Meta { kind: VKind::Link, .. })) {
            let target = self.resolve(path, true)?;
            return self.create(&join_components(&target), truncate);
        }
        let (parent, name) = self.split(path)?;
        let now = self.now;
        let children = self.dir_children_mut(&parent)?;
        match children.get_mut(&name) {
            Some(Node::File { data, mtime, .. }) => {
                if truncate {
                    data.clear();
                    *mtime = now;
                }
                Ok(())
            }
            Some(Node::Dir { .. }) => Err(VErr::IsDir),
            Some(Node::Link { .. }) => Err(VErr::NotFound),
            None => {
                children.insert(name, Node::File { data: vec![], mode: 0o644, mtime: now });
                Ok(())
            }
        }
    }

    pub fn write_at(&mut self, path: &str, offset: u64, bytes: &[u8]) -> Result<(), VErr> {
        let c = self.resolve(path, true)?;
        let now = self.now;
        match self.node_mut(&c)? {
            Node::File { data, mtime, .. } => {
                let off = offset as usize;
                if data.len() < off + bytes.len() {
                    data.resize(off + bytes.len(), 0);
                }
                data[off..off + bytes.len()].copy_from_slice(bytes);
                *mtime = now;
                Ok(())
            }
            _ => Err(VErr::IsDir),
        }
    }

    /// Test setup helper: create or replace a file with `data`, creating parents.
    pub fn put(&mut self, path: &str, data: &[u8], mode: u32) {
        let comps = components(path);
        let (_, parent) = comps.split_last().unwrap();
        self.mkdir_all(&join_components(parent));
        let (parent, name) = self.split(path).unwrap();
        let now = self.now;
        self.dir_children_mut(&parent).unwrap().insert(name, Node::File { data: data.to_vec(), mode, mtime: now });
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), VErr> {
        let (parent, name) = self.split(path)?;
        let now = self.now;
        let children = self.dir_children_mut(&parent)?;
        if children.contains_key(&name) {
            return Err(VErr::Exists);
        }
        children.insert(name, Node::Dir { children: BTreeMap::new(), mode: 0o755, mtime: now });
        Ok(())
    }

    pub fn mkdir_all(&mut self, path: &str) {
        let comps = components(path);
        for i in 1..=comps.len() {
            let _ = self.mkdir(&join_components(&comps[..i]));
        }
    }

    pub fn symlink(&mut self, link: &str, target: &str) -> Result<(), VErr> {
        let (parent, name) = self.split(link)?;
        let now = self.now;
        let children = self.dir_children_mut(&parent)?;
        if children.contains_key(&name) {
            return Err(VErr::Exists);
        }
        children.insert(name, Node::Link { target: target.to_string(), mtime: now });
        Ok(())
    }

    /// Remove a file or symlink (never follows the link).
    pub fn remove(&mut self, path: &str) -> Result<(), VErr> {
        let (parent, name) = self.split(path)?;
        let children = self.dir_children_mut(&parent)?;
        match children.get(&name) {
            None => Err(VErr::NotFound),
            Some(Node::Dir { .. }) => Err(VErr::IsDir),
            Some(_) => {
                children.remove(&name);
                if let Some((dir, target)) = self.swap.take() {
                    self.rename(&dir, &format!("{dir}.old"))?;
                    self.symlink(&dir, &target)?;
                }
                Ok(())
            }
        }
    }

    /// Like `rm -rf`: `path` with everything below it; a symlink itself, not its target.
    pub fn remove_all(&mut self, path: &str) -> Result<(), VErr> {
        let (parent, name) = self.split(path)?;
        self.dir_children_mut(&parent)?.remove(&name);
        Ok(())
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), VErr> {
        let (parent, name) = self.split(path)?;
        let children = self.dir_children_mut(&parent)?;
        match children.get(&name) {
            None => Err(VErr::NotFound),
            Some(Node::Dir { children: c, .. }) if !c.is_empty() => Err(VErr::NotEmpty),
            Some(Node::Dir { .. }) => {
                children.remove(&name);
                Ok(())
            }
            Some(_) => Err(VErr::NotDir),
        }
    }

    /// Rename; fails with `Exists` if the target exists (SFTP v3 semantics).
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), VErr> {
        let (fp, fname) = self.split(from)?;
        let (tp, tname) = self.split(to)?;
        if self.dir_children_mut(&tp)?.contains_key(&tname) {
            return Err(VErr::Exists);
        }
        let node = self.dir_children_mut(&fp)?.remove(&fname).ok_or(VErr::NotFound)?;
        self.dir_children_mut(&tp)?.insert(tname, node);
        Ok(())
    }

    pub fn set_mtime(&mut self, path: &str, t: i64) -> Result<(), VErr> {
        let c = self.resolve(path, true)?;
        match self.node_mut(&c)? {
            Node::File { mtime, .. } | Node::Dir { mtime, .. } | Node::Link { mtime, .. } => *mtime = t,
        }
        Ok(())
    }
}

#[cfg(test)]
mod vfs_tests {
    use super::*;

    #[test]
    fn links_and_loops() {
        let mut v = Vfs::default();
        v.put("/home/u/a.txt", b"abc", 0o644);
        v.symlink("/home/u/link", "a.txt").unwrap();
        v.mkdir("/home/u/sub").unwrap();
        v.symlink("/home/u/sub/loop", "..").unwrap();
        assert_eq!(v.read("/home/u/link").unwrap(), b"abc");
        assert_eq!(v.lstat("/home/u/link").unwrap().kind, VKind::Link);
        assert_eq!(v.stat("/home/u/sub/loop").unwrap().kind, VKind::Dir);
        assert_eq!(v.realpath("sub/loop").unwrap(), "/home/u");
        v.remove("/home/u/sub/loop").unwrap();
        assert!(v.exists("/home/u/a.txt"));
    }
}
