//! Reading and writing files where somebody else can put something: in the folder of a shared
//! vault, in a recording folder, or wherever the user keeps an import, an export or a key.
//!
//! Opening a named pipe waits for its other end, for ever, and the caller may hold what locking the
//! vault needs. Looking at the path first is not enough, because what lies there can be swapped
//! before it is opened. So everything here opens without waiting and then looks at what it has
//! opened: only a plain file is read or written.
//!
//! Without waiting, a file that a Samba or NFS server on this PC has lent to a client fails to open
//! until the client gives it back. That passes in a moment, so it is tried again ([`transient`]).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::transient::{self, Op};

/// What a symbolic link in place of the file counts as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// The file it leads to: the user named this path.
    Follow,
    /// No plain file: RAK makes no links itself, and one in a shared folder can point anywhere on the
    /// reader's PC.
    Refuse,
}

/// The plain file at `path`, opened for reading; `None` if something else lies there.
pub fn open(path: &Path, link: Link) -> io::Result<Option<File>> {
    transient::retry(Op::Read, || open_once(path, link))
}

/// [`open`] for those who try again themselves, together with the reading.
pub(crate) fn open_once(path: &Path, link: Link) -> io::Result<Option<File>> {
    open_with(OpenOptions::new().read(true), path, link)
}

/// The first `max` bytes of the plain file at `path`; `None` if something else lies there.
pub fn read_start(path: &Path, link: Link, max: u64) -> io::Result<Option<Vec<u8>>> {
    transient::retry(Op::Read, || {
        let Some(file) = open_once(path, link)? else { return Ok(None) };
        let mut bytes = Vec::new();
        file.take(max).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    })
}

/// [`fs::write`], but only to a new or a plain file: anything else is an error. So is a link, also one
/// that leads nowhere yet: whoever can write in the folder could have RAK overwrite or create any file
/// of the user. Links in the folders above are followed.
pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let file = transient::retry(Op::Read, || open_with(&mut options, path, Link::Refuse))?;
    file.ok_or_else(|| io::Error::other("not a plain file"))?.write_all(bytes)
}

fn open_with(options: &mut OpenOptions, path: &Path, link: Link) -> io::Result<Option<File>> {
    // Windows does not open a folder at all.
    let there = match link {
        Link::Follow => fs::metadata(path).ok(),
        Link::Refuse => match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            m => Some(m?),
        },
    };
    if there.is_some_and(|m| !m.is_file()) {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        let follow = if link == Link::Refuse { libc::O_NOFOLLOW } else { 0 };
        std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_NONBLOCK | follow);
    }
    let file = options.open(path)?;
    Ok(file.metadata()?.is_file().then_some(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lockfile;

    #[test]
    fn a_plain_file_is_read_up_to_the_limit_and_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("file");
        for link in [Link::Follow, Link::Refuse] {
            assert_eq!(open(&p, link).unwrap_err().kind(), io::ErrorKind::NotFound, "{link:?}");
        }
        write(&p, b"0123456789").unwrap();
        write(&p, b"abcde").unwrap();
        for (max, content) in [(0, ""), (3, "abc"), (5, "abcde"), (99, "abcde")] {
            assert_eq!(read_start(&p, Link::Refuse, max).unwrap().unwrap(), content.as_bytes(), "{max}");
        }
        assert!(write(dir.path(), b"x").is_err());
        for link in [Link::Follow, Link::Refuse] {
            assert!(open(dir.path(), link).unwrap().is_none(), "{link:?}");
        }
    }

    /// Another program holds the file for a moment (see [`transient`]).
    #[test]
    fn a_file_held_for_a_moment_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("file");
        let held = || (0..2).for_each(|_| transient::fail_next(Op::Read, transient::transient_error));
        let met = || assert!(transient::injected(Op::Read).is_ok(), "it was held");
        held();
        write(&p, b"content").unwrap();
        met();
        held();
        assert_eq!(read_start(&p, Link::Refuse, 99).unwrap().unwrap(), b"content");
        met();
        held();
        assert!(open(&p, Link::Refuse).unwrap().is_some());
        met();
        // Read as no lock, a colleague's would be overwritten.
        let now = crate::now_ms();
        lockfile::write_at(&p, "PC2", now).unwrap();
        held();
        assert!(!lockfile::heartbeat(&p, "PC1", now).unwrap());
        met();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_followed_only_for_reading_where_the_user_named_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let (p, link) = (dir.path().join("file"), dir.path().join("link"));
        fs::write(&p, "content").unwrap();
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_start(&link, Link::Follow, 99).unwrap().unwrap(), b"content");
        assert!(open(&link, Link::Refuse).unwrap().is_none());
        // Never for writing: somebody else may have put the link there.
        assert!(write(&link, b"new").is_err());
        assert_eq!(fs::read(&p).unwrap(), b"content");
        fs::remove_file(&p).unwrap();
        assert!(write(&link, b"new").is_err());
        assert!(!p.exists(), "nothing is created through a link that leads nowhere");
        // A link to the folder is the user's way of keeping it elsewhere.
        let (folder, short) = (dir.path().join("folder"), dir.path().join("short"));
        fs::create_dir(&folder).unwrap();
        std::os::unix::fs::symlink(&folder, &short).unwrap();
        write(&short.join("file"), b"new").unwrap();
        assert_eq!(fs::read(folder.join("file")).unwrap(), b"new");
    }

    /// `f` on another thread, so a wait fails the test instead of hanging it.
    #[cfg(unix)]
    fn at_once<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(std::time::Duration::from_secs(20)).expect("blocked")
    }

    #[cfg(unix)]
    fn pipe(path: &Path) {
        assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
    }

    #[cfg(unix)]
    #[test]
    fn nothing_waits_for_the_other_end_of_a_pipe() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pipe");
        pipe(&p);
        for link in [Link::Follow, Link::Refuse] {
            let p = p.clone();
            assert!(at_once(move || open(&p, link)).unwrap().is_none(), "{link:?}");
        }
        let to = p.clone();
        assert!(at_once(move || write(&to, b"x")).is_err(), "nobody reads");
        // With a reader the pipe opens, but nothing is written to it.
        let mut reader = open_reader(&p);
        let to = p.clone();
        assert!(at_once(move || write(&to, b"x")).is_err(), "somebody reads");
        assert_eq!(reader.read(&mut [0; 9]).unwrap(), 0, "nothing came");
    }

    #[cfg(unix)]
    fn open_reader(pipe: &Path) -> File {
        std::os::unix::fs::OpenOptionsExt::custom_flags(OpenOptions::new().read(true), libc::O_NONBLOCK).open(pipe).unwrap()
    }
}
