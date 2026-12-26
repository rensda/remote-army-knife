//! What the user chose for an upload, and whether a path in it still leads there.
//!
//! RAK reads where a link leads before anything follows it, one link after the other. Merely looking
//! at a file on another computer connects to that computer, and Windows then signs in there with the
//! user's account: whoever prepared a folder must not be able to cause that with a link in it.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// More links than any system follows on one path.
const MAX_LINKS: u32 = 64;
/// How long another program may keep a file for itself: Linux takes it back after 45 seconds.
const LEASE_WAIT: Duration = Duration::from_secs(60);

/// A file or folder the user chose for an upload.
pub struct Chosen {
    pub path: PathBuf,
    /// Where that was at the time; `None`: the drive does not say.
    real: Option<PathBuf>,
    /// The same as [`walk`] found it, which does not ask the drive.
    way: Option<PathBuf>,
    /// Each [`place`] on the way there. The user chose to go to these, but to no others.
    places: Vec<String>,
    /// It was a link itself. The user named it, so the file it leads to may lie anywhere.
    link: bool,
}

impl Chosen {
    pub fn new(path: PathBuf) -> Chosen {
        let mut places = Vec::new();
        let mut note = |place: String| {
            if !places.contains(&place) {
                places.push(place);
            }
            true
        };
        let way = walk(PathBuf::new(), &path, &mut note).ok();
        let real = path.canonicalize().ok();
        if let Some(real) = &real {
            note(place(real));
        }
        let link = std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink());
        Chosen { path, real, way, places, link }
    }

    /// Whether the path leads somewhere else by now: over a link in place of what was chosen, or of a
    /// folder above it. A chosen link may lead anywhere, but only as the one file it was. Fails if there
    /// is nothing any more, or if the drive no longer says what it said before.
    pub fn moved(&self) -> Result<bool> {
        if self.link {
            return Ok(std::fs::symlink_metadata(&self.path)?.is_dir());
        }
        let way = match self.walk(PathBuf::new(), &self.path) {
            Ok(way) => Some(way),
            Err(e) if is_gone(&e) || self.way.is_some() && !is_refusal(&e) => return Err(e),
            Err(_) => None,
        };
        if way.is_some() || self.way.is_some() {
            return Ok(way != self.way);
        }
        // The drive is asked only if RAK could not find the way itself: on a share that takes time.
        match self.path.canonicalize() {
            Err(e) if self.real.is_some() => Err(e),
            real => Ok(real.ok() != self.real),
        }
    }

    /// Where `p` leads, which is what was chosen or lies in it, and whether that is a part of it as
    /// well. An error that [`is_gone`] means: nowhere. After any other one it may lead out, but RAK did
    /// not find out where, or it would have had to go to another drive or computer for that.
    pub fn target(&self, p: &Path) -> Result<(PathBuf, bool)> {
        if self.moved()? {
            return Err(leads_away());
        }
        let below = p.strip_prefix(&self.path).map_err(|_| leads_away())?;
        if below.as_os_str().is_empty() {
            return Ok((p.to_path_buf(), true));
        }
        if !below.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(leads_away());
        }
        let base = self.real.as_ref().unwrap_or(&self.path);
        let at = self.walk(base.clone(), below)?;
        // Over a link. Windows does not care about capitals, so the drive has to say what `at` is.
        let inside = match &self.real {
            _ if at == base.join(below) => true,
            Some(real) => at.canonicalize()?.starts_with(real),
            None => false,
        };
        Ok((at, inside))
    }

    /// Open the file `p` to send it. `None`: since the walk over the folder, which may be long ago,
    /// somebody has put something in its place, or in place of a folder on the way, that leads out of
    /// what was chosen.
    pub fn open(&self, p: &Path) -> Result<Option<File>> {
        // Asked before too, or else the opening itself could go to another computer.
        let Some(at) = self.inside(p)? else { return Ok(None) };
        let f = open_file(&at)?;
        Ok(self.inside(p)?.map(|_| f))
    }

    /// Where `p` leads; `None` if that is, or may be, no part of what was chosen.
    fn inside(&self, p: &Path) -> Result<Option<PathBuf>> {
        match self.target(p) {
            Ok((at, inside)) => Ok(inside.then_some(at)),
            Err(e) if is_refusal(&e) => Ok(None),
            // What is gone, or on a drive that fails, is no way out: the upload has to fail too, or else it
            // would end without this file as if that were right.
            Err(e) => Err(e),
        }
    }

    fn walk(&self, from: PathBuf, p: &Path) -> Result<PathBuf> {
        walk(from, p, &mut |place| self.places.contains(&place))
    }
}

/// Where `p` leads from the folder `from`, which is a path without links. `enter` hears of the
/// [`place`] of each step before RAK looks there, and may refuse to go.
fn walk(from: PathBuf, p: &Path, enter: &mut dyn FnMut(String) -> bool) -> Result<PathBuf> {
    fn steps(at: &mut PathBuf, p: &Path, links: &mut u32, enter: &mut dyn FnMut(String) -> bool) -> Result<()> {
        for c in p.components() {
            match c {
                Component::RootDir => at.push(c),
                // A link may lead to a whole share or drive, with nothing behind it.
                Component::Prefix(_) => {
                    at.push(c);
                    if !enter(place(at)) {
                        return Err(leads_away());
                    }
                }
                Component::CurDir => {}
                // No link is left in `at`, so this is the folder above.
                Component::ParentDir => {
                    at.pop();
                }
                Component::Normal(name) => {
                    if !is_plain_name(name) {
                        return Err(leads_away());
                    }
                    let next = at.join(name);
                    if !enter(place(&next)) {
                        return Err(leads_away());
                    }
                    if std::fs::symlink_metadata(&next)?.file_type().is_symlink() {
                        *links += 1;
                        if *links > MAX_LINKS {
                            return Err(ErrorKind::NotFound.into());
                        }
                        steps(at, &std::fs::read_link(&next)?, links, enter)?;
                    } else {
                        *at = next;
                    }
                }
            }
        }
        Ok(())
    }
    let mut at = from;
    steps(&mut at, p, &mut 0, enter)?;
    Ok(at)
}

/// The drive, network share, device or automounted host that `p` lies on.
#[cfg(windows)]
fn place(p: &Path) -> String {
    use std::path::Prefix;
    let Some(Component::Prefix(prefix)) = p.components().next() else { return String::new() };
    let place = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter).to_string(),
        Prefix::UNC(host, share) | Prefix::VerbatimUNC(host, share) => {
            format!(r"\\{}\{}", host.to_string_lossy(), share.to_string_lossy())
        }
        _ => prefix.as_os_str().to_string_lossy().into_owned(),
    };
    place.to_lowercase()
}
/// The automounted host that `p` lies on. Everything else is one place: the user mounted it.
#[cfg(not(windows))]
fn place(p: &Path) -> String {
    crate::service::automounted(p).unwrap_or_default()
}

/// Whether `name`, joined to a folder, stays in that folder. The names in a listing come from the
/// drive or the server of a share: `C:\x` or `..\x` as a name would lead anywhere.
pub fn is_plain_name(name: &OsStr) -> bool {
    let mut parts = Path::new(name).components();
    let single = matches!((parts.next(), parts.next()), (Some(Component::Normal(n)), None) if n == name);
    single && !cut_by_windows(&name.to_string_lossy())
}

/// At the end of a path Windows drops spaces and dots, but not in the middle: `sub ` is looked at as its
/// neighbour `sub`, while `sub \key` lies in `sub `. So RAK would not see that `sub ` is a link.
pub fn cut_by_windows(name: &str) -> bool {
    cfg!(windows) && name.ends_with([' ', '.'])
}

/// Only a file. If somebody has put a pipe in its place, opening that would last until somebody else
/// writes to it.
fn open_file(p: &Path) -> Result<File> {
    let mut how = std::fs::OpenOptions::new();
    how.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut how, libc::O_NONBLOCK);
    let until = Instant::now() + LEASE_WAIT;
    let f = loop {
        match how.open(p) {
            // Another program, such as Samba, has a lease on the file and was just told to give it back.
            // Without the flag above the system would wait for that itself.
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(50));
            }
            opened => break opened?,
        }
    };
    if !f.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    // Reading may wait again, for example for a drive that has to start first.
    #[cfg(unix)]
    unsafe {
        libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&f), libc::F_SETFL, 0)
    };
    Ok(f)
}

/// Whether `e` says that there is nothing at a path.
pub fn is_gone(e: &Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// RAK itself refuses to go on; all other errors are the drive's.
#[derive(Debug)]
struct LeadsAway;

impl std::fmt::Display for LeadsAway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("leads out of what was chosen")
    }
}

impl std::error::Error for LeadsAway {}

fn leads_away() -> Error {
    Error::other(LeadsAway)
}

fn is_refusal(e: &Error) -> bool {
    e.get_ref().is_some_and(|e| e.is::<LeadsAway>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A drive or the server of a share could name an entry so that it leads out once it is joined to its
    /// folder.
    #[test]
    fn what_is_not_in_the_chosen_folder_is_never_taken_for_a_part_of_it() {
        let local = tempfile::tempdir().unwrap();
        let at = |p: &str| local.path().join(p);
        std::fs::create_dir(at("proj")).unwrap();
        for file in ["proj/a", "key"] {
            std::fs::write(at(file), file).unwrap();
        }
        let chosen = Chosen::new(at("proj"));
        assert!(chosen.open(&at("proj").join("a")).unwrap().is_some());
        for outside in [at("proj").join("../key"), at("proj").join(at("key")), at("key")] {
            assert!(chosen.open(&outside).unwrap().is_none(), "{outside:?}");
        }
        for name in ["a", "a b", ".a", "a.b", "ü"] {
            assert!(is_plain_name(name.as_ref()), "{name}");
        }
        for name in ["", ".", "..", "/", "/key", "../key", "a/b", "a/", "./a"] {
            assert!(!is_plain_name(name.as_ref()), "{name}");
        }
        #[cfg(windows)]
        for name in [r"C:\key", r"\key", r"..\key", r"a\b", "C:key", r"\\host\share\key", r"\\?\C:\key", "a ", "a."] {
            assert!(!is_plain_name(name.as_ref()), "{name}");
        }
    }

    /// The upload would end without the file, and RAK would name it as a link. Root may look at everything,
    /// so here the drive fails because a name is too long for it.
    #[cfg(unix)]
    #[test]
    fn an_error_of_the_drive_is_no_way_out() {
        let local = tempfile::tempdir().unwrap();
        let proj = local.path().join("proj");
        let fail = |p: &Path| std::os::unix::fs::symlink("x".repeat(300), p).unwrap();
        std::fs::create_dir(&proj).unwrap();
        std::fs::write(proj.join("a"), "a").unwrap();
        let chosen = Chosen::new(proj.clone());
        assert!(chosen.open(&proj.join("a")).unwrap().is_some());
        std::fs::remove_file(proj.join("a")).unwrap();
        fail(&proj.join("a"));
        assert!(!is_gone(&chosen.open(&proj.join("a")).unwrap_err()));
        std::fs::remove_dir_all(&proj).unwrap();
        fail(&proj);
        assert!(!is_gone(&chosen.moved().unwrap_err()));
        assert!(!is_gone(&chosen.open(&proj.join("a")).unwrap_err()));
    }

    /// Samba and NFS servers hold files like this for their clients, and give them back when asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_that_another_program_has_to_give_back_first_is_opened() {
        use std::os::fd::AsRawFd;
        let local = tempfile::tempdir().unwrap();
        let p = local.path().join("a");
        std::fs::write(&p, "a").unwrap();
        let holder = File::open(&p).unwrap();
        let lease = |kind: libc::c_int| unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_SETLEASE, kind) };
        // The signal that asks for the file would end the tests.
        unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
        if lease(libc::F_WRLCK) != 0 {
            println!("skipped: no leases on this drive");
            return;
        }
        std::thread::scope(|s| {
            let opened = s.spawn(|| Chosen::new(p.clone()).open(&p));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!opened.is_finished(), "it waits");
            assert_eq!(lease(libc::F_UNLCK), 0);
            assert!(opened.join().unwrap().unwrap().is_some());
        });
    }

    /// What was chosen may lie on another computer itself. Links there may lead to the same share.
    #[test]
    fn only_the_places_on_the_way_to_what_was_chosen_are_entered() {
        #[cfg(windows)]
        let (here, same, others) = (
            r"\\Host\Share\proj",
            [r"\\?\UNC\host\share\x", r"\\host\share\"],
            [r"\\host\other\x", r"\\evil\share\x", r"C:\x", r"\\?\C:\x", r"\\.\pipe\x", r"\\?\GLOBALROOT\Device\Mup\evil\share\x"],
        );
        #[cfg(not(windows))]
        let (here, same, others) =
            ("/net/Host/proj", ["/net/host/x", "/System/Volumes/Data/net/host"], ["/net/evil/x", "/x", "/network/host/x"]);
        for other in same {
            assert_eq!(place(Path::new(here)), place(Path::new(other)), "{other}");
        }
        for other in others {
            assert_ne!(place(Path::new(here)), place(Path::new(other)), "{other}");
        }
        #[cfg(not(windows))]
        assert_ne!(place(Path::new("/Network/Servers/host/x")), place(Path::new("/Network/Servers/evil/x")));
    }

    /// The simplest link to another computer names a share and nothing in it.
    #[cfg(windows)]
    #[test]
    fn a_whole_share_or_drive_is_a_place_too() {
        let shares = [r"\\host.invalid\share", r"\\host.invalid\share\", r"\\host.invalid\share\..", r"\\?\UNC\host.invalid\share"];
        for to in shares.into_iter().chain([r"\\.\COM1", r"\\?\Volume{0}\", r"D:\", "D:", "D:x"]) {
            let mut asked = Vec::new();
            let mut refuse = |place| {
                asked.push(place);
                false
            };
            let e = walk(PathBuf::from(r"\\?\C:\proj"), Path::new(to), &mut refuse).unwrap_err();
            assert!(is_refusal(&e), "{to}: {e}");
            assert_eq!(asked, [place(Path::new(to))], "{to}");
        }
    }

    /// Asking for the file would connect to the host and sign in there.
    #[cfg(windows)]
    #[test]
    fn a_link_to_a_share_or_another_drive_is_not_followed() {
        let local = tempfile::tempdir().unwrap();
        let proj = local.path().join("proj");
        std::fs::create_dir(&proj).unwrap();
        std::fs::write(proj.join("a"), "a").unwrap();
        let chosen = Chosen::new(proj.clone());
        let away = [r"\\host.invalid\share\x", r"\\host.invalid\share", r"\\?\UNC\host.invalid\share\x", r"\\.\pipe\x"];
        let to: Vec<_> = away.into_iter().chain([r"\\?\Volume{0}\x", "0", "a"]).collect();
        for (i, to) in to.iter().enumerate() {
            if std::os::windows::fs::symlink_file(to, proj.join(i.to_string())).is_err() {
                println!("skipped: no right to make links");
                return;
            }
        }
        for (i, to) in to.iter().enumerate().take(6) {
            let e = chosen.target(&proj.join(i.to_string())).unwrap_err();
            assert!(!is_gone(&e), "{to}: {e}");
        }
        assert!(chosen.target(&proj.join("6")).unwrap().1);
    }
}
