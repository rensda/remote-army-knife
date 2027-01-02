//! Who may do what with a file. RAK writes a vault by putting a new file in the place of the old one,
//! and the system gives a new file the default permissions: a vault that its owner made private would
//! be open again after the next save. So the new file takes over those of the old one.
//!
//! Nobody may do more with the new file than with the old one, and as far as the system lets RAK,
//! nobody less: on macOS and Linux that is the owner (only root can keep another one), the group and
//! the mode, on Linux also the ACL. Windows gives a new file the permissions of its folder, as ever.
//! On macOS the ACL of the old file is lost.

use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};

/// The permissions of a file.
#[derive(Debug, Clone)]
pub(crate) struct Access {
    #[cfg(unix)]
    owner: u32,
    #[cfg(unix)]
    group: u32,
    /// The lower nine bits.
    #[cfg(unix)]
    mode: u32,
    #[cfg(target_os = "linux")]
    acl: Option<acl::Acl>,
}

impl Access {
    /// Those of the open file `file`: of the very file whose content was read, whatever lies at its
    /// path by now.
    #[cfg(unix)]
    pub(crate) fn of(file: &File) -> io::Result<Access> {
        let m = file.metadata()?;
        Ok(Access {
            owner: m.uid(),
            group: m.gid(),
            mode: m.mode() & 0o777,
            #[cfg(target_os = "linux")]
            acl: acl::Acl::of(file),
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn of(_: &File) -> io::Result<Access> {
        Ok(Access {})
    }

    /// Create the file `path`, which must not exist, with these permissions. At no moment may anybody
    /// do more with it. What the system refuses is left out, so a save does not fail because of it.
    #[cfg(unix)]
    pub(crate) fn create(&self, path: &Path) -> io::Result<File> {
        let strict = self.mode_for_another_group();
        let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(strict).open(path)?;
        let new = file.metadata()?;
        let same_owner = new.uid() == self.owner || fchown(&file, Some(self.owner), None).is_ok();
        let same_group = new.gid() == self.group || fchown(&file, None, Some(self.group)).is_ok();
        self.set_mode(&file, same_owner, same_group);
        Ok(file)
    }

    #[cfg(not(unix))]
    pub(crate) fn create(&self, path: &Path) -> io::Result<File> {
        File::create_new(path)
    }

    /// Set the mode and the ACL of the new file `file`, which has the old owner and the old group or not.
    #[cfg(unix)]
    fn set_mode(&self, file: &File, same_owner: bool, same_group: bool) {
        #[cfg(target_os = "linux")]
        {
            if let Some(acl) = &self.acl {
                let mut acl = acl.clone();
                if !same_group {
                    acl.change_group();
                }
                if !same_owner {
                    acl.keep_user(self.owner);
                }
                // This sets the mode as well.
                let _ = acl.set(file);
                return;
            }
            // The folder may have given the new file an ACL that the old one did not have.
            if acl::Acl::remove(file).is_err() {
                return;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = same_owner;
        let mode = if same_group { self.mode } else { self.mode_for_another_group() };
        // Only if needed: on some shares, setting a mode replaces the permissions of the server.
        if file.metadata().is_ok_and(|m| m.mode() & 0o777 != mode) {
            let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
        }
    }

    /// The mode if the new file's group is another one: this group and everybody else may only do what
    /// both could before.
    #[cfg(unix)]
    fn mode_for_another_group(&self) -> u32 {
        let group = self.mode >> 3;
        #[cfg(target_os = "linux")]
        let group = self.acl.as_ref().map_or(group, |a| a.group());
        let both = group & self.mode & 0o7;
        (self.mode & 0o700) | (both << 3) | both
    }
}

/// The ACL of a file on Linux, as the kernel passes it on (`posix_acl_xattr.h`): a version of four
/// bytes, then entries of a kind (2 bytes), permissions (2) and the number of a user or group (4).
#[cfg(target_os = "linux")]
mod acl {
    use std::fs::File;
    use std::io;

    use rustix::fs::{fgetxattr, fremovexattr, fsetxattr, XattrFlags};
    use rustix::io::Errno;

    const NAME: &str = "system.posix_acl_access";
    /// No attribute is larger.
    const MAX_BYTES: usize = 64 * 1024;
    const VERSION: usize = 4;
    const ENTRY: usize = 8;
    /// The kinds of entries that count here: the file's owner, another user, the file's group, the most
    /// that `USER` and `GROUP` (and other groups) may do, and everybody else. In the ACL they lie in this
    /// order.
    const OWNER: u8 = 0x01;
    const USER: u8 = 0x02;
    const GROUP: u8 = 0x04;
    const MASK: u8 = 0x10;
    const OTHER: u8 = 0x20;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Acl(Vec<u8>);

    impl Acl {
        /// `None` if the file has none beyond its mode, or the file system knows no such ACLs.
        pub(super) fn of(file: &File) -> Option<Acl> {
            let mut bytes = vec![0; MAX_BYTES];
            let len = fgetxattr(file, NAME, &mut bytes[..]).ok()?;
            bytes.truncate(len);
            Some(Acl(bytes))
        }

        pub(super) fn set(&self, file: &File) -> io::Result<()> {
            Ok(fsetxattr(file, NAME, &self.0, XattrFlags::empty())?)
        }

        /// The file `file` has no ACL afterwards.
        pub(super) fn remove(file: &File) -> io::Result<()> {
            match fremovexattr(file, NAME) {
                Err(Errno::NODATA | Errno::NOTSUP) => Ok(()),
                other => Ok(other?),
            }
        }

        /// The permissions of the entry of this kind, if there is one. All are below 8, so the first of
        /// the two bytes (little-endian) holds them, and the same goes for the kinds.
        fn entry(&mut self, kind: u8) -> Option<&mut u8> {
            let entries = self.0.get_mut(VERSION..)?;
            entries.as_chunks_mut::<ENTRY>().0.iter_mut().find(|e| e[0] == kind).map(|e| &mut e[2])
        }

        /// What the file's group may do.
        pub(super) fn group(&self) -> u32 {
            let mut acl = self.clone();
            let mask = acl.entry(MASK).map_or(0o7, |p| *p);
            acl.entry(GROUP).map_or(0, |p| u32::from(*p & mask))
        }

        /// For a file with another group ([`super::Access::mode_for_another_group`]). Users and groups with
        /// an entry of their own keep what they may do.
        pub(super) fn change_group(&mut self) {
            let other = self.entry(OTHER).map_or(0, |p| *p);
            let both = other & self.group() as u8;
            for kind in [GROUP, OTHER] {
                if let Some(p) = self.entry(kind) {
                    *p = both;
                }
            }
        }

        /// For a file that `user` no longer owns: what the owner may do, this user may go on doing, within
        /// the limits for everybody with an entry. An entry they already have did not count for them.
        pub(super) fn keep_user(&mut self, user: u32) {
            let Some(may) = self.entry(OWNER).map(|p| *p) else { return };
            let mut entry = [USER, 0, may, 0, 0, 0, 0, 0];
            entry[4..].copy_from_slice(&user.to_le_bytes());
            let entries = self.0.split_off(VERSION);
            let (owner, rest) = entries.split_at(ENTRY);
            self.0.extend_from_slice(owner);
            self.0.extend_from_slice(&entry);
            for e in rest.chunks(ENTRY).filter(|e| e[0] != USER || e[4..] != entry[4..]) {
                self.0.extend_from_slice(e);
            }
        }
    }

    #[cfg(test)]
    impl Acl {
        /// `entries`: kind, permissions, user or group.
        pub(super) fn new(entries: &[(u8, u8, u32)]) -> Acl {
            let mut bytes = vec![2, 0, 0, 0];
            for (kind, may, id) in entries {
                bytes.extend([*kind, 0, *may, 0]);
                bytes.extend(id.to_le_bytes());
            }
            Acl(bytes)
        }

        pub(super) fn bytes(&self) -> &[u8] {
            &self.0
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;

    fn access(mode: u32) -> Access {
        Access {
            owner: 1,
            group: 1,
            mode,
            #[cfg(target_os = "linux")]
            acl: None,
        }
    }

    #[test]
    fn another_group_gets_only_what_both_could_do() {
        for (mode, strict) in [(0o600, 0o600), (0o640, 0o600), (0o644, 0o644), (0o664, 0o644), (0o604, 0o600), (0o666, 0o666)] {
            assert_eq!(access(mode).mode_for_another_group(), strict, "{mode:o}");
        }
    }

    #[test]
    fn a_new_file_gets_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o600, 0o640, 0o666, 0o604, 0o400] {
            let (old, new) = (dir.path().join(format!("old-{mode:o}")), dir.path().join(format!("new-{mode:o}")));
            let old = File::create_new(&old).unwrap();
            old.set_permissions(fs::Permissions::from_mode(mode)).unwrap();
            let access = Access::of(&old).unwrap();
            assert_eq!(Access::of(&access.create(&new).unwrap()).unwrap().mode, mode);
            assert_eq!(access.create(&new).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        }
    }

    /// An ACL says more than the mode: there, the bits of the group are the most that anybody but the
    /// owner may do (here 6), and the group itself may do less.
    #[cfg(target_os = "linux")]
    mod with_acl {
        use super::*;

        const COLLEAGUE: (u8, u8, u32) = (0x02, 6, 4711);

        fn acl(group: u8, other: u8) -> acl::Acl {
            acl::Acl::new(&[(0x01, 6, u32::MAX), COLLEAGUE, (0x04, group, u32::MAX), (0x10, 6, u32::MAX), (0x20, other, u32::MAX)])
        }

        #[test]
        fn a_new_file_gets_the_acl() {
            let dir = tempfile::tempdir().unwrap();
            let old = File::create_new(dir.path().join("old")).unwrap();
            acl(0, 0).set(&old).unwrap();
            let access = Access::of(&old).unwrap();
            assert_eq!((access.mode, access.mode_for_another_group()), (0o660, 0o600));
            let new = Access::of(&access.create(&dir.path().join("new")).unwrap()).unwrap();
            assert_eq!((new.mode, new.acl), (0o660, Some(acl(0, 0))));
        }

        /// The new file must not become more open because its folder passes on an ACL.
        #[test]
        fn a_file_without_an_acl_gets_none_from_its_folder() {
            let dir = tempfile::tempdir().unwrap();
            let old = File::create_new(dir.path().join("old")).unwrap();
            old.set_permissions(fs::Permissions::from_mode(0o640)).unwrap();
            let folder = File::open(dir.path()).unwrap();
            let default = acl(6, 6);
            rustix::fs::fsetxattr(&folder, "system.posix_acl_default", default.bytes(), rustix::fs::XattrFlags::empty()).unwrap();
            assert!(acl::Acl::of(&File::create_new(dir.path().join("other")).unwrap()).is_some());
            let new = Access::of(&Access::of(&old).unwrap().create(&dir.path().join("new")).unwrap()).unwrap();
            assert_eq!((new.mode, new.acl), (0o640, None));
        }

        #[test]
        fn another_group_gets_only_what_both_could_do() {
            for (group, other, both) in [(0, 0, 0), (6, 0, 0), (0, 4, 0), (6, 4, 4), (4, 6, 4), (7, 7, 6)] {
                let mut changed = acl(group, other);
                changed.change_group();
                assert_eq!(changed, acl(both, both), "{group} {other}");
            }
        }

        /// A colleague who saves becomes the owner, and the earlier one must still get in.
        #[test]
        fn the_earlier_owner_keeps_access() {
            let dir = tempfile::tempdir().unwrap();
            let (owner, rest) = ((0x01, 6, u32::MAX), [(0x04, 0, u32::MAX), (0x10, 6, u32::MAX), (0x20, 0, u32::MAX)]);
            let with = |users: &[(u8, u8, u32)]| acl::Acl::new(&[&[owner], users, &rest].concat());
            let earlier = (0x02, 6, 12);
            for (before, after) in
                [(&[COLLEAGUE][..], &[earlier, COLLEAGUE][..]), (&[COLLEAGUE, (0x02, 4, 12)], &[earlier, COLLEAGUE])]
            {
                let mut changed = with(before);
                changed.keep_user(12);
                assert_eq!(changed, with(after));
                changed.set(&File::create(dir.path().join("file")).unwrap()).unwrap();
            }
        }
    }
}
