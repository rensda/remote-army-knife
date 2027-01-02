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
                    acl.change_group(self.group);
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
    /// both could before. With an ACL only what everybody in it may do, because the new file starts
    /// without it.
    #[cfg(unix)]
    fn mode_for_another_group(&self) -> u32 {
        let both = (self.mode >> 3) & self.mode & 0o7;
        #[cfg(target_os = "linux")]
        let both = self.acl.as_ref().map_or(both, |acl| both & acl.least());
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
    /// The kinds of entries: the file's owner, another user, the file's group, another group, the most
    /// that these three may do, and everybody else. In the ACL they lie in this order.
    const OWNER: u8 = 0x01;
    const USER: u8 = 0x02;
    const GROUP: u8 = 0x04;
    const OTHER_GROUP: u8 = 0x08;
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

        /// What everybody but the owner may do for sure.
        pub(super) fn least(&self) -> u32 {
            let entries = self.0.get(VERSION..).unwrap_or_default().as_chunks::<ENTRY>().0;
            entries.iter().filter(|e| e[0] != OWNER).fold(0o7, |all, e| all & u32::from(e[2]))
        }

        /// For a file that no longer belongs to `group`: this one gets an entry for what it may do, unless
        /// everybody else may do the same. The new group may only do what both could.
        pub(super) fn change_group(&mut self, group: u32) {
            let other = self.entry(OTHER).map_or(0, |p| *p);
            let mask = self.entry(MASK).map_or(0o7, |p| *p);
            let Some(mut may) = self.entry(GROUP).map(|p| std::mem::replace(p, *p & other)) else { return };
            // If a group has two entries, its members may do what either of them says.
            let id = group.to_le_bytes();
            let entries = self.0[VERSION..].as_chunks::<ENTRY>().0;
            may = entries.iter().filter(|e| e[0] == OTHER_GROUP && e[4..] == id).fold(may, |may, e| may | e[2]);
            if may & mask != other {
                self.add(GROUP, OTHER_GROUP, may, group);
            }
        }

        /// For a file that `user` no longer owns: what the owner may do, this user may go on doing, as far as
        /// `MASK` lets them. An entry they already have did not count for them.
        pub(super) fn keep_user(&mut self, user: u32) {
            if let Some(may) = self.entry(OWNER).map(|p| *p) {
                self.add(OWNER, USER, may, user);
            }
        }

        /// Add an entry of this `kind` for the user or group `id` behind the one of the kind `behind`, in
        /// place of one they already have.
        fn add(&mut self, behind: u8, kind: u8, may: u8, id: u32) {
            let id = id.to_le_bytes();
            let entries = self.0.split_off(VERSION);
            for e in entries.as_chunks::<ENTRY>().0.iter().filter(|e| e[0] != kind || e[4..] != id) {
                self.0.extend_from_slice(e);
                if e[0] == behind {
                    self.0.extend_from_slice(&[kind, 0, may, 0]);
                    self.0.extend_from_slice(&id);
                }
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

        const NOBODY: u32 = u32::MAX;
        const OWNER: (u8, u8, u32) = (0x01, 6, NOBODY);
        const COLLEAGUE: (u8, u8, u32) = (0x02, 6, 4711);

        fn acl(group: u8, other: u8) -> acl::Acl {
            acl::Acl::new(&[OWNER, COLLEAGUE, (0x04, group, NOBODY), (0x10, 6, NOBODY), (0x20, other, NOBODY)])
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

        /// The file exists before it gets its ACL: until then nobody may do what the ACL denies them.
        #[test]
        fn a_new_file_starts_with_what_everybody_may_do() {
            for (group, other, mode) in [(0, 0, 0o600), (6, 0, 0o600), (0, 4, 0o600), (6, 4, 0o644), (4, 6, 0o644)] {
                let access = Access { mode: 0o660 | u32::from(other), acl: Some(acl(group, other)), ..access(0) };
                assert_eq!(access.mode_for_another_group(), mode, "{group} {other}");
            }
            let shut_out = acl::Acl::new(&[OWNER, (0x02, 0, 4711), (0x04, 4, NOBODY), (0x10, 4, NOBODY), (0x20, 4, NOBODY)]);
            assert_eq!(Access { acl: Some(shut_out), ..access(0o644) }.mode_for_another_group(), 0o600);
        }

        /// A colleague who saves becomes the owner, and the file may get the colleague's group. Who got in
        /// before must still do.
        #[test]
        fn the_earlier_owner_and_group_keep_access() {
            let dir = tempfile::tempdir().unwrap();
            let mask = (0x10, 6, NOBODY);
            let old = acl::Acl::new(&[
                OWNER,
                COLLEAGUE,
                (0x02, 4, 12),
                (0x04, 6, NOBODY),
                (0x08, 4, 34),
                (0x08, 4, 56),
                mask,
                (0x20, 4, NOBODY),
            ]);
            let access = Access { owner: 12, group: 34, mode: 0o664, acl: Some(old.clone()) };
            let set = |name: &str, same_owner, same_group| {
                let file = File::create_new(dir.path().join(name)).unwrap();
                access.set_mode(&file, same_owner, same_group);
                acl::Acl::of(&file)
            };
            assert_eq!(set("both", true, true), Some(old));
            let (owner, group) = ((0x02, 6, 12), (0x08, 6, 34));
            let new = [OWNER, owner, COLLEAGUE, (0x04, 4, NOBODY), group, (0x08, 4, 56), mask, (0x20, 4, NOBODY)];
            assert_eq!(set("neither", false, false), Some(acl::Acl::new(&new)));
        }

        #[test]
        fn another_group_gets_only_what_both_could_do() {
            let with = |file, others: &[(u8, u8, u32)], mask, other| {
                let ends = [(0x10, mask, NOBODY), (0x20, other, NOBODY)];
                acl::Acl::new(&[&[OWNER, COLLEAGUE, (0x04, file, NOBODY)], others, &ends].concat())
            };
            let of = |may| (0x08, may, 34);
            for (before, after) in [
                // No entry where it would say the same as the one for everybody else.
                (with(0, &[], 6, 0), with(0, &[], 6, 0)),
                (with(4, &[], 6, 4), with(4, &[], 6, 4)),
                (with(6, &[], 6, 0), with(0, &[of(6)], 6, 0)),
                (with(6, &[], 6, 4), with(4, &[of(6)], 6, 4)),
                // The group may do less than everybody else.
                (with(0, &[], 6, 4), with(0, &[of(0)], 6, 4)),
                (with(6, &[], 4, 6), with(6, &[of(6)], 4, 6)),
                // It has an entry already.
                (with(4, &[of(2)], 6, 0), with(0, &[of(6)], 6, 0)),
            ] {
                let mut changed = before.clone();
                changed.change_group(34);
                assert_eq!(changed, after, "{before:?}");
            }
        }
    }
}
