//! Parsing `LC_ALL=C ls -lan` output (SCP mode has no structured directory listing).

use super::fs::{Entry, EntryKind};

/// `drwxr-xr-x` (first 10 characters; markers after them are ignored) → mode bits.
pub fn mode_from_ls(s: &str) -> Option<u32> {
    let b: Vec<char> = s.chars().take(10).collect();
    if b.len() != 10 {
        return None;
    }
    let kind = match b[0] {
        '-' => 0o100000,
        'd' => 0o040000,
        'l' => 0o120000,
        'c' => 0o020000,
        'b' => 0o060000,
        'p' => 0o010000,
        's' => 0o140000,
        _ => return None,
    };
    let mut mode = kind;
    // (read bit, write bit, exec bit, special bit, special lowercase, special uppercase)
    let triplets = [(0o400, 0o200, 0o100, 0o4000, 's', 'S'), (0o40, 0o20, 0o10, 0o2000, 's', 'S'), (0o4, 0o2, 0o1, 0o1000, 't', 'T')];
    for (i, (r, w, x, special, lower, upper)) in triplets.into_iter().enumerate() {
        let (cr, cw, cx) = (b[1 + i * 3], b[2 + i * 3], b[3 + i * 3]);
        match cr {
            'r' => mode |= r,
            '-' => {}
            _ => return None,
        }
        match cw {
            'w' => mode |= w,
            '-' => {}
            _ => return None,
        }
        match cx {
            'x' => mode |= x,
            '-' => {}
            c if c == lower => mode |= x | special,
            c if c == upper => mode |= special,
            _ => return None,
        }
    }
    Some(mode)
}

/// Whitespace-separated tokens with the byte offset where each one ends.
fn tokens(line: &str) -> Vec<(&str, usize)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in line.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = start.take() {
                out.push((&line[s..i], i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push((&line[s..], line.len()));
    }
    out
}

/// One line of `LC_ALL=C ls -lan`: mode, links, uid, gid, size (or `major, minor`),
/// three date fields, name. `None` for the `total` line, `.`, `..` and anything unparsable.
pub fn parse_ls_line(line: &str) -> Option<Entry> {
    let t = tokens(line);
    let mode = mode_from_ls(t.first()?.0)?;
    let kind = EntryKind::from_mode(mode);
    // device files show "major, minor" instead of a size
    let (size, date_at) = if t.get(4)?.0.ends_with(',') { (0, 6) } else { (t.get(4)?.0.parse().ok()?, 5) };
    let after_date = t.get(date_at + 2)?.1;
    // exactly one separator space before the name; further spaces belong to it
    let mut name = line.get(after_date + 1..)?.to_string();
    if kind == EntryKind::Symlink {
        if let Some(i) = name.find(" -> ") {
            name.truncate(i);
        }
    }
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let size = if kind == EntryKind::File || kind == EntryKind::Dir || kind == EntryKind::Symlink { size } else { 0 };
    // With an ACL the group's bits are the most that it allows anybody, not what this group may do.
    let gid = if t[0].0.ends_with('+') { None } else { t[3].0.parse().ok() };
    let uid = t[2].0.parse().ok();
    Some(Entry { name, kind, size, modified: None, mode: Some(mode), link_target_kind: None, uid, gid })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::fs::EntryKind;

    #[test]
    fn parse_ls_lines() {
        let e = parse_ls_line("-rw-r--r-- 1 1000 1000 1234 Nov 28 12:00 my file.txt").unwrap();
        assert_eq!((e.name.as_str(), e.kind, e.size, e.mode), ("my file.txt", EntryKind::File, 1234, Some(0o100644)));
        assert_eq!(e.modified, None);
        let own = parse_ls_line("-rw-r----- 1 1000 33 0 Nov 28 12:00 f").unwrap();
        assert_eq!((own.uid, own.gid), (Some(1000), Some(33)));
        let d = parse_ls_line("drwxr-xr-x 2 0 0 4096 Jan  1  2025 sub").unwrap();
        assert_eq!((d.name.as_str(), d.kind), ("sub", EntryKind::Dir));
        let l = parse_ls_line("lrwxrwxrwx 1 0 0 5 Nov 28 12:00 link -> a.txt").unwrap();
        assert_eq!((l.name.as_str(), l.kind), ("link", EntryKind::Symlink));
        let c = parse_ls_line("crw-rw-rw- 1 0 0 1, 3 Nov 28 12:00 null").unwrap();
        assert_eq!((c.name.as_str(), c.kind, c.size), ("null", EntryKind::Other, 0));
        let acl = parse_ls_line("-rw-r--r--+ 1 0 0 7 Nov 28 12:00 acl.txt").unwrap();
        assert_eq!((acl.name.as_str(), acl.size), ("acl.txt", 7));
        assert_eq!((acl.uid, acl.gid), (Some(0), None), "the mode does not say what the group may do");
        let selinux = parse_ls_line("-rw-r--r--. 1 0 0 7 Nov 28 12:00 f").unwrap();
        assert_eq!((selinux.uid, selinux.gid), (Some(0), Some(0)));
        let spaces = parse_ls_line("-rw-r--r-- 1 0 0 7 Nov 28 12:00   lead").unwrap();
        assert_eq!(spaces.name, "  lead");
        assert!(parse_ls_line("total 8").is_none());
        assert!(parse_ls_line("drwxr-xr-x 2 0 0 4096 Nov 28 12:00 .").is_none());
        assert!(parse_ls_line("drwxr-xr-x 2 0 0 4096 Nov 28 12:00 ..").is_none());
        assert!(parse_ls_line("").is_none());
        assert!(parse_ls_line("garbage line").is_none());
    }

    #[test]
    fn mode_from_ls_cases() {
        assert_eq!(mode_from_ls("drwxr-xr-x"), Some(0o40755));
        assert_eq!(mode_from_ls("-rwsr-xr-x"), Some(0o104755));
        assert_eq!(mode_from_ls("-rwSr--r--"), Some(0o104644));
        assert_eq!(mode_from_ls("drwxrwxrwt"), Some(0o41777));
        assert_eq!(mode_from_ls("drwxrwxrwT"), Some(0o41776));
        assert_eq!(mode_from_ls("-rwxr-sr-x"), Some(0o102755));
        assert_eq!(mode_from_ls("lrwxrwxrwx"), Some(0o120777));
        assert_eq!(mode_from_ls("xyz"), None);
    }
}
