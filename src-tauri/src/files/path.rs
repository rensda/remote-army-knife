//! Remote (POSIX) path helpers and turning server-supplied names into safe local names.

use unicode_normalization::UnicodeNormalization;

/// Longest local file name we produce (bytes of UTF-8; the common limit of NTFS, ext4, APFS).
const MAX_NAME_BYTES: usize = 255;

/// Ends the name of a file that is not finished.
pub const PART_SUFFIX: &str = ".rmpart";

/// `dir` + `/` + `name`, with exactly one slash between them.
pub fn join(dir: &str, name: &str) -> String {
    let dir = dir.trim_end_matches('/');
    format!("{dir}/{name}")
}

/// Parent directory; the root is its own parent.
pub fn parent(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

/// Last component (empty for the root).
pub fn file_name(path: &str) -> &str {
    let p = path.trim_end_matches('/');
    p.rsplit('/').next().unwrap_or("")
}

/// The `i`-th name for a file that will become `name`: `name.rmpart`, `name.1.rmpart`, … Of a long
/// name only the start, so that the whole is not too long.
pub fn part_name(name: &str, i: u32) -> String {
    let end = if i == 0 { PART_SUFFIX.to_string() } else { format!(".{i}{PART_SUFFIX}") };
    with_end(name, &end)
}

/// A hidden name for a temp file next to `name`, `.name` + `mark` + `.0123456789abcdef.rmpart`.
/// Nobody can know it before the file exists, so it is free.
pub fn random_part_name(name: &str, mark: &str) -> String {
    let id = getrandom::u64().expect("operating system RNG unavailable");
    // The start of the name is enough to recognise the file and never makes it too long.
    let start: String = name.chars().take(40).collect();
    format!(".{start}{mark}.{id:016x}{PART_SUFFIX}")
}

/// Whether `path` is the folder `dir` or lies in it. Both without links, `.` and `..`.
pub fn is_within(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    dir.is_empty() || path.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A name the user typed for a new remote folder or a rename: one path component.
pub fn valid_remote_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// Windows device names (any case, with or without extension): CON, PRN, AUX, NUL,
/// CONIN$, CONOUT$, COM1–9, LPT1–9 and COM/LPT with superscript ¹ ² ³. Windows before 11
/// drops spaces before the extension as well: `COM3 .txt` is the port, too.
fn is_reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let Some(port) = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")) else { return false };
    let mut chars = port.chars();
    matches!((chars.next(), chars.next()), (Some('1'..='9' | '¹' | '²' | '³'), None))
}

/// Split into stem and extension (`.ext`, without leading-dot names like `.bashrc`).
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

/// Cut `s` to at most `max` bytes at a character boundary.
fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `start` + `end`, with less of the start if the whole would be too long for a name.
fn with_end(start: &str, end: &str) -> String {
    format!("{}{end}", truncate_bytes(start, MAX_NAME_BYTES.saturating_sub(end.len())))
}

/// Whether a server may answer with the one name when asked about the other: capitals, the way accents
/// are written (macOS), and dots and spaces at the end (Windows) make no difference on some.
pub fn may_be_same_name(a: &str, b: &str) -> bool {
    let plain = |name: &str| name.trim_end_matches(['.', ' ']).to_lowercase().nfc().collect::<String>();
    plain(a) == plain(b)
}

/// Turn a name the server sent into a name that is safe to create inside a local
/// folder on any desktop OS. `None` = the entry must be skipped (it is, or contains,
/// a path).
pub fn sanitize_local_name(name: &str) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return None;
    }
    let replaced: String =
        name.chars()
            .map(|c| {
                if matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control() || is_invisible_format(c) {
                    '_'
                } else {
                    c
                }
            })
            .collect();
    // Windows silently drops trailing dots and spaces.
    let trimmed = replaced.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        return None;
    }
    let mut out = if is_reserved_device(trimmed) { format!("_{trimmed}") } else { trimmed.to_string() };
    if out.len() > MAX_NAME_BYTES {
        let (stem, ext) = split_ext(&out);
        let ext = if ext.len() < 32 { ext } else { "" };
        out = format!("{}{ext}", truncate_bytes(stem, MAX_NAME_BYTES - ext.len()));
        if is_reserved_device(&out) {
            // Only spaces are left of what followed `CON`.
            out.replace_range(..1, "_");
        }
    }
    Some(out)
}

/// Direction overrides, zero-width and other invisible format characters: a server could
/// use them to make "x.exe" look like "x.pdf" in Explorer.
fn is_invisible_format(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Name for "keep both": `a.txt` → `a (n).txt`.
pub fn keep_both_name(name: &str, n: u32) -> String {
    let (stem, ext) = split_ext(name);
    let end = format!(" ({n}){ext}");
    // What follows the last dot of a very long name need not be an extension.
    if stem.len() + end.len() > MAX_NAME_BYTES && ext.len() >= 32 {
        return with_end(name, &format!(" ({n})"));
    }
    with_end(stem, &end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_holds_itself_and_what_is_below() {
        for (path, dir, want) in [
            ("/a/b", "/a/b", true),
            ("/a/b/c", "/a/b", true),
            ("/a/b/", "/a/b", true),
            ("/a/b", "/", true),
            ("/", "/", true),
            ("/a/bc", "/a/b", false),
            ("/a", "/a/b", false),
            ("/", "/a", false),
            // Never without an end when asked for one parent after the other.
            ("C:/a", "/", true),
        ] {
            assert_eq!(is_within(path, dir), want, "{path} {dir}");
        }
    }

    #[test]
    fn join_parent_name() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/a", "b"), "/a/b");
        assert_eq!(join("/a/", "b"), "/a/b");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(parent("/"), "/");
        assert_eq!(parent("/a/b/"), "/a");
        assert_eq!(file_name("/a/b.txt"), "b.txt");
        assert_eq!(file_name("/a/b/"), "b");
        assert_eq!(file_name("/"), "");
    }

    #[test]
    fn valid_remote_name_cases() {
        for ok in ["a", "a b", "ü", ".hidden", "a..b"] {
            assert!(valid_remote_name(ok), "{ok:?}");
        }
        for bad in ["", ".", "..", "a/b", "a\0"] {
            assert!(!valid_remote_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn invisible_direction_and_format_characters_are_replaced() {
        // "a<RLO>fdp.exe" would show in Explorer as "aexe.pdf"
        assert_eq!(sanitize_local_name("a\u{202E}fdp.exe").as_deref(), Some("a_fdp.exe"));
        for c in ['\u{200B}', '\u{200E}', '\u{200F}', '\u{2066}', '\u{2069}', '\u{FEFF}', '\u{061C}'] {
            assert_eq!(sanitize_local_name(&format!("x{c}y")).as_deref(), Some("x_y"), "{:04X}", u32::from(c));
        }
        assert_eq!(sanitize_local_name("Grüße – naïve.txt").as_deref(), Some("Grüße – naïve.txt"));
    }

    #[test]
    fn sanitize_local_name_cases() {
        assert_eq!(sanitize_local_name("report.pdf").as_deref(), Some("report.pdf"));
        assert_eq!(sanitize_local_name("../evil"), None);
        assert_eq!(sanitize_local_name("a\\b"), None);
        assert_eq!(sanitize_local_name(".."), None);
        assert_eq!(sanitize_local_name("."), None);
        assert_eq!(sanitize_local_name(""), None);
        assert_eq!(sanitize_local_name("a\0b"), None);
        assert_eq!(sanitize_local_name("C:evil").as_deref(), Some("C_evil"));
        assert_eq!(sanitize_local_name("what?.txt").as_deref(), Some("what_.txt"));
        assert_eq!(sanitize_local_name("<a>|\"b\"*").as_deref(), Some("_a___b__"));
        assert_eq!(sanitize_local_name("CON").as_deref(), Some("_CON"));
        assert_eq!(sanitize_local_name("aux.txt").as_deref(), Some("_aux.txt"));
        assert_eq!(sanitize_local_name("com7.log").as_deref(), Some("_com7.log"));
        assert_eq!(sanitize_local_name("Lpt1").as_deref(), Some("_Lpt1"));
        // Windows also reserves the superscript-digit ports and the console buffers
        assert_eq!(sanitize_local_name("COM¹").as_deref(), Some("_COM¹"));
        assert_eq!(sanitize_local_name("lpt³.txt").as_deref(), Some("_lpt³.txt"));
        assert_eq!(sanitize_local_name("CONIN$").as_deref(), Some("_CONIN$"));
        assert_eq!(sanitize_local_name("conout$.log").as_deref(), Some("_conout$.log"));
        assert_eq!(sanitize_local_name("COM⁴").as_deref(), Some("COM⁴"));
        // Before Windows 11 the spaces before the extension do not count either
        assert_eq!(sanitize_local_name("COM3 .txt").as_deref(), Some("_COM3 .txt"));
        assert_eq!(sanitize_local_name("NUL .txt").as_deref(), Some("_NUL .txt"));
        assert_eq!(sanitize_local_name("con  .a.b").as_deref(), Some("_con  .a.b"));
        assert_eq!(sanitize_local_name("COM3 x.txt").as_deref(), Some("COM3 x.txt"));
        assert_eq!(sanitize_local_name("console").as_deref(), Some("console"));
        assert_eq!(sanitize_local_name("com10").as_deref(), Some("com10"));
        assert_eq!(sanitize_local_name("name. . ").as_deref(), Some("name"));
        assert_eq!(sanitize_local_name("..."), None);
        assert_eq!(sanitize_local_name(" "), None);
        assert_eq!(sanitize_local_name("a\x07b").as_deref(), Some("a_b"));
        assert_eq!(sanitize_local_name(".bashrc").as_deref(), Some(".bashrc"));
        let long = sanitize_local_name(&format!("{}.txt", "é".repeat(200))).unwrap();
        assert!(long.len() <= 255);
        assert!(long.ends_with(".txt"));
        // Cutting a long name must not make a device name of it
        let long = sanitize_local_name(&format!("NUL{}x.txt", " ".repeat(300))).unwrap();
        assert!(long.len() <= 255 && long.starts_with('_') && long.ends_with(".txt"), "{long:?}");
    }

    /// A name can have 255 bytes, and what RAK adds to it must not make it longer.
    #[test]
    fn names_made_of_long_names_are_not_too_long() {
        assert_eq!(part_name("a.txt", 0), "a.txt.rmpart");
        assert_eq!(part_name("a.txt", 12), "a.txt.12.rmpart");
        for name in ["x".repeat(255), format!("a.{}", "x".repeat(253)), format!("{}.txt", "é".repeat(125)), "€".repeat(85)] {
            for i in [0, 1, 9_999] {
                let part = part_name(&name, i);
                assert!(part.len() <= 255 && part.ends_with(PART_SUFFIX) && part.starts_with(&name[..198]), "{part}");
            }
            let both = keep_both_name(&name, 10_000);
            assert!(both.len() <= 255 && both.contains(" (10000)"), "{both}");
        }
        assert!(keep_both_name(&format!("{}.txt", "x".repeat(251)), 1).ends_with("x (1).txt"));
    }

    #[test]
    fn only_spellings_of_one_name_may_be_the_same() {
        for (a, b) in [("a", "a"), ("Proj", "pROJ"), ("\u{dc}ber", "u\u{308}ber"), ("a. .", "a")] {
            assert!(may_be_same_name(a, b) && may_be_same_name(b, a), "{a:?} {b:?}");
        }
        for (a, b) in [("proj", "other"), ("a", "a1"), ("\u{fc}", "u"), (".a", "a"), ("a b", "ab")] {
            assert!(!may_be_same_name(a, b), "{a:?} {b:?}");
        }
    }

    #[test]
    fn keep_both_name_cases() {
        assert_eq!(keep_both_name("a.txt", 1), "a (1).txt");
        assert_eq!(keep_both_name("archiv.tar.gz", 2), "archiv.tar (2).gz");
        assert_eq!(keep_both_name(".bashrc", 1), ".bashrc (1)");
        assert_eq!(keep_both_name("ordner", 3), "ordner (3)");
    }
}
