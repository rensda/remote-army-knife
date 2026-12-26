//! Recording of SSH and Telnet sessions as readable text (design 5.3). The UI sends the
//! lines as they stood on the screen; this module decides the file (path, name), writes a
//! header and footer, and masks stored secrets in every line but the first before it reaches the
//! disk.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rm_vault::plain_file::{self, Link};
use serde::Deserialize;
use zeroize::Zeroizing;

/// Local wall-clock time, for file names and the header (no time-zone crate needed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl LocalTime {
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    pub fn time(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }
}

/// What the UI knows about the tab, for the header and the file name only (`window` is from the
/// core). The folder is never taken from here.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogTarget {
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_name: Option<String>,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    /// Label of the tab's window: closing it ends the recording ([`TerminalLogs::stop_window`]).
    #[serde(skip)]
    pub window: String,
}

/// A line from the UI.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum LogLine {
    Whole(String),
    /// A line cut out of a longer text: what stands around it there is only looked at, for a
    /// secret that goes over the cut ([`mask`]).
    Cut {
        before: String,
        text: String,
        after: String,
    },
}

impl<T: Into<String>> From<T> for LogLine {
    fn from(text: T) -> Self {
        LogLine::Whole(text.into())
    }
}

/// `<host>_<YYYY-MM-DD_hh-mm-ss>.txt`, with the host made safe for a file name.
pub fn log_file_name(host: &str, at: LocalTime) -> String {
    let host = crate::files::path::sanitize_local_name(host.trim()).unwrap_or_else(|| "host".to_string());
    format!("{host}_{}_{:02}-{:02}-{:02}.txt", at.date(), at.hour, at.minute, at.second)
}

/// The first line of a recording. The lines after it are not all RAK's text, and the folder may be
/// one whose files a shell runs (`~/.bashrc.d`): the shell stops here, before it has run anything.
/// Text after `(..)` is a syntax error in every shell; `RAK (..)` is none in zsh, which goes on.
fn first_line(version: &str) -> String {
    format!("(RAK – Remote Army Knife {version}) – session recording")
}

/// `dir/name`, or `name-2`, `name-3` … before the extension if taken.
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = name.rsplit_once('.').map(|(s, e)| (s, format!(".{e}"))).unwrap_or((name, String::new()));
    (2u32..).map(|n| dir.join(format!("{stem}-{n}{ext}"))).find(|p| !p.exists()).expect("one of 2^32 numbered names is unused")
}

/// `text` with every occurrence of a stored secret replaced by `********`, also one that begins
/// in `before` or ends in `after`, the text around it on the screen. Overlapping ones become one.
pub fn mask(before: &str, text: &str, after: &str, secrets: &[Zeroizing<String>]) -> String {
    let all = [before, text, after].concat();
    let mut found = Vec::new();
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        // `match_indices` would leave out one that begins inside another. As bytes: a match in
        // UTF-8 always begins and ends between two characters.
        let starts = (0..all.len()).filter(|&i| all.as_bytes()[i..].starts_with(s.as_bytes()));
        found.extend(starts.map(|i| (i, i + s.len())));
    }
    found.sort_unstable();
    let mut out = String::new();
    // Everything up to here is written or masked.
    let mut at = before.len();
    let end = at + text.len();
    for (start, stop) in found {
        if stop <= at || start >= end {
            continue;
        }
        if start > at {
            out.push_str(&all[at..start]);
        }
        // Else it overlaps the one before, or begins before the text.
        if start >= at || out.is_empty() {
            out.push_str("********");
        }
        at = stop;
    }
    if at < end {
        out.push_str(&all[at..end]);
    }
    out
}

/// A new file `name` in `dir` (created if needed), or under the next free name ([`unique_path`]).
fn create_file(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    crate::platform::create_private_dir_all(dir)?;
    let path = unique_path(dir, name);
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    // The folder may be one that others can enter: the recording is for this user only.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let file = o.open(&path)?;
    #[cfg(target_os = "macos")]
    crate::platform::clear_access_list(&file);
    Ok((file, path))
}

struct Recorder {
    file: BufWriter<File>,
    path: PathBuf,
    secrets: Vec<Zeroizing<String>>,
    /// The stored session, to pick up a password changed during the recording.
    session_id: Option<String>,
    window: String,
}

impl Recorder {
    fn line(&mut self, text: &str) -> io::Result<()> {
        self.cut("", text, "")
    }

    fn cut(&mut self, before: &str, text: &str, after: &str) -> io::Result<()> {
        let masked = mask(before, text, after, &self.secrets);
        self.file.write_all(masked.as_bytes())?;
        self.file.write_all(b"\r\n")
    }

    fn finish(mut self, reason: &str, at: LocalTime) {
        let _ = self.line("");
        let _ = self.line(&format!("Ended: {} {} ({reason})", at.date(), at.time()));
        let _ = self.file.flush();
    }
}

/// The running recordings, by tab id.
#[derive(Default)]
pub struct TerminalLogs {
    inner: Mutex<HashMap<String, Recorder>>,
}

impl TerminalLogs {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Recorder>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Open a new file in `dir` (created if needed) and write the header. A recording
    /// already running for the tab is ended first. Returns the file path.
    pub fn start(
        &self,
        tab: &str,
        target: &LogTarget,
        dir: &Path,
        secrets: Vec<Zeroizing<String>>,
        at: LocalTime,
        version: &str,
    ) -> io::Result<PathBuf> {
        self.stop(tab, "recording restarted", at);
        let (file, path) = create_file(dir, &log_file_name(&target.host, at))?;
        let mut r = Recorder {
            file: BufWriter::new(file),
            path: path.clone(),
            secrets: Vec::new(),
            session_id: target.session_id.clone(),
            window: target.window.clone(),
        };
        // Not masked: it is the same in every recording, and a password equal to a part of it
        // would take the brackets away.
        r.line(&first_line(version))?;
        r.secrets = secrets;
        if let Some(name) = &target.session_name {
            r.line(&format!("Session: {name}"))?;
        }
        if target.protocol == "serial" {
            // the port stands where the host does, and there is no network port
            r.line(&format!("Host: {} (Seriell)", target.host))?;
        } else {
            r.line(&format!("Host: {}:{} ({})", target.host, target.port, target.protocol.to_uppercase()))?;
        }
        if let Some(user) = target.user.as_deref().filter(|u| !u.is_empty()) {
            r.line(&format!("User: {user}"))?;
        }
        r.line(&format!("Started: {} {}", at.date(), at.time()))?;
        r.line("")?;
        r.file.flush()?;
        self.lock().insert(tab.to_string(), r);
        Ok(path)
    }

    /// Go on with the recording `from` of `tab` in the folder `dir`, with what it holds so far.
    /// Nothing happens if the tab records something else by now, or nothing. On an error it
    /// goes on where it is. The folder may be on a slow drive: what is there so far is copied
    /// without the lock, which other recordings and a vault lock ([`Self::note_all`]) need.
    pub fn move_to(&self, tab: &str, from: &Path, dir: &Path) -> io::Result<()> {
        // Others may write in the folder: what lies there may no longer be the recording.
        let open = |from: &Path| plain_file::open(from, Link::Refuse)?.ok_or_else(|| io::Error::other("not a plain file"));
        self.move_with(tab, from, dir, open)
    }

    /// [`Self::move_to`], with `open` to open what is there so far.
    fn move_with(&self, tab: &str, from: &Path, dir: &Path, open: impl FnOnce(&Path) -> io::Result<File>) -> io::Result<()> {
        if !self.records_to(tab, from) || from.parent() == Some(dir) {
            return Ok(());
        }
        let name = from.file_name().unwrap_or_default().to_string_lossy();
        let (mut file, path) = create_file(dir, &name)?;
        let moved = open(from).and_then(|mut old| {
            io::copy(&mut old, &mut file)?;
            let mut map = self.lock();
            // Over meanwhile: it stays where it is, complete.
            let Some(r) = map.get_mut(tab).filter(|r| r.path == from) else { return Ok(false) };
            r.file.flush()?;
            // What was written since.
            io::copy(&mut old, &mut file)?;
            r.file = BufWriter::new(file);
            r.path = path.clone();
            Ok(true)
        });
        let _ = fs::remove_file(if matches!(moved, Ok(true)) { from } else { &path });
        moved.map(|_| ())
    }

    /// Append lines. No recording for the tab: nothing happens. A write error ends the
    /// recording (the file keeps what was written) and is returned.
    pub fn write(&self, tab: &str, lines: &[LogLine]) -> io::Result<()> {
        let mut map = self.lock();
        let Some(r) = map.get_mut(tab) else { return Ok(()) };
        let written = lines.iter().try_for_each(|l| match l {
            LogLine::Whole(text) => r.line(text),
            LogLine::Cut { before, text, after } => r.cut(before, text, after),
        });
        let result = written.and_then(|()| r.file.flush());
        if result.is_err() {
            map.remove(tab);
        }
        result
    }

    /// A marker line in every running recording, e.g. "[vault locked 16:40:12]".
    pub fn note_all(&self, text: &str) {
        for r in self.lock().values_mut() {
            let _ = r.line(text);
            let _ = r.file.flush();
        }
    }

    pub fn stop(&self, tab: &str, reason: &str, at: LocalTime) {
        if let Some(r) = self.lock().remove(tab) {
            r.finish(reason, at);
        }
    }

    /// End the recordings of the window `label`, which is gone (its tabs do not say so).
    pub fn stop_window(&self, label: &str, reason: &str, at: LocalTime) {
        for (_, r) in self.lock().extract_if(|_, r| r.window == label) {
            r.finish(reason, at);
        }
    }

    pub fn stop_all(&self, reason: &str, at: LocalTime) {
        for (_, r) in self.lock().drain() {
            r.finish(reason, at);
        }
    }

    /// The stored session a recording belongs to.
    pub fn session_of(&self, tab: &str) -> Option<String> {
        self.lock().get(tab).and_then(|r| r.session_id.clone())
    }

    /// Also mask these (e.g. a password saved or changed during the recording). Secrets
    /// already known stay: an old password must not appear either.
    pub fn add_secrets(&self, tab: &str, secrets: Vec<Zeroizing<String>>) {
        if let Some(r) = self.lock().get_mut(tab) {
            for s in secrets {
                if !s.is_empty() && !r.secrets.iter().any(|k| k.as_str() == s.as_str()) {
                    r.secrets.push(s);
                }
            }
        }
    }

    pub fn is_recording(&self, tab: &str) -> bool {
        self.lock().contains_key(tab)
    }

    /// Whether the recording that `tab` runs now is the file `path`.
    pub fn records_to(&self, tab: &str, path: &Path) -> bool {
        self.lock().get(tab).is_some_and(|r| r.path == path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zeroize::Zeroizing;

    const AT: LocalTime = LocalTime { year: 2026, month: 11, day: 29, hour: 16, minute: 40, second: 12 };

    fn target() -> LogTarget {
        LogTarget {
            session_id: None,
            session_name: Some("web01".into()),
            protocol: "ssh".into(),
            host: "web01.example".into(),
            port: 22,
            user: Some("admin".into()),
            window: "main".into(),
        }
    }

    #[test]
    fn file_name_uses_host_and_time_and_avoids_collisions() {
        assert_eq!(log_file_name("web01.example", AT), "web01.example_2026-11-29_16-40-12.txt");
        let dir = tempfile::tempdir().unwrap();
        let first = unique_path(dir.path(), &log_file_name("h", AT));
        fs::write(&first, b"x").unwrap();
        let second = unique_path(dir.path(), &log_file_name("h", AT));
        assert_eq!(second.file_name().unwrap(), "h_2026-11-29_16-40-12-2.txt");
        fs::write(&second, b"x").unwrap();
        assert_eq!(unique_path(dir.path(), &log_file_name("h", AT)).file_name().unwrap(), "h_2026-11-29_16-40-12-3.txt");
    }

    #[test]
    fn host_is_sanitized_for_file_names() {
        let n = log_file_name("a/b:c<d>", AT);
        assert!(!n.contains(['/', '\\', ':', '<', '>']), "{n}");
        assert!(n.ends_with("_2026-11-29_16-40-12.txt"));
        assert!(log_file_name("", AT).starts_with("host_"));
    }

    #[test]
    fn header_and_footer_are_written_with_crlf() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let path = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        logs.write("t1", &["$ uptime".into(), " 16:40 up 3 days".into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("(RAK – Remote Army Knife 1.1.0) – session recording\r\n"), "{text}");
        assert!(text.contains("Session: web01\r\n"));
        assert!(text.contains("Host: web01.example:22 (SSH)\r\n"));
        assert!(text.contains("User: admin\r\n"));
        assert!(text.contains("Started: 2026-11-29 16:40:12\r\n"));
        assert!(text.contains("$ uptime\r\n 16:40 up 3 days\r\n"));
        assert!(text.contains("Ended: 2026-11-29 16:40:12 (disconnected)\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'), "only CRLF line ends");
        assert!(!logs.is_recording("t1"));
    }

    #[test]
    fn serial_header_names_the_port_and_has_no_network_port() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let t = LogTarget { protocol: "serial".into(), host: "/dev/cu.usbserial-1".into(), port: 0, user: None, ..target() };
        let path = logs.start("t1", &t, dir.path(), Vec::new(), AT, "1.6.0").unwrap();
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("Host: /dev/cu.usbserial-1 (Seriell)\r\n"), "{text}");
        assert!(!text.contains(":0"), "{text}");
        assert!(!path.file_name().unwrap().to_string_lossy().contains('/'));
    }

    #[test]
    fn stored_secret_is_masked_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let secret = "Kanarienvogel-Log!";
        let path = logs.start("t1", &target(), dir.path(), vec![Zeroizing::new(secret.into())], AT, "1.1.0").unwrap();
        logs.write("t1", &[format!("Password: {secret}").into(), format!("{secret}{secret}").into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        let bytes = fs::read(&path).unwrap();
        let utf16: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!bytes.windows(utf16.len()).any(|w| w == utf16.as_slice()));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("Password: ********\r\n"));
        assert!(text.contains("****************\r\n"));
    }

    /// Name, lines and password of a session are not RAK's, and all files of a folder like
    /// `~/.bashrc.d` are run at the next login.
    #[cfg(unix)]
    #[test]
    fn a_shell_runs_nothing_of_a_recording() {
        use std::process::{Command, Stdio};
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let run = "echo ran > \"$MARKER\" #";
        let t = LogTarget { session_name: Some(format!("x; {run}")), ..target() };
        // Masked in the first line, this would leave no brackets there.
        let secret = first_line("1.1.0").split(" – session").next().unwrap().to_string();
        assert!(secret.ends_with(')'), "{secret}");
        let logs = TerminalLogs::default();
        let path = logs.start("t1", &t, dir.path(), vec![Zeroizing::new(secret)], AT, "1.1.0").unwrap();
        logs.write("t1", &["".into(), run.into(), format!("; {run}").as_str().into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(&path).unwrap();
        let (first, rest) = text.split_once("\r\n").unwrap();
        assert_eq!(first, first_line("1.1.0"));
        let without = dir.path().join("without.txt");
        fs::write(&without, rest).unwrap();

        // As a script, and read in by a shell that goes on afterwards. False: no such shell here.
        let runs = |shell: &str, file: &Path, args: &[&str]| {
            let _ = fs::remove_file(&marker);
            let mut c = Command::new(shell);
            c.args(args).arg(file).env("MARKER", &marker).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            c.status().is_ok() && marker.exists()
        };
        let mut shells = 0;
        for shell in ["sh", "bash", "dash", "zsh"] {
            for args in [&[][..], &["-c", ". \"$0\""]] {
                // Only then the test tells something.
                shells += usize::from(runs(shell, &without, args));
                assert!(!runs(shell, &path, args), "{shell} {args:?}");
            }
        }
        assert!(shells >= 2, "at least sh, both ways");
    }

    fn masked(before: &str, text: &str, after: &str, secrets: &[&str]) -> String {
        mask(before, text, after, &secrets.iter().map(|s| Zeroizing::new(s.to_string())).collect::<Vec<_>>())
    }

    #[test]
    fn mask_ignores_empty_secrets() {
        assert_eq!(masked("", "abc", "", &[""]), "abc");
    }

    #[test]
    fn a_secret_that_goes_over_a_cut_is_masked_and_the_rest_is_kept() {
        let s = &["Grün€Vogel"][..];
        assert_eq!(masked("ü -pGrün", "€Vogel ü", "", s), "******** ü");
        assert_eq!(masked("", "ü -pGrün", "€Vogel ü", s), "ü -p********");
        assert_eq!(masked("Grü", "n€Vog", "el", s), "********");
        // In full on both sides, and next to the cuts.
        assert_eq!(masked("Grün€Vogel", "a", "Grün€Vogel", s), "a");
        assert_eq!(masked("Grün€", "VogelGrün€VogelGrün", "€Vogel", s), "************************");
        // Not the secret: only a part of it is there.
        assert_eq!(masked("Grün€", "Vogler", "", s), "Vogler");
    }

    #[test]
    fn nothing_is_left_of_secrets_that_overlap() {
        // An old and a new password, one a part of the other, or the end of one the start of another.
        for order in [["Winter26", "Winter26!x"], ["Winter26!x", "Winter26"]] {
            assert_eq!(masked("", "a Winter26!x b Winter26 c", "", &order), "a ******** b ******** c");
        }
        assert_eq!(masked("", "a geheimnis-x b", "", &["geheimnis", "nis-x"]), "a ******** b");
        assert_eq!(masked("", "abcabcabc", "", &["abcabc"]), "********");
        assert_eq!(masked("geheim", "nis-x b", "", &["geheimnis", "nis-x"]), "******** b");
    }

    #[test]
    fn a_cut_line_is_written_without_what_stands_around_it() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let path = logs.start("t1", &target(), dir.path(), vec![Zeroizing::new("GEHEIM-PASS".into())], AT, "1.1.0").unwrap();
        // As the UI sends them.
        let json = r#"["$ mysql", {"before": "$ mysql -pGEH", "text": "EIM-PASS db", "after": "next"}]"#;
        logs.write("t1", &serde_json::from_str::<Vec<LogLine>>(json).unwrap()).unwrap();
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("\r\n\r\n$ mysql\r\n******** db\r\n\r\nEnded:"), "{text}");
    }

    #[test]
    fn write_without_start_is_ignored() {
        let logs = TerminalLogs::default();
        assert!(logs.write("nope", &["x".into()]).is_ok());
        logs.stop("nope", "disconnected", AT);
    }

    #[test]
    fn lock_adds_a_note_and_keeps_recording() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let path = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        logs.note_all(&format!("[vault locked {}]", AT.time()));
        assert!(logs.is_recording("t1"));
        logs.write("t1", &["after".into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("[vault locked 16:40:12]\r\nafter\r\n"), "{text}");
    }

    #[test]
    fn stop_all_on_exit_writes_footer() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let a = logs.start("a", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        let b = logs.start("b", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        assert_ne!(a, b);
        logs.stop_all("program exit", AT);
        for p in [a, b] {
            assert!(fs::read_to_string(p).unwrap().contains("(program exit)"));
        }
        assert!(!logs.is_recording("a"));
    }

    #[test]
    fn a_closed_window_ends_its_recordings_and_no_others() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let start = |tab: &str, window: &str| {
            let t = LogTarget { window: window.into(), ..target() };
            logs.start(tab, &t, dir.path(), Vec::new(), AT, "1.1.0").unwrap()
        };
        let (a, _b) = (start("a", "tab-1"), start("b", "main"));
        logs.write("a", &["last line".into()]).unwrap();
        logs.stop_window("tab-1", "tab closed", AT);
        assert!(!logs.is_recording("a") && logs.is_recording("b"));
        let text = fs::read_to_string(a).unwrap();
        assert!(text.ends_with("last line\r\n\r\nEnded: 2026-11-29 16:40:12 (tab closed)\r\n"), "{text}");
    }

    #[test]
    fn starting_again_ends_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let first = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        let _second = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        assert!(fs::read_to_string(first).unwrap().contains("Ended:"));
    }

    /// Also in an existing folder that others can enter, e.g. one the user picked.
    #[cfg(unix)]
    #[test]
    fn a_recording_is_readable_for_its_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        let logs = TerminalLogs::default();
        let p = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// A folder can hand its access list to new files, whatever their mode says.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_recording_takes_no_access_list_from_its_folder() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let rule = "everyone allow read,file_inherit";
        assert!(Command::new("/bin/chmod").args(["+a", rule]).arg(dir.path()).status().unwrap().success());
        let listed = |p: &Path| String::from_utf8(Command::new("/bin/ls").arg("-le").arg(p).output().unwrap().stdout).unwrap();
        let plain = dir.path().join("plain.txt");
        fs::write(&plain, b"x").unwrap();
        assert!(listed(&plain).contains("inherited allow read"), "{}", listed(&plain));
        let logs = TerminalLogs::default();
        let p = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        assert!(!listed(&p).contains("allow"), "{}", listed(&p));
    }

    #[test]
    fn a_recording_goes_on_in_another_folder() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let logs = TerminalLogs::default();
        let from = logs.start("t1", &target(), &a, vec![Zeroizing::new("geheim".into())], AT, "1.1.0").unwrap();
        logs.write("t1", &["before".into()]).unwrap();
        // Never over a file that is there already.
        fs::create_dir(&b).unwrap();
        let taken = b.join(from.file_name().unwrap());
        fs::write(&taken, b"other").unwrap();
        logs.move_to("t1", &from, &b).unwrap();
        assert!(!from.exists() && !logs.records_to("t1", &from));
        logs.write("t1", &["after geheim".into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        assert_eq!(fs::read(&taken).unwrap(), b"other");
        let to = b.join("web01.example_2026-11-29_16-40-12-2.txt");
        let text = fs::read_to_string(&to).unwrap();
        assert!(text.starts_with("(RAK – Remote Army Knife 1.1.0)"), "{text}");
        assert!(text.contains("before\r\nafter ********\r\n\r\nEnded:"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&to).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn nothing_written_while_a_recording_moves_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let logs = TerminalLogs::default();
        let mut path = logs.start("t1", &target(), &a, Vec::new(), AT, "1.1.0").unwrap();
        std::thread::scope(|s| {
            s.spawn(|| (0..2000).for_each(|n| logs.write("t1", &[format!("line {n}.").into()]).unwrap()));
            for to in [&b, &a].into_iter().cycle().take(10) {
                logs.move_to("t1", &path, to).unwrap();
                path = to.join(path.file_name().unwrap());
                assert!(logs.records_to("t1", &path));
            }
        });
        logs.stop("t1", "disconnected", AT);
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("line ")).collect();
        assert_eq!(lines, (0..2000).map(|n| format!("line {n}.")).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(&a).unwrap().count() + fs::read_dir(&b).unwrap().count(), 1);
    }

    /// The new folder may be on a slow network drive.
    #[cfg(unix)]
    #[test]
    fn nothing_waits_for_a_recording_that_moves() {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("to");
        let logs = TerminalLogs::default();
        let from = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        // Reading the file so far takes until the test writes to it.
        fs::remove_file(&from).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(&from).status().unwrap().success());
        std::thread::scope(|s| {
            let moving = s.spawn(|| logs.move_with("t1", &from, &to, |from| File::open(from)));
            while !fs::read_dir(&to).is_ok_and(|mut d| d.next().is_some()) {
                std::thread::yield_now();
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let logs = &logs;
            s.spawn(move || {
                logs.note_all("[vault locked]");
                tx.send(()).unwrap();
            });
            let noted = rx.recv_timeout(std::time::Duration::from_secs(20));
            fs::write(&from, b"so far").unwrap();
            moving.join().unwrap().unwrap();
            assert!(noted.is_ok(), "locking the vault waited for the move");
        });
        assert!(!logs.records_to("t1", &from));
    }

    /// Somebody else can write in the folder of the recording.
    #[cfg(unix)]
    #[test]
    fn a_pipe_or_link_in_place_of_a_recording_is_not_moved() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to, private) = (dir.path().join("from"), dir.path().join("to"), dir.path().join("private"));
        fs::write(&private, "private").unwrap();
        let logs = std::sync::Arc::new(TerminalLogs::default());
        for by in ["pipe", "link"] {
            let path = logs.start("t1", &target(), &from, Vec::new(), AT, "1.1.0").unwrap();
            fs::remove_file(&path).unwrap();
            match by {
                "pipe" => crate::service::test_support::pipe(&path),
                _ => std::os::unix::fs::symlink(&private, &path).unwrap(),
            }
            let (l, p, t) = (logs.clone(), path.clone(), to.clone());
            assert!(crate::service::test_support::at_once(move || l.move_to("t1", &p, &t)).is_err(), "{by}");
            assert!(logs.records_to("t1", &path), "{by}");
            assert_eq!(fs::read_dir(&to).unwrap().count(), 0, "{by}");
        }
    }

    #[test]
    fn a_recording_that_cannot_move_goes_on_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let p = logs.start("t1", &target(), dir.path(), Vec::new(), AT, "1.1.0").unwrap();
        let file = dir.path().join("no-folder");
        fs::write(&file, b"x").unwrap();
        assert!(logs.move_to("t1", &p, &file).is_err());
        // The tab records something else by now, the recording is over, or it is there already.
        for (tab, from, to) in [("t1", dir.path().join("old.txt"), "b"), ("t2", p.clone(), "b"), ("t1", p.clone(), ".")] {
            logs.move_to(tab, &from, &dir.path().join(to)).unwrap();
        }
        assert!(logs.records_to("t1", &p) && !dir.path().join("b").exists());
        logs.write("t1", &["after".into()]).unwrap();
        logs.stop("t1", "disconnected", AT);
        assert!(fs::read_to_string(&p).unwrap().contains("after\r\n\r\nEnded:"));
        assert!(!logs.records_to("t1", &p));
    }

    #[test]
    fn missing_folder_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let logs = TerminalLogs::default();
        let p = logs.start("t1", &target(), &dir.path().join("a").join("b"), Vec::new(), AT, "1.1.0").unwrap();
        assert!(p.is_file());
    }
}
