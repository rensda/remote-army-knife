//! The session tree as an XML file (plan 13): [`emit`] writes it, [`parse`] (submodule
//! `parse`) reads it strictly. The file carries structure and connection data only; passwords, keys, passphrases, credential
//! contents (only the credential's name), known hosts, favourites and options never leave
//! the vault. The serial line settings and the Hyper-V VM of a session are connection data and
//! do travel; a serial port (device) is not stored anywhere and so never appears.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Write;

use crate::text::clean_name;
use rm_vault::{Auth, FlowControl, Folder, LineEnd, Parity, Protocol, Session, Uuid, VaultData};

mod parse;
pub use parse::{
    parse, ImportDoc, ParseError, XAuth, XFolder, XSession, MAX_BYTES, MAX_DEPTH, MAX_ERRORS, MAX_FOLDERS, MAX_SESSIONS,
};

/// Escapes an attribute value: the five predefined entities, tab, CR and LF as character
/// references so that every element stays on one line. Other control characters are not
/// allowed in XML 1.0 and are dropped (the Char rule: C0 controls except tab, LF, CR, and
/// U+FFFE/U+FFFF; DEL and C1 stay), so the file is always well-formed.
fn attr(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !matches!(c, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}'))
        .collect();
    quick_xml::escape::escape(clean.as_str()).replace('\n', "&#10;").replace('\r', "&#13;").replace('\t', "&#9;")
}

/// What the export writes for a name that [`clean_name`] empties (invisible characters only,
/// saved before names were checked that way): the import takes no empty name.
const NO_NAME: &str = "(ohne Namen)";

/// A folder or session name as the export writes it: cleaned, and never empty.
fn export_name(name: &str) -> String {
    let clean = clean_name(name);
    if clean.is_empty() {
        NO_NAME.to_string()
    } else {
        clean
    }
}

/// Case-insensitive, digit-aware order of two names, as the tree sorts them (the UI uses
/// `localeCompare` with base sensitivity and numeric collation). Not a full Unicode
/// collation: letters compare by their lowercase code point.
fn natural_cmp(a: &str, b: &str) -> Ordering {
    type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;
    fn digits(it: &mut Chars<'_>) -> String {
        let mut s = String::new();
        while let Some(&ch) = it.peek().filter(|c| c.is_ascii_digit()) {
            s.push(ch);
            it.next();
        }
        s
    }
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    let (mut x, mut y) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (x.peek().copied(), y.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(c), Some(d)) if c.is_ascii_digit() && d.is_ascii_digit() => {
                let (m, n) = (digits(&mut x), digits(&mut y));
                let (m, n) = (m.trim_start_matches('0'), n.trim_start_matches('0'));
                let ord = m.len().cmp(&n.len()).then_with(|| m.cmp(n));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(c), Some(d)) => {
                // Digits sort before letters, like in the collation.
                let ord = match (c.is_ascii_digit(), d.is_ascii_digit()) {
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    _ => c.cmp(&d),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
                x.next();
                y.next();
            }
        }
    }
}

fn protocol_key(p: Protocol) -> &'static str {
    match p {
        Protocol::Ssh => "ssh",
        Protocol::Telnet => "telnet",
        Protocol::Sftp => "sftp",
        Protocol::Rdp => "rdp",
        Protocol::Vnc => "vnc",
        Protocol::Serial => "serial",
        Protocol::HyperV => "hyperv",
    }
}

fn parity_key(p: Parity) -> &'static str {
    match p {
        Parity::None => "none",
        Parity::Even => "even",
        Parity::Odd => "odd",
    }
}

fn flow_key(f: FlowControl) -> &'static str {
    match f {
        FlowControl::None => "none",
        FlowControl::RtsCts => "rtscts",
        FlowControl::XonXoff => "xonxoff",
    }
}

fn line_end_key(l: LineEnd) -> &'static str {
    match l {
        LineEnd::Cr => "cr",
        LineEnd::CrLf => "crlf",
    }
}

struct Emitter<'a> {
    data: &'a VaultData,
    out: String,
    seen: HashSet<Uuid>,
    /// A folder deeper than [`MAX_DEPTH`] was met (and not written).
    too_deep: bool,
}

impl Emitter<'_> {
    /// `depth`: 1 for a top-level folder. Recursion ends at [`MAX_DEPTH`]: a vault (written by
    /// anyone who shares it) may nest folders thousands of levels deep, which would overflow
    /// the stack and end the program.
    fn folder(&mut self, f: &Folder, depth: usize) {
        if depth > MAX_DEPTH {
            self.too_deep = true;
            return;
        }
        if !self.seen.insert(f.id) {
            return; // a parent loop in a damaged vault
        }
        let pad = "  ".repeat(depth);
        let _ = write!(self.out, "{pad}<folder id=\"{}\" name=\"{}\"", f.id, attr(&export_name(&f.name)));
        if let Some(icon) = f.icon.as_deref().filter(|s| !s.is_empty()) {
            let _ = write!(self.out, " icon=\"{}\"", attr(icon));
        }
        if let Some(color) = f.color.as_deref().filter(|s| !s.is_empty()) {
            let _ = write!(self.out, " color=\"{}\"", attr(color));
        }
        let mut folders: Vec<&Folder> = self.data.folders.iter().filter(|c| c.parent == Some(f.id)).collect();
        let mut sessions: Vec<&Session> = self.data.sessions.iter().filter(|s| s.folder == Some(f.id)).collect();
        if folders.is_empty() && sessions.is_empty() {
            self.out.push_str("/>\n");
            return;
        }
        self.out.push_str(">\n");
        self.children(&mut folders, &mut sessions, depth + 1);
        let _ = writeln!(self.out, "{pad}</folder>");
    }

    fn children(&mut self, folders: &mut [&Folder], sessions: &mut [&Session], depth: usize) {
        folders.sort_by(|a, b| natural_cmp(&a.name, &b.name).then(a.id.cmp(&b.id)));
        sessions.sort_by(|a, b| natural_cmp(&a.name, &b.name).then(a.id.cmp(&b.id)));
        for f in folders.iter() {
            self.folder(f, depth);
        }
        for s in sessions.iter() {
            self.session(s, depth);
        }
    }

    fn session(&mut self, s: &Session, depth: usize) {
        let pad = "  ".repeat(depth);
        let _ = write!(
            self.out,
            "{pad}<session id=\"{}\" name=\"{}\" protocol=\"{}\"",
            s.id,
            attr(&export_name(&s.name)),
            protocol_key(s.protocol)
        );
        // A serial session has no host and no port; the device is picked on connect. Only
        // importable values are written: no hidden characters, and no port 0 (the import
        // takes the protocol's default for a missing port).
        if s.protocol != Protocol::Serial {
            let _ = write!(self.out, " host=\"{}\"", attr(&clean_name(&s.host)));
            if s.port != 0 {
                let _ = write!(self.out, " port=\"{}\"", s.port);
            }
        }
        if let Some(user) = s.username.as_deref().map(clean_name).filter(|u| !u.is_empty()) {
            let _ = write!(self.out, " user=\"{}\"", attr(&user));
        }
        if let Some(l) = s.options.serial.as_ref().filter(|_| s.protocol == Protocol::Serial) {
            let _ = write!(
                self.out,
                " baud=\"{}\" data_bits=\"{}\" parity=\"{}\" stop_bits=\"{}\" flow=\"{}\" line_end=\"{}\" local_echo=\"{}\"",
                l.baud,
                l.data_bits,
                parity_key(l.parity),
                l.stop_bits,
                flow_key(l.flow),
                line_end_key(l.line_end),
                l.local_echo
            );
        }
        if let Some(vm) = s.options.hyperv_vm.as_deref().filter(|v| !v.is_empty() && s.protocol == Protocol::HyperV) {
            let _ = write!(self.out, " hyperv_vm=\"{}\"", attr(vm));
        }
        // Only the credential's name.
        let auth = match &s.auth {
            Auth::Credential { id } => match self.data.credential(*id) {
                Some(c) => {
                    let _ = write!(self.out, " credential=\"{}\"", attr(&c.name));
                    None
                }
                // A dangling link: neither attribute, so a re-import keeps the login as it is.
                None => None,
            },
            Auth::None => Some("none"),
            Auth::Password { .. } => Some("password"),
            Auth::Key { .. } => Some("key"),
            Auth::Agent => Some("agent"),
        };
        if let Some(a) = auth {
            let _ = write!(self.out, " auth=\"{a}\"");
        }
        if !s.notes.is_empty() {
            let _ = write!(self.out, " notes=\"{}\"", attr(&s.notes));
        }
        self.out.push_str("/>\n");
    }
}

/// Folders nested deeper than the import takes ([`MAX_DEPTH`]); the export writes no file.
#[derive(Debug, PartialEq, Eq)]
pub struct TooDeep;

/// The whole tree as XML, or, with `root`, the folder `root` with everything below it.
/// Folders come before sessions, both sorted like the tree (case-insensitive, numbers by
/// value). A folder or session whose parent folder does not exist counts as top level.
/// Folders nested deeper than [`MAX_DEPTH`] (counted from `root`) are [`TooDeep`].
pub fn emit(data: &VaultData, root: Option<Uuid>) -> Result<String, TooDeep> {
    let mut e = Emitter { data, out: String::new(), seen: HashSet::new(), too_deep: false };
    e.out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rak-sessions version=\"1\">\n");
    let exists = |id: Uuid| data.folders.iter().any(|f| f.id == id);
    match root {
        Some(r) => {
            if let Some(f) = data.folders.iter().find(|f| f.id == r) {
                e.folder(f, 1);
            }
        }
        None => {
            let mut folders: Vec<&Folder> = data.folders.iter().filter(|f| f.parent.is_none_or(|p| !exists(p))).collect();
            // Folders caught in a parent cycle are not below any top-level folder; the tree
            // shows them at the top level, so the export does as well (each is written once).
            let mut reached: HashSet<Uuid> = folders.iter().map(|f| f.id).collect();
            let mut todo: Vec<Uuid> = reached.iter().copied().collect();
            while let Some(p) = todo.pop() {
                for c in data.folders.iter().filter(|c| c.parent == Some(p)) {
                    if reached.insert(c.id) {
                        todo.push(c.id);
                    }
                }
            }
            folders.extend(data.folders.iter().filter(|f| !reached.contains(&f.id)));
            let mut sessions: Vec<&Session> = data.sessions.iter().filter(|s| s.folder.is_none_or(|p| !exists(p))).collect();
            e.children(&mut folders, &mut sessions, 1);
        }
    }
    if e.too_deep {
        return Err(TooDeep);
    }
    e.out.push_str("</rak-sessions>\n");
    Ok(e.out)
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use crate::commands::{sessions_export_to, AppState};
    use crate::service::VaultService;
    use rm_vault::{Credential, KdfParams, KnownHost, Secret, SessionOptions, TrustKind};

    fn id(n: u32) -> Uuid {
        Uuid::parse_str(&format!("00000000-0000-0000-0000-{n:012x}")).unwrap()
    }

    fn folder(n: u32, parent: Option<u32>, name: &str, icon: Option<&str>, color: Option<&str>) -> Folder {
        Folder {
            id: id(n),
            parent: parent.map(id),
            name: name.into(),
            modified_ms: 1,
            modified_by: None,
            icon: icon.map(Into::into),
            color: color.map(Into::into),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn session(
        n: u32,
        folder: Option<u32>,
        name: &str,
        protocol: Protocol,
        host: &str,
        port: u16,
        user: Option<&str>,
        auth: Auth,
    ) -> Session {
        Session {
            id: id(n),
            folder: folder.map(id),
            name: name.into(),
            protocol,
            host: host.into(),
            port,
            username: user.map(Into::into),
            auth,
            favorite: true,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 1,
            modified_by: None,
        }
    }

    fn secret(s: &str) -> Secret {
        Secret::new(s.into())
    }

    /// The vault of the golden file.
    fn sample() -> VaultData {
        let mut d = VaultData::default();
        d.folders = vec![
            folder(0xf1, None, "Kunden", Some("customer"), Some("blue")),
            folder(0xf2, Some(0xf1), "Site 10", Some("datacenter"), None),
            folder(0xf3, Some(0xf1), "Site 2", None, None),
            folder(0xf4, None, "alpha", Some("future-icon"), None),
        ];
        d.credentials = vec![Credential {
            id: id(0xc1),
            name: "Admin <Prod>".into(),
            username: "cred-user".into(),
            password: secret("cred-secret-pw"),
            notes: String::new(),
            modified_ms: 1,
            modified_by: None,
        }];
        let mut web =
            session(1, Some(0xf1), "Web & Co", Protocol::Ssh, "web.example", 22, Some("admin"), Auth::Credential { id: id(0xc1) });
        web.notes = "Zeile 1\nZeile \"2\" 'x'".into();
        d.sessions = vec![
            web,
            session(2, None, "app", Protocol::Rdp, "app.example", 3389, None, Auth::Password { password: secret("app-secret-pw") }),
            session(
                3,
                Some(0xf2),
                "Router",
                Protocol::Telnet,
                "10.0.0.1",
                23,
                Some("root"),
                Auth::Key { private_key: secret("PRIVATE-KEY-BODY"), passphrase: Some(secret("key-passphrase")) },
            ),
            session(4, Some(0xf3), "agent", Protocol::Sftp, "a.example", 22, None, Auth::Agent),
            session(6, None, "VNC 10", Protocol::Vnc, "v.example", 5900, None, Auth::None),
            session(5, None, "VNC 9", Protocol::Vnc, "v.example", 5900, None, Auth::None),
        ];
        d.known_hosts = vec![KnownHost {
            id: id(0xe1),
            host: "web.example".into(),
            port: 22,
            kind: TrustKind::SshHostKey,
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:fingerprintfingerprint".into(),
            added_ms: 1,
            modified_by: None,
        }];
        d
    }

    #[test]
    fn xml_export_import_keeps_serial_and_hyperv() {
        use rm_vault::{FlowControl, LineEnd, Parity, SerialLine};
        let line = SerialLine {
            baud: 115_200,
            data_bits: 7,
            parity: Parity::Odd,
            stop_bits: 2,
            flow: FlowControl::XonXoff,
            line_end: LineEnd::CrLf,
            local_echo: true,
        };
        let mut console = session(1, None, "Konsole", Protocol::Serial, "", 0, None, Auth::None);
        console.options.serial = Some(line.clone());
        let mut vm = session(2, None, "VM", Protocol::HyperV, "hv.example", 2179, None, Auth::None);
        vm.options.hyperv_vm = Some("Win11 <Test>".into());
        let mut d = VaultData::default();
        d.sessions = vec![console, vm];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("protocol=\"serial\"") && xml.contains("protocol=\"hyperv\""), "{xml}");
        assert!(xml.contains("hyperv_vm=\"Win11 &lt;Test&gt;\""), "{xml}");
        let serial_line = xml.lines().find(|l| l.contains("protocol=\"serial\"")).unwrap();
        assert!(!serial_line.contains("host=") && !serial_line.contains("port="), "no device or port: {serial_line}");
        let doc = parse(xml.as_bytes()).unwrap();
        let sessions = &doc.folders[0].sessions;
        assert_eq!(
            (sessions[0].protocol, sessions[0].serial.as_ref(), sessions[0].hyperv_vm.as_deref()),
            (Protocol::Serial, Some(&line), None)
        );
        assert_eq!(
            (sessions[1].protocol, sessions[1].serial.as_ref(), sessions[1].hyperv_vm.as_deref()),
            (Protocol::HyperV, None, Some("Win11 <Test>"))
        );
        // a serial session without attributes gets the defaults; wrong attributes are errors
        let bare = "<rak-sessions version=\"1\"><session name=\"s\" protocol=\"serial\"/></rak-sessions>";
        assert_eq!(parse(bare.as_bytes()).unwrap().folders[0].sessions[0].serial, Some(SerialLine::default()));
        for bad in [
            "<session name=\"s\" protocol=\"serial\" baud=\"fast\"/>",
            "<session name=\"s\" protocol=\"serial\" host=\"h\" port=\"1\"/>",
            "<session name=\"s\" protocol=\"ssh\" host=\"h\" baud=\"9600\"/>",
            "<session name=\"s\" protocol=\"ssh\" host=\"h\" hyperv_vm=\"vm\"/>",
        ] {
            let xml = format!("<rak-sessions version=\"1\">{bad}</rak-sessions>");
            assert!(parse(xml.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn export_never_contains_secret_values() {
        let xml = emit(&sample(), None).unwrap();
        for secret in [
            "app-secret-pw",
            "PRIVATE-KEY-BODY",
            "key-passphrase",
            "cred-secret-pw",
            "cred-user",
            "fingerprintfingerprint",
            "SHA256",
            "ssh-ed25519",
            "favorite",
        ] {
            assert!(!xml.contains(secret), "{secret} leaked");
        }
        assert!(xml.contains("credential=\"Admin &lt;Prod&gt;\""));
    }

    #[test]
    fn export_matches_golden_file() {
        let golden = include_str!("../tests/fixtures/sessions-export.xml").replace("\r\n", "\n");
        assert_eq!(emit(&sample(), None).unwrap(), golden);
    }

    #[test]
    fn folder_export_contains_only_that_subtree() {
        let xml = emit(&sample(), Some(id(0xf2))).unwrap();
        assert_eq!(
            xml,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rak-sessions version=\"1\">\n  \
             <folder id=\"00000000-0000-0000-0000-0000000000f2\" name=\"Site 10\" icon=\"datacenter\">\n    \
             <session id=\"00000000-0000-0000-0000-000000000003\" name=\"Router\" protocol=\"telnet\" host=\"10.0.0.1\" port=\"23\" user=\"root\" auth=\"key\"/>\n  \
             </folder>\n</rak-sessions>\n"
        );
        let parent = emit(&sample(), Some(id(0xf1))).unwrap();
        assert!(parent.contains("Kunden") && parent.contains("Site 2") && parent.contains("Web &amp; Co"));
        assert!(!parent.contains("alpha") && !parent.contains("VNC") && !parent.contains("\"app\""));
    }

    #[test]
    fn notes_with_newlines_and_quotes_escape() {
        let mut d = VaultData::default();
        let mut s = session(1, None, "a\"b", Protocol::Ssh, "h", 22, None, Auth::None);
        s.notes = "l1\r\nl2\ttab <&> 'q' \"d\"\u{1}".into();
        d.sessions = vec![s];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("notes=\"l1&#13;&#10;l2&#9;tab &lt;&amp;&gt; &apos;q&apos; &quot;d&quot;\""), "{xml}");
        assert!(xml.contains("name=\"a&quot;b\""));
        assert_eq!(xml.lines().count(), 4, "one element per line");
        assert!(!xml.contains('\u{1}'));
    }

    #[test]
    fn dangling_credential_writes_neither_attribute() {
        let mut d = VaultData::default();
        d.sessions = vec![session(1, None, "x", Protocol::Ssh, "h", 22, None, Auth::Credential { id: id(0xdead) })];
        let xml = emit(&d, None).unwrap();
        assert!(!xml.contains("auth=") && !xml.contains("credential="), "{xml}");
    }

    #[test]
    fn xml_char_rule_is_followed() {
        let mut d = VaultData::default();
        let mut s = session(1, None, "n", Protocol::Ssh, "h", 22, None, Auth::None);
        s.notes = "a\u{1}b\u{7f}c\u{85}d\u{fffe}e\u{ffff}f".into();
        d.sessions = vec![s];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("notes=\"ab\u{7f}c\u{85}def\""), "{xml:?}");
    }

    #[test]
    fn unknown_icon_key_is_written_unchanged() {
        let mut d = VaultData::default();
        d.folders = vec![folder(1, None, "x", Some("zukunft-2030"), Some("neon"))];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("icon=\"zukunft-2030\" color=\"neon\"/>"), "{xml}");
    }

    /// `n` folders, each inside the one before (ids 1..=n).
    fn chain(n: u32) -> VaultData {
        let mut d = VaultData::default();
        d.folders = (1..=n).map(|i| folder(i, (i > 1).then(|| i - 1), &format!("L{i}"), None, None)).collect();
        d
    }

    #[test]
    fn export_stops_at_the_depth_the_import_takes() {
        let max = u32::try_from(MAX_DEPTH).unwrap();
        let xml = emit(&chain(max), None).unwrap();
        let doc = parse(xml.as_bytes()).unwrap();
        let mut levels = 0;
        let mut cur = doc.folders.get(1);
        while let Some(f) = cur {
            levels += 1;
            cur = f.children.first();
        }
        assert_eq!(levels, MAX_DEPTH, "the import reads every level back");
        assert_eq!(emit(&chain(max + 1), None), Err(TooDeep));
        // A folder export counts from its folder.
        assert!(emit(&chain(max + 1), Some(id(2))).is_ok());
        assert_eq!(emit(&chain(max + 1), Some(id(1))), Err(TooDeep));
    }

    /// Anyone who can write a shared vault can nest folders thousands of levels deep; the
    /// export must neither overflow the stack (which ends the program) nor write the tree.
    #[test]
    fn export_of_a_very_deep_tree_does_not_overflow_the_stack() {
        let d = chain(5_000);
        let r = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || emit(&d, None)).unwrap().join().unwrap();
        assert_eq!(r, Err(TooDeep));
    }

    #[test]
    fn export_of_a_too_deep_tree_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        let mut svc = state.svc();
        svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let mut parent = None;
        let mut second = None;
        for i in 0..=MAX_DEPTH {
            let f = svc.folder_save(None, parent.clone(), format!("L{i}"), None, None).unwrap();
            if i == 1 {
                second = Some(f.clone());
            }
            parent = Some(f);
        }
        assert_eq!(svc.sessions_export_xml(None).unwrap_err().code, "import.too_deep");
        assert!(svc.sessions_export_xml(second.as_deref()).is_ok());
    }

    #[test]
    fn export_refuses_unpicked_path() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let dest = dir.path().join("sitzungen.xml");
        assert_eq!(sessions_export_to(&state, None, &dest).unwrap_err().code, "input.path_not_chosen");
        assert!(!dest.exists());
        // A path picked for another purpose does not count.
        state.remember_pick("audit-export", dest.clone());
        assert_eq!(sessions_export_to(&state, None, &dest).unwrap_err().code, "input.path_not_chosen");
        state.remember_pick("sessions-export", dest.clone());
        assert_eq!(sessions_export_to(&state, Some("not-an-id"), &dest).unwrap_err().code, "input.invalid");
        sessions_export_to(&state, None, &dest).unwrap();
        let xml = std::fs::read_to_string(&dest).unwrap();
        assert!(xml.starts_with("<?xml") && xml.contains("<rak-sessions version=\"1\">"));
    }

    /// One line per folder and session, as the file can describe them.
    fn describe_vault(d: &VaultData) -> Vec<String> {
        let mut out: Vec<String> =
            d.folders.iter().map(|f| format!("F {} in={:?} {:?} {:?} {:?}", f.id, f.parent, f.name, f.icon, f.color)).collect();
        for s in &d.sessions {
            let login = match &s.auth {
                Auth::Credential { id } => d.credential(*id).map_or("-".to_string(), |c| format!("credential={}", c.name)),
                Auth::None => "auth=none".into(),
                Auth::Agent => "auth=agent".into(),
                Auth::Password { .. } => "auth=password".into(),
                Auth::Key { .. } => "auth=key".into(),
            };
            out.push(format!(
                "S {} in={:?} {:?} {} {:?} {} {:?} {login} {:?}",
                s.id,
                s.folder,
                s.name,
                protocol_key(s.protocol),
                s.host,
                s.port,
                s.username,
                s.notes
            ));
        }
        out.sort();
        out
    }

    fn describe_doc(doc: &ImportDoc) -> Vec<String> {
        fn walk(f: &XFolder, parent: Option<Uuid>, out: &mut Vec<String>) {
            for s in &f.sessions {
                let login = match (&s.credential, s.auth) {
                    (Some(c), None) => format!("credential={c}"),
                    (None, Some(a)) => format!("auth={}", format!("{a:?}").to_lowercase()),
                    (None, None) => "-".into(),
                    (Some(_), Some(_)) => unreachable!("rejected by the parser"),
                };
                out.push(format!(
                    "S {} in={parent:?} {:?} {} {:?} {} {:?} {login} {:?}",
                    s.id.unwrap(),
                    s.name,
                    protocol_key(s.protocol),
                    s.host,
                    s.port.unwrap(),
                    s.user,
                    s.notes
                ));
            }
            for c in &f.children {
                out.push(format!("F {} in={parent:?} {:?} {:?} {:?}", c.id.unwrap(), c.name, c.icon, c.color));
                walk(c, c.id, out);
            }
        }
        let mut out = Vec::new();
        let (root, top) = doc.folders.split_first().unwrap();
        assert_eq!((root.name.as_str(), root.id, root.children.len()), ("", None, 0));
        walk(root, None, &mut out);
        for f in top {
            out.push(format!("F {} in=None {:?} {:?} {:?}", f.id.unwrap(), f.name, f.icon, f.color));
            walk(f, f.id, &mut out);
        }
        out.sort();
        out
    }

    #[test]
    fn parses_the_exported_golden_file_round_trip() {
        let golden = include_bytes!("../tests/fixtures/sessions-export.xml");
        assert_eq!(describe_doc(&parse(golden).unwrap()), describe_vault(&sample()));
        // plus what the golden file lacks: a dangling credential link, control characters,
        // CR LF / tab in notes, DEL and C1 characters
        let mut d = sample();
        let mut odd = session(7, Some(0xf3), "odd", Protocol::Ssh, "o.example", 2222, None, Auth::Credential { id: id(0xdead) });
        odd.notes = "l1\r\nl2\ttab <&> 'q' \"d\" \u{7f}\u{9f}".into();
        d.sessions.push(odd);
        let xml = emit(&d, None).unwrap();
        assert_eq!(describe_doc(&parse(xml.as_bytes()).unwrap()), describe_vault(&d));
        // a folder export reads back as that subtree
        let sub = parse(emit(&sample(), Some(id(0xf1))).unwrap().as_bytes()).unwrap();
        assert_eq!((sub.folders.len(), sub.folders[1].id, sub.folders[1].children.len()), (2, Some(id(0xf1)), 2));
    }

    #[test]
    fn full_export_keeps_folders_caught_in_a_parent_cycle() {
        let mut d = VaultData::default();
        d.folders = vec![folder(0xa, Some(0xb), "Zyklus A", None, None), folder(0xb, Some(0xa), "Zyklus B", None, None)];
        d.sessions = vec![session(1, Some(0xa), "in-a", Protocol::Ssh, "h.example", 22, None, Auth::None)];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("Zyklus A") && xml.contains("Zyklus B") && xml.contains("in-a"), "{xml}");
        let doc = parse(xml.as_bytes()).unwrap();
        fn count(f: &XFolder) -> usize {
            f.sessions.len() + f.children.iter().map(count).sum::<usize>()
        }
        assert_eq!(doc.folders.iter().map(count).sum::<usize>(), 1);
        // a subtree export stays as it was
        assert!(!emit(&sample(), Some(id(0xf2))).unwrap().contains("Kunden"));
    }

    #[test]
    fn export_cleans_names_and_omits_port_zero() {
        let mut d = VaultData::default();
        d.folders = vec![folder(0xf, None, "Ord\u{200B}ner", None, None)];
        d.sessions =
            vec![session(1, Some(0xf), "web\u{202E}01", Protocol::Ssh, " h\u{200B}ost.example ", 0, Some("ad\u{AD}min"), Auth::None)];
        let xml = emit(&d, None).unwrap();
        assert!(xml.contains("name=\"web01\"") && xml.contains("host=\"host.example\"") && xml.contains("user=\"admin\""), "{xml}");
        assert!(xml.contains("name=\"Ordner\""), "{xml}");
        assert!(!xml.contains('\u{202E}') && !xml.contains('\u{200B}') && !xml.contains("port"), "{xml:?}");
        // export -> import is a no-op: the import takes it without complaint, and once it is
        // in a vault, that vault exports a file which changes nothing.
        let dir = tempfile::tempdir().unwrap();
        let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let p =
            svc.sessions_import_preview(std::path::Path::new("i.xml"), xml.as_bytes(), crate::dto::ImportMode::Merge, None).unwrap();
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        let asked = svc.sessions_import_confirmation(&p.token, xml.as_bytes()).unwrap();
        svc.sessions_import_apply(&p.token, xml.as_bytes(), &asked).unwrap();
        let again = svc.sessions_export_xml(None).unwrap();
        let p = svc
            .sessions_import_preview(std::path::Path::new("i.xml"), again.as_bytes(), crate::dto::ImportMode::Merge, None)
            .unwrap();
        assert!(p.errors.is_empty() && (p.created, p.changed, p.unchanged) == (0, 0, 2), "{p:?}");
    }

    #[test]
    fn an_import_that_changes_nothing_writes_nothing() {
        let mut d = VaultData::default();
        d.folders = vec![folder(0xf, None, "Ordner", None, None)];
        d.sessions = vec![session(1, Some(0xf), "web01", Protocol::Ssh, "h.example", 22, None, Auth::None)];
        let xml = emit(&d, None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v.rmvault");
        let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        svc.vault_create(&vault, "master").unwrap();
        let import = |svc: &mut VaultService| {
            let p = svc
                .sessions_import_preview(std::path::Path::new("i.xml"), xml.as_bytes(), crate::dto::ImportMode::Merge, None)
                .unwrap();
            let asked = svc.sessions_import_confirmation(&p.token, xml.as_bytes()).unwrap();
            svc.sessions_import_apply(&p.token, xml.as_bytes(), &asked).unwrap()
        };
        assert_eq!(import(&mut svc).created, 2);
        let before = std::fs::read(&vault).unwrap();
        let again = import(&mut svc);
        assert_eq!((again.created, again.changed, again.deleted), (0, 0, 0));
        assert_eq!(std::fs::read(&vault).unwrap(), before, "no write, no `Imported` entry");
    }

    #[test]
    fn a_name_that_cleans_to_nothing_exports_as_a_placeholder() {
        // Saved before names were checked with `clean_name`: invisible characters only.
        let mut d = VaultData::default();
        d.folders = vec![folder(0xf, None, "\u{200B}", None, None)];
        d.sessions = vec![
            session(1, Some(0xf), "\u{200B}\u{202E}", Protocol::Ssh, "h.example", 22, None, Auth::None),
            // a noncharacter, which the XML cannot hold at all
            session(2, Some(0xf), "\u{FFFF}", Protocol::Ssh, "h.example", 22, None, Auth::None),
        ];
        let xml = emit(&d, None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let p =
            svc.sessions_import_preview(std::path::Path::new("i.xml"), xml.as_bytes(), crate::dto::ImportMode::Merge, None).unwrap();
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        assert_eq!(p.created, 3, "{p:?}");
        assert_eq!(xml.matches("name=\"(ohne Namen)\"").count(), 3, "{xml}");
    }

    #[test]
    fn natural_order_is_case_insensitive_and_numeric() {
        let mut v = vec!["b", "Site 10", "site 2", "A", "a1", "a01x", "10", "9"];
        v.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(v, ["9", "10", "A", "a1", "a01x", "b", "site 2", "Site 10"]);
    }
}
