//! Strict reader for the session list (spec 10.3, 10.7). The file may come from a colleague
//! or a text editor, so it is untrusted input: no DTD, no entities beyond the five predefined
//! ones, hard limits, and every unknown element or attribute is an error with its line, so a
//! typo (`prot="ssh"`) never goes unnoticed.

use std::collections::{HashMap, HashSet};

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use rm_vault::{FlowControl, LineEnd, Parity, Protocol, SerialLine, Uuid};

use crate::text::clean_name;

/// Largest file accepted.
pub const MAX_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_SESSIONS: usize = 20_000;
pub const MAX_FOLDERS: usize = 5_000;
/// Folder nesting: a top-level folder has depth 1.
pub const MAX_DEPTH: usize = 32;
/// Open elements of any kind: the root, [`MAX_DEPTH`] folders and a session with an end
/// tag. One more start tag (e.g. nested unknown elements) stops the reader with `too_deep`,
/// so a file of `<x><x><x>…` cannot grow the stack.
const MAX_NESTING: usize = MAX_DEPTH + 2;
/// Errors collected before the reader stops.
pub const MAX_ERRORS: usize = 50;

/// One problem in the file. `line` is 1-based (file-level problems such as the size report
/// line 1); `message_key` is an i18n key under `import.error.*`; `detail` names the element,
/// attribute or value (shortened), never in a translated form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: u32,
    pub message_key: String,
    pub detail: String,
}

/// `auth` attribute: the kind of login only, never a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XAuth {
    None,
    Agent,
    Password,
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XFolder {
    pub id: Option<Uuid>,
    pub name: String,
    /// Only syntax-checked here; whether an unknown key is allowed is the import's decision.
    pub icon: Option<String>,
    pub color: Option<String>,
    pub line: u32,
    pub children: Vec<XFolder>,
    pub sessions: Vec<XSession>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XSession {
    pub id: Option<Uuid>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    /// Absent = the protocol's default (applied by the import).
    pub port: Option<u16>,
    pub user: Option<String>,
    /// Name of a central credential entry. Never together with `auth`; neither = keep the
    /// login of an existing session unchanged.
    pub credential: Option<String>,
    pub auth: Option<XAuth>,
    pub notes: String,
    /// Serial: the line settings (the defaults for what the file leaves out); `None` for
    /// every other protocol.
    pub serial: Option<SerialLine>,
    /// Hyper-V: the VM.
    pub hyperv_vm: Option<String>,
    pub line: u32,
}

/// The file as a tree. `folders[0]` is always the synthetic root (`name == ""`, no id, no
/// children, the line of `<rak-sessions>`) holding the top-level sessions; the top-level
/// folders follow in file order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportDoc {
    pub folders: Vec<XFolder>,
}

/// XML 1.0 `Char`.
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// The character an entity or character reference stands for (`body` without `&` and `;`):
/// only the five predefined entities and numeric references to an XML `Char`.
fn resolve_ref(body: &str) -> Option<char> {
    let c = match body {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => {
            let num = body.strip_prefix('#')?;
            let (digits, radix) = match num.strip_prefix('x') {
                Some(hex) => (hex, 16),
                None => (num, 10),
            };
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return None;
            }
            char::from_u32(u32::from_str_radix(digits, radix).ok()?)?
        }
    };
    is_xml_char(c).then_some(c)
}

/// Longest reference body looked at (`#x` with leading zeros is still well under this).
const MAX_REF: usize = 32;

/// Where the `;` of a reference ends its body (`rest` starts after the `&`). Looks at no
/// more than [`MAX_REF`] bytes, so a file full of `&` stays linear.
fn ref_end(rest: &str) -> Option<usize> {
    rest.bytes().take(MAX_REF + 1).position(|b| b == b';')
}

/// Error detail for an `&` without a `;` close behind it.
fn unterminated_ref(rest: &str) -> String {
    let head: String = rest.chars().take(MAX_REF).take_while(|c| !c.is_whitespace()).collect();
    format!("&{head}")
}

/// Shortened text for an error detail.
fn short(s: &str) -> String {
    const MAX: usize = 60;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(MAX).collect();
        t.push('…');
        t
    }
}

/// An attribute value as XML defines it: references resolved, literal tab, CR and LF
/// (CR LF as one) turned into a space (attribute-value normalization). `Err` names the
/// problem as an `import.error.*` key and detail.
fn decode_value(raw: &str) -> Result<String, (&'static str, String)> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '&' => {
                let end = ref_end(rest).ok_or_else(|| ("entity", unterminated_ref(rest)))?;
                let body = &rest[..end];
                out.push(resolve_ref(body).ok_or(("entity", format!("&{body};")))?);
                rest = &rest[end + 1..];
            }
            '<' => return Err(("syntax", "<".into())),
            '\r' => {
                rest = rest.strip_prefix('\n').unwrap_or(rest);
                out.push(' ');
            }
            '\n' | '\t' => out.push(' '),
            c if !is_xml_char(c) => return Err(("syntax", format!("U+{:04X}", u32::from(c)))),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Icon and colour keys: what a key of this or a later version can look like.
fn valid_key(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn protocol_from(s: &str) -> Option<Protocol> {
    Some(match s {
        "ssh" => Protocol::Ssh,
        "telnet" => Protocol::Telnet,
        "sftp" => Protocol::Sftp,
        "rdp" => Protocol::Rdp,
        "vnc" => Protocol::Vnc,
        "serial" => Protocol::Serial,
        "hyperv" => Protocol::HyperV,
        _ => return None,
    })
}

fn auth_from(s: &str) -> Option<XAuth> {
    Some(match s {
        "none" => XAuth::None,
        "agent" => XAuth::Agent,
        "password" => XAuth::Password,
        "key" => XAuth::Key,
        _ => return None,
    })
}

const ROOT: &str = "rak-sessions";
const ROOT_ATTRS: &[&str] = &["version"];
const FOLDER_ATTRS: &[&str] = &["id", "name", "icon", "color"];
const SESSION_ATTRS: &[&str] = &[
    "id",
    "name",
    "protocol",
    "host",
    "port",
    "user",
    "credential",
    "auth",
    "notes",
    "baud",
    "data_bits",
    "parity",
    "stop_bits",
    "flow",
    "line_end",
    "local_echo",
    "hyperv_vm",
];
/// The attributes that only a serial session may have.
const SERIAL_ATTRS: &[&str] = &["baud", "data_bits", "parity", "stop_bits", "flow", "line_end", "local_echo"];

/// The error list is full or the file cannot be read any further.
struct Stop;

enum Frame {
    /// Boxed: keeps every frame small (unknown nesting is bounded too, see `MAX_NESTING`).
    Folder(Box<XFolder>),
    /// A `<session>` written with an end tag: nothing may be inside.
    Session,
    /// Inside an unknown element (already reported): its content is skipped.
    Unknown,
}

struct Parser<'s> {
    src: &'s str,
    /// Byte offsets of every `\n`, for line numbers.
    newlines: Vec<usize>,
    errors: Vec<ParseError>,
    stack: Vec<Frame>,
    sessions: usize,
    folders: usize,
    ids: HashSet<Uuid>,
    done: Option<XFolder>,
}

impl<'s> Parser<'s> {
    fn new(src: &'s str) -> Self {
        let newlines = src.bytes().enumerate().filter(|&(_, b)| b == b'\n').map(|(i, _)| i).collect();
        Parser { src, newlines, errors: Vec::new(), stack: Vec::new(), sessions: 0, folders: 0, ids: HashSet::new(), done: None }
    }

    fn line_at(&self, offset: usize) -> u32 {
        u32::try_from(self.newlines.partition_point(|&p| p < offset) + 1).unwrap_or(u32::MAX)
    }

    /// Line of a slice borrowed from the source (element and attribute names are), else of
    /// `fallback`.
    fn line_of(&self, s: &str, fallback: usize) -> u32 {
        let off = (s.as_ptr() as usize).wrapping_sub(self.src.as_ptr() as usize);
        self.line_at(if off <= self.src.len() { off } else { fallback })
    }

    fn err(&mut self, line: u32, key: &str, detail: impl Into<String>) -> Result<(), Stop> {
        self.errors.push(ParseError { line, message_key: format!("import.error.{key}"), detail: detail.into() });
        if self.errors.len() >= MAX_ERRORS {
            Err(Stop)
        } else {
            Ok(())
        }
    }

    /// An error after which the file is not read any further.
    fn fatal(&mut self, line: u32, key: &str, detail: impl Into<String>) -> Stop {
        let _ = self.err(line, key, detail);
        Stop
    }

    /// Checks that need no XML parsing: no DOCTYPE anywhere, every `&` a permitted reference,
    /// every character an XML `Char`.
    fn prescan(&mut self) -> Result<(), Stop> {
        let bytes = self.src.as_bytes();
        // Deliberately the raw bytes, comments included: a `<!DOCTYPE` written inside a
        // comment is refused as well. Harmless there, but simpler and safer than deciding
        // where a comment really ends before the XML parser has run.
        let needle = b"<!doctype";
        if let Some(i) = bytes.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)) {
            return Err(self.fatal(self.line_at(i), "doctype", "<!DOCTYPE"));
        }
        let src = self.src;
        // End of the comment the scan is in: `&` is plain text there (`<!-- Web & Co -->`).
        let mut comment_end = 0;
        for (i, c) in src.char_indices() {
            if i >= comment_end && c == '<' && src[i..].starts_with("<!--") {
                comment_end = src[i + 4..].find("-->").map_or(src.len(), |e| i + 4 + e + 3);
            }
            if c == '&' && i >= comment_end {
                let rest = &src[i + 1..];
                match ref_end(rest) {
                    Some(e) if resolve_ref(&rest[..e]).is_some() => {}
                    Some(e) => self.err(self.line_at(i), "entity", format!("&{};", &rest[..e]))?,
                    None => self.err(self.line_at(i), "entity", unterminated_ref(rest))?,
                }
            } else if !is_xml_char(c) {
                self.err(self.line_at(i), "syntax", format!("U+{:04X}", u32::from(c)))?;
            }
        }
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(Stop)
        }
    }

    /// The attributes of `e` that `allowed` lists, decoded, with their lines. Unknown,
    /// duplicate and malformed attributes are reported.
    fn attributes(
        &mut self,
        e: &BytesStart<'_>,
        allowed: &[&'static str],
        line: u32,
        pos: usize,
    ) -> Result<HashMap<&'static str, (String, u32)>, Stop> {
        let mut out = HashMap::new();
        for a in e.attributes().with_checks(false) {
            let a = match a {
                Ok(a) => a,
                Err(err) => {
                    self.err(line, "syntax", short(&err.to_string()))?;
                    break;
                }
            };
            let key = a.key.0;
            let at = self.line_of(key, pos);
            let Some(&name) = allowed.iter().find(|&&n| n == key) else {
                self.err(at, "unknown_attribute", short(key))?;
                continue;
            };
            if out.contains_key(name) {
                self.err(at, "duplicate_attribute", name)?;
                continue;
            }
            match decode_value(&a.value) {
                Ok(v) => {
                    out.insert(name, (v, at));
                }
                Err((k, d)) => self.err(at, k, d)?,
            }
        }
        Ok(out)
    }

    fn required(&mut self, attrs: &HashMap<&'static str, (String, u32)>, name: &str, line: u32) -> Result<(), Stop> {
        if attrs.contains_key(name) {
            Ok(())
        } else {
            self.err(line, "missing_attribute", name)
        }
    }

    /// `name` cleaned like the editor does; empty afterwards is an error.
    fn name_value(&mut self, attrs: &HashMap<&'static str, (String, u32)>, key: &str) -> Result<String, Stop> {
        match attrs.get(key) {
            Some((v, at)) => {
                let clean = clean_name(v);
                if clean.is_empty() {
                    self.err(*at, "bad_value", key)?;
                }
                Ok(clean)
            }
            None => Ok(String::new()),
        }
    }

    fn id_value(&mut self, attrs: &HashMap<&'static str, (String, u32)>) -> Result<Option<Uuid>, Stop> {
        let Some((v, at)) = attrs.get("id") else { return Ok(None) };
        match Uuid::parse_str(v) {
            Ok(id) if self.ids.insert(id) => Ok(Some(id)),
            Ok(id) => {
                self.err(*at, "duplicate_id", id.to_string())?;
                Ok(None)
            }
            Err(_) => {
                self.err(*at, "bad_value", format!("id=\"{}\"", short(v)))?;
                Ok(None)
            }
        }
    }

    fn key_value(&mut self, attrs: &HashMap<&'static str, (String, u32)>, key: &str) -> Result<Option<String>, Stop> {
        match attrs.get(key) {
            Some((v, _)) if v.is_empty() => Ok(None),
            Some((v, _)) if valid_key(v) => Ok(Some(v.clone())),
            Some((v, at)) => {
                self.err(*at, "bad_value", format!("{key}=\"{}\"", short(v)))?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    fn root(&mut self, e: &BytesStart<'_>, line: u32, pos: usize) -> Result<XFolder, Stop> {
        let attrs = self.attributes(e, ROOT_ATTRS, line, pos)?;
        match attrs.get("version") {
            Some((v, _)) if v == "1" => {}
            Some((v, at)) => self.err(*at, "bad_value", format!("version=\"{}\"", short(v)))?,
            None => self.err(line, "missing_attribute", "version")?,
        }
        Ok(XFolder { line, ..XFolder::default() })
    }

    fn folder(&mut self, e: &BytesStart<'_>, line: u32, pos: usize) -> Result<XFolder, Stop> {
        let attrs = self.attributes(e, FOLDER_ATTRS, line, pos)?;
        self.required(&attrs, "name", line)?;
        Ok(XFolder {
            id: self.id_value(&attrs)?,
            name: self.name_value(&attrs, "name")?,
            icon: self.key_value(&attrs, "icon")?,
            color: self.key_value(&attrs, "color")?,
            line,
            children: Vec::new(),
            sessions: Vec::new(),
        })
    }

    fn session(&mut self, e: &BytesStart<'_>, line: u32, pos: usize) -> Result<XSession, Stop> {
        let attrs = self.attributes(e, SESSION_ATTRS, line, pos)?;
        let is_serial = attrs.get("protocol").is_some_and(|(v, _)| v == "serial");
        for key in ["name", "protocol"] {
            self.required(&attrs, key, line)?;
        }
        if !is_serial {
            self.required(&attrs, "host", line)?;
        }
        let id = self.id_value(&attrs)?;
        let name = self.name_value(&attrs, "name")?;
        let host = self.name_value(&attrs, "host")?;
        let protocol = match attrs.get("protocol") {
            Some((v, at)) => match protocol_from(v) {
                Some(p) => p,
                None => {
                    self.err(*at, "bad_value", format!("protocol=\"{}\"", short(v)))?;
                    Protocol::Ssh
                }
            },
            None => Protocol::Ssh,
        };
        let port = match attrs.get("port") {
            Some((v, at)) => match v.parse::<u16>() {
                Ok(p) if p != 0 && v.bytes().all(|b| b.is_ascii_digit()) => Some(p),
                _ => {
                    self.err(*at, "bad_value", format!("port=\"{}\"", short(v)))?;
                    None
                }
            },
            None => None,
        };
        let user = attrs.get("user").map(|(v, _)| clean_name(v)).filter(|u| !u.is_empty());
        let credential = match attrs.get("credential") {
            Some((v, at)) if v.trim().is_empty() => {
                self.err(*at, "bad_value", "credential")?;
                None
            }
            Some((v, _)) => Some(v.clone()),
            None => None,
        };
        let auth = match attrs.get("auth") {
            Some((v, at)) => match auth_from(v) {
                Some(a) => Some(a),
                None => {
                    self.err(*at, "bad_value", format!("auth=\"{}\"", short(v)))?;
                    None
                }
            },
            None => None,
        };
        if attrs.contains_key("credential") && attrs.contains_key("auth") {
            self.err(line, "credential_and_auth", short(&name))?;
        }
        let notes = attrs.get("notes").map(|(v, _)| v.clone()).unwrap_or_default();
        let serial = self.serial_value(&attrs, protocol)?;
        let hyperv_vm = match attrs.get("hyperv_vm") {
            Some((_, at)) if protocol != Protocol::HyperV => {
                self.err(*at, "bad_value", "hyperv_vm")?;
                None
            }
            Some((v, at)) => {
                let vm = clean_name(v);
                if vm.is_empty() {
                    self.err(*at, "bad_value", "hyperv_vm")?;
                }
                Some(vm).filter(|v| !v.is_empty())
            }
            None => None,
        };
        Ok(XSession { id, name, protocol, host, port, user, credential, auth, notes, serial, hyperv_vm, line })
    }

    /// The line settings of a serial session: the defaults, with every attribute the file
    /// gives. The attributes (and `host`/`port`, which a serial session does not have) on
    /// any other protocol are errors.
    fn serial_value(&mut self, attrs: &HashMap<&'static str, (String, u32)>, protocol: Protocol) -> Result<Option<SerialLine>, Stop> {
        if protocol != Protocol::Serial {
            for key in SERIAL_ATTRS {
                if let Some((_, at)) = attrs.get(key) {
                    self.err(*at, "bad_value", *key)?;
                }
            }
            return Ok(None);
        }
        for key in ["host", "port"] {
            if let Some((_, at)) = attrs.get(key) {
                self.err(*at, "bad_value", key)?;
            }
        }
        let mut line = SerialLine::default();
        for key in SERIAL_ATTRS {
            let Some((v, at)) = attrs.get(key) else { continue };
            let number = |min: u32, max: u32| {
                v.parse::<u32>().ok().filter(|n| (min..=max).contains(n) && v.bytes().all(|b| b.is_ascii_digit()))
            };
            fn word<T: Copy>(v: &str, words: &[(&str, T)]) -> Option<T> {
                words.iter().find(|(w, _)| *w == v).map(|(_, t)| *t)
            }
            let ok = match *key {
                "baud" => number(50, 4_000_000).inspect(|&n| line.baud = n).is_some(),
                "data_bits" => number(5, 8).inspect(|&n| line.data_bits = n as u8).is_some(),
                "stop_bits" => number(1, 2).inspect(|&n| line.stop_bits = n as u8).is_some(),
                "parity" => word(v, &[("none", Parity::None), ("even", Parity::Even), ("odd", Parity::Odd)])
                    .inspect(|&p| line.parity = p)
                    .is_some(),
                "flow" => word(v, &[("none", FlowControl::None), ("rtscts", FlowControl::RtsCts), ("xonxoff", FlowControl::XonXoff)])
                    .inspect(|&f| line.flow = f)
                    .is_some(),
                "line_end" => word(v, &[("cr", LineEnd::Cr), ("crlf", LineEnd::CrLf)]).inspect(|&l| line.line_end = l).is_some(),
                _ => word(v, &[("true", true), ("false", false)]).inspect(|&e| line.local_echo = e).is_some(),
            };
            if !ok {
                self.err(*at, "bad_value", format!("{key}=\"{}\"", short(v)))?;
            }
        }
        Ok(Some(line))
    }

    /// Folder frames below the root.
    fn depth(&self) -> usize {
        self.stack.iter().filter(|f| matches!(f, Frame::Folder(_))).count().saturating_sub(1)
    }

    fn parent(&mut self) -> &mut XFolder {
        match self.stack.last_mut() {
            Some(Frame::Folder(f)) => f,
            _ => unreachable!("only called with a folder on top"),
        }
    }

    /// A folder closed: into its parent, or the end of the document.
    fn close_folder(&mut self, f: XFolder) {
        match self.stack.last_mut() {
            Some(Frame::Folder(p)) => p.children.push(f),
            _ => self.done = Some(f),
        }
    }

    fn element(&mut self, e: &BytesStart<'_>, empty: bool, pos: usize) -> Result<(), Stop> {
        let name = e.name().0;
        let line = self.line_of(name, pos);
        if self.done.is_some() {
            return Err(self.fatal(line, "syntax", short(name)));
        }
        if !empty && self.stack.len() >= MAX_NESTING {
            return Err(self.fatal(line, "too_deep", MAX_DEPTH.to_string()));
        }
        match self.stack.last() {
            None => {
                if name != ROOT {
                    return Err(self.fatal(line, "unknown_element", short(name)));
                }
                let root = self.root(e, line, pos)?;
                if empty {
                    self.done = Some(root);
                } else {
                    self.stack.push(Frame::Folder(Box::new(root)));
                }
            }
            Some(Frame::Folder(_)) => match name {
                "folder" => {
                    self.folders += 1;
                    if self.folders > MAX_FOLDERS {
                        return Err(self.fatal(line, "too_many_folders", MAX_FOLDERS.to_string()));
                    }
                    if self.depth() + 1 > MAX_DEPTH {
                        return Err(self.fatal(line, "too_deep", MAX_DEPTH.to_string()));
                    }
                    let f = self.folder(e, line, pos)?;
                    if empty {
                        self.close_folder(f);
                    } else {
                        self.stack.push(Frame::Folder(Box::new(f)));
                    }
                }
                "session" => {
                    self.sessions += 1;
                    if self.sessions > MAX_SESSIONS {
                        return Err(self.fatal(line, "too_many_sessions", MAX_SESSIONS.to_string()));
                    }
                    let s = self.session(e, line, pos)?;
                    self.parent().sessions.push(s);
                    if !empty {
                        self.stack.push(Frame::Session);
                    }
                }
                _ => {
                    self.err(line, "unknown_element", short(name))?;
                    if !empty {
                        self.stack.push(Frame::Unknown);
                    }
                }
            },
            Some(Frame::Session) => {
                self.err(line, "unknown_element", short(name))?;
                if !empty {
                    self.stack.push(Frame::Unknown);
                }
            }
            Some(Frame::Unknown) => {
                if !empty {
                    self.stack.push(Frame::Unknown);
                }
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<(), Stop> {
        self.prescan()?;
        let mut reader = Reader::from_str(self.src);
        let config = reader.config_mut();
        config.check_end_names = true;
        config.allow_unmatched_ends = false;
        config.check_comments = true;
        config.trim_text(false);
        let mut first = true;
        loop {
            let pos = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
            let event = match reader.read_event() {
                Ok(ev) => ev,
                Err(e) => {
                    let at = usize::try_from(reader.error_position()).unwrap_or(usize::MAX);
                    return Err(self.fatal(self.line_at(at), "syntax", short(&e.to_string())));
                }
            };
            let was_first = std::mem::replace(&mut first, false);
            let skipping = matches!(self.stack.last(), Some(Frame::Unknown));
            match event {
                Event::Start(e) => self.element(&e, false, pos)?,
                Event::Empty(e) => self.element(&e, true, pos)?,
                Event::End(_) => match self.stack.pop() {
                    Some(Frame::Folder(f)) => self.close_folder(*f),
                    Some(Frame::Session | Frame::Unknown) => {}
                    None => return Err(self.fatal(self.line_at(pos), "syntax", "</>")),
                },
                Event::Text(t) if t.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) => {}
                Event::Eof => break,
                // anywhere (also before the root and after it): notes for people editing the file
                Event::Comment(_) => {}
                _ if skipping => {}
                Event::Decl(d) if was_first => {
                    let line = self.line_at(pos);
                    if !d.version().is_ok_and(|v| v == "1.0") {
                        self.err(line, "syntax", "version")?;
                    }
                    match d.encoding() {
                        None => {}
                        Some(Ok(enc)) if enc.eq_ignore_ascii_case("utf-8") => {}
                        Some(_) => self.err(line, "not_utf8", "encoding")?,
                    }
                }
                Event::DocType(_) => return Err(self.fatal(self.line_at(pos), "doctype", "<!DOCTYPE")),
                // text, references in text, CDATA and processing instructions
                ev => {
                    let what = match ev {
                        Event::PI(_) | Event::Decl(_) => "<? ?>",
                        Event::CData(_) => "<![CDATA[",
                        _ => "text",
                    };
                    // the line where the content itself starts, not the white space before
                    let lead = self.src.get(pos..).map_or(0, |s| s.len() - s.trim_start().len());
                    self.err(self.line_at(pos + lead), "syntax", what)?;
                }
            }
        }
        if self.done.is_none() {
            let line = self.line_at(self.src.len());
            return Err(self.fatal(line, "syntax", if self.stack.is_empty() { ROOT } else { "EOF" }));
        }
        Ok(())
    }
}

/// Reads a session list. All or nothing: any error (up to [`MAX_ERRORS`] are collected)
/// means no document.
pub fn parse(bytes: &[u8]) -> Result<ImportDoc, Vec<ParseError>> {
    let one = |line: u32, key: &str, detail: &str| {
        vec![ParseError { line, message_key: format!("import.error.{key}"), detail: detail.into() }]
    };
    if bytes.len() > MAX_BYTES {
        return Err(one(1, "too_large", &MAX_BYTES.to_string()));
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let src = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            let ok = &bytes[..e.valid_up_to()];
            let line = u32::try_from(ok.iter().filter(|&&b| b == b'\n').count() + 1).unwrap_or(u32::MAX);
            return Err(one(line, "not_utf8", ""));
        }
    };
    let mut p = Parser::new(src);
    let _ = p.run();
    match p.done {
        Some(mut root) if p.errors.is_empty() => {
            let mut folders = vec![];
            let top = std::mem::take(&mut root.children);
            folders.push(root);
            folders.extend(top);
            Ok(ImportDoc { folders })
        }
        _ if p.errors.is_empty() => Err(one(1, "syntax", "")),
        _ => Err(p.errors),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(body: &str) -> String {
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rak-sessions version=\"1\">\n{body}</rak-sessions>\n")
    }

    fn errors(xml: &str) -> Vec<ParseError> {
        parse(xml.as_bytes()).expect_err("must fail")
    }

    fn has(errs: &[ParseError], line: u32, key: &str) -> bool {
        errs.iter().any(|e| e.line == line && e.message_key == format!("import.error.{key}"))
    }

    fn ok(xml: &str) -> ImportDoc {
        parse(xml.as_bytes()).unwrap_or_else(|e| panic!("{e:?}"))
    }

    const S: &str = "<session name=\"a\" protocol=\"ssh\" host=\"h\"/>\n";

    #[test]
    fn doctype_is_rejected() {
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE rak-sessions>\n<rak-sessions version=\"1\"/>";
        let e = errors(xml);
        assert!(has(&e, 2, "doctype"), "{e:?}");
        // any spelling, anywhere
        let e = errors(&doc("<!-- <!doctype x> -->\n"));
        assert!(has(&e, 3, "doctype"), "{e:?}");
        assert_eq!(e.len(), 1);
    }

    #[test]
    fn billion_laughs_is_rejected() {
        let xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [\n <!ENTITY lol \"lol\">\n <!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n]>\n<rak-sessions version=\"1\"><session name=\"&lol2;\" protocol=\"ssh\" host=\"h\"/></rak-sessions>";
        let e = errors(xml);
        assert_eq!(e[0].message_key, "import.error.doctype");
        // an undeclared entity without a DTD is refused as well
        let e = errors(&doc("<session name=\"&lol9;\" protocol=\"ssh\" host=\"h\"/>\n"));
        assert!(has(&e, 3, "entity"), "{e:?}");
        // and an external one
        let e = errors(&doc("<session name=\"&xxe;\" protocol=\"ssh\" host=\"h\"/>\n"));
        assert!(has(&e, 3, "entity"), "{e:?}");
    }

    #[test]
    fn unknown_attribute_reports_line() {
        let xml = doc("<folder name=\"f\">\n<session name=\"a\" prot=\"ssh\" host=\"h\"/>\n</folder>\n");
        let e = errors(&xml);
        assert!(e.iter().any(|e| e.line == 4 && e.message_key == "import.error.unknown_attribute" && e.detail == "prot"), "{e:?}");
        assert!(has(&e, 4, "missing_attribute"), "{e:?}");
        // an attribute on its own line reports that line
        let e = errors(&doc("<session name=\"a\"\n  protocol=\"ssh\"\n  hots=\"h\"/>\n"));
        assert!(has(&e, 5, "unknown_attribute"), "{e:?}");
        assert!(has(&e, 3, "missing_attribute"), "{e:?}");
    }

    #[test]
    fn bom_is_accepted() {
        let mut bytes = b"\xEF\xBB\xBF".to_vec();
        bytes.extend_from_slice(doc(S).as_bytes());
        let d = parse(&bytes).unwrap();
        assert_eq!(d.folders[0].sessions[0].name, "a");
        // also with CR LF line ends, as Notepad writes them
        let d = ok(&doc(S).replace('\n', "\r\n"));
        assert_eq!(d.folders[0].sessions.len(), 1);
        // UTF-16 is not UTF-8
        let e = parse(b"\xFF\xFE<\0r\0").unwrap_err();
        assert_eq!(e[0].message_key, "import.error.not_utf8");
    }

    #[test]
    fn limits_are_enforced() {
        let many = |n: usize| doc(&S.repeat(n));
        assert_eq!(ok(&many(MAX_SESSIONS)).folders[0].sessions.len(), MAX_SESSIONS);
        let e = errors(&many(MAX_SESSIONS + 1));
        assert!(has(&e, u32::try_from(MAX_SESSIONS + 3).unwrap(), "too_many_sessions"), "{e:?}");

        let nested = |n: usize| doc(&format!("{}{}", "<folder name=\"f\">\n".repeat(n), "</folder>\n".repeat(n)));
        let d = ok(&nested(MAX_DEPTH));
        let mut depth = 0;
        let mut f = &d.folders[1];
        loop {
            depth += 1;
            match f.children.first() {
                Some(c) => f = c,
                None => break,
            }
        }
        assert_eq!(depth, MAX_DEPTH);
        let e = errors(&nested(MAX_DEPTH + 1));
        assert!(has(&e, u32::try_from(MAX_DEPTH + 3).unwrap(), "too_deep"), "{e:?}");

        let flat = |n: usize| doc(&"<folder name=\"f\"/>\n".repeat(n));
        assert_eq!(ok(&flat(MAX_FOLDERS)).folders.len(), MAX_FOLDERS + 1);
        assert!(has(&errors(&flat(MAX_FOLDERS + 1)), u32::try_from(MAX_FOLDERS + 3).unwrap(), "too_many_folders"));

        let mut big = doc(S).into_bytes();
        big.resize(MAX_BYTES + 1, b' ');
        assert_eq!(parse(&big).unwrap_err()[0].message_key, "import.error.too_large");
    }

    #[test]
    fn credential_and_auth_together_is_an_error() {
        let e = errors(&doc("<session name=\"a\" protocol=\"ssh\" host=\"h\" credential=\"Admin\" auth=\"none\"/>\n"));
        assert!(has(&e, 3, "credential_and_auth"), "{e:?}");
        // each alone, or neither, is fine
        let d = ok(&doc("<session name=\"a\" protocol=\"ssh\" host=\"h\" credential=\"Admin\"/>\n\
             <session name=\"b\" protocol=\"ssh\" host=\"h\" auth=\"key\"/>\n\
             <session name=\"c\" protocol=\"ssh\" host=\"h\"/>\n"));
        let s = &d.folders[0].sessions;
        assert_eq!((s[0].credential.as_deref(), s[0].auth), (Some("Admin"), None));
        assert_eq!((s[1].credential.as_deref(), s[1].auth), (None, Some(XAuth::Key)));
        assert_eq!((s[2].credential.as_deref(), s[2].auth), (None, None));
    }

    #[test]
    fn port_out_of_range_is_an_error() {
        for port in ["0", "65536", "-1", "+22", "22 ", "", "x", "99999999999"] {
            let e = errors(&doc(&format!("<session name=\"a\" protocol=\"ssh\" host=\"h\" port=\"{port}\"/>\n")));
            assert!(has(&e, 3, "bad_value"), "{port}: {e:?}");
        }
        let d = ok(&doc(
            "<session name=\"a\" protocol=\"ssh\" host=\"h\" port=\"65535\"/>\n<session name=\"b\" protocol=\"ssh\" host=\"h\"/>\n",
        ));
        assert_eq!(d.folders[0].sessions[0].port, Some(65535));
        assert_eq!(d.folders[0].sessions[1].port, None, "absent = protocol default");
    }

    #[test]
    fn invalid_values_are_errors() {
        for bad in [
            "<session name=\"a\" protocol=\"SSH\" host=\"h\"/>",
            "<session name=\"a\" protocol=\"ftp\" host=\"h\"/>",
            "<session name=\"a\" protocol=\"ssh\" host=\"h\" auth=\"secret\"/>",
            "<session name=\" \u{200B} \" protocol=\"ssh\" host=\"h\"/>",
            "<session name=\"a\" protocol=\"ssh\" host=\"&#9;\"/>",
            "<session name=\"a\" protocol=\"ssh\" host=\"h\" id=\"nope\"/>",
            "<session name=\"a\" protocol=\"ssh\" host=\"h\" credential=\" \"/>",
            "<folder name=\"f\" icon=\"a b\"/>",
            "<folder name=\"f\" color=\"&lt;x&gt;\"/>",
            "<folder name=\"\"/>",
        ] {
            let e = errors(&doc(&format!("{bad}\n")));
            assert!(has(&e, 3, "bad_value"), "{bad}: {e:?}");
        }
        assert!(has(&errors("<rak-sessions version=\"2\"/>"), 1, "bad_value"));
        assert!(has(&errors("<rak-sessions/>"), 1, "missing_attribute"));
        assert!(has(&errors(&doc("<folder/>\n")), 3, "missing_attribute"));
    }

    #[test]
    fn names_and_hosts_are_cleaned_and_values_decoded() {
        let d = ok(&doc(
            "<folder name=\" Kunde\u{200E} \" icon=\"zukunft-2030\" color=\"\">\n\
             <session name=\"\u{FEFF}Web &amp; Co \" protocol=\"rdp\" host=\" h\u{200B}.example \" user=\" \" notes=\"a&#10;b&#xD;&#9;c\nd\r\ne\tf &lt;&gt;&quot;&apos;\u{7f}\u{85}\"/>\n\
             </folder>\n",
        ));
        let f = &d.folders[1];
        assert_eq!((f.name.as_str(), f.icon.as_deref(), f.color.as_deref(), f.line), ("Kunde", Some("zukunft-2030"), None, 3));
        let s = &f.sessions[0];
        assert_eq!((s.name.as_str(), s.host.as_str(), s.user.as_deref(), s.protocol), ("Web & Co", "h.example", None, Protocol::Rdp));
        assert_eq!(s.notes, "a\nb\r\tc d e f <>\"'\u{7f}\u{85}");
        assert_eq!(s.line, 4);
    }

    #[test]
    fn structure_is_strict() {
        // unknown elements, text, comments, CDATA and processing instructions
        assert!(has(&errors(&doc("<sesion name=\"a\"/>\n")), 3, "unknown_element"));
        assert!(has(&errors(&doc("<folder name=\"f\"><x><session/></x></folder>\n")), 3, "unknown_element"));
        assert!(has(
            &errors(&doc("<session name=\"a\" protocol=\"ssh\" host=\"h\"><folder name=\"x\"/></session>\n")),
            3,
            "unknown_element"
        ));
        assert!(has(&errors(&doc("<rak-sessions version=\"1\"/>\n")), 3, "unknown_element"));
        assert!(has(&errors("<sessions version=\"1\"/>"), 1, "unknown_element"));
        assert!(has(&errors(&doc("hello\n")), 3, "syntax"));
        assert!(has(&errors(&doc("<![CDATA[x]]>\n")), 3, "syntax"));
        assert!(has(&errors(&doc("<?pi x?>\n")), 3, "syntax"));
        assert!(has(&errors(&doc("&amp;\n")), 3, "syntax"));
        assert!(has(&errors(&doc(S).replace("UTF-8", "ISO-8859-1")), 1, "not_utf8"));
        // duplicate attribute and duplicate id
        assert!(has(&errors(&doc("<session name=\"a\" name=\"b\" protocol=\"ssh\" host=\"h\"/>\n")), 3, "duplicate_attribute"));
        let id = "id=\"00000000-0000-0000-0000-000000000001\"";
        assert!(has(
            &errors(&doc(&format!("<folder {id} name=\"f\"/>\n<session {id} name=\"a\" protocol=\"ssh\" host=\"h\"/>\n"))),
            4,
            "duplicate_id"
        ));
        // not well-formed
        assert!(has(&errors(&doc("<folder name=\"f\">\n")), 4, "syntax"));
        assert!(has(&errors(&format!("{}<folder name=\"f\"/>", doc(""))), 4, "syntax"));
        assert!(has(&errors(&doc("<folder name=\"f\"></session>\n")), 3, "syntax"));
        assert!(has(&errors(&doc("<session name=\"a<b\" protocol=\"ssh\" host=\"h\"/>\n")), 3, "syntax"));
        assert!(has(&errors(&doc("<session name=a protocol=\"ssh\" host=\"h\"/>\n")), 3, "syntax"));
        assert!(has(&errors(""), 1, "syntax"));
        // raw control characters and references to non-characters
        assert!(has(&errors(&doc("<session name=\"a\u{1}\" protocol=\"ssh\" host=\"h\"/>\n")), 3, "syntax"));
        for r in ["&#0;", "&#1;", "&#xFFFE;", "&#xD800;", "&#x110000;", "&#;", "&#x;", "&#12a;", "&amp", "&AMP;"] {
            let e = errors(&doc(&format!("<session name=\"a{r}\" protocol=\"ssh\" host=\"h\"/>\n")));
            assert!(has(&e, 3, "entity"), "{r}: {e:?}");
        }
    }

    #[test]
    fn deep_unknown_nesting_stops_early() {
        let n = 1_000_000;
        for prefix in ["", "<session name=\"a\" protocol=\"ssh\" host=\"h\">", "<folder name=\"f\"><foo>"] {
            let xml = doc(&format!("{prefix}{}", "<x>".repeat(n)));
            let start = std::time::Instant::now();
            let mut p = Parser::new(&xml);
            assert!(p.run().is_err());
            assert!(p.stack.len() <= MAX_NESTING, "{prefix}: {}", p.stack.len());
            assert!(p.errors.iter().any(|e| e.message_key == "import.error.too_deep"), "{prefix}: {:?}", p.errors);
            assert!(p.errors.len() <= 2, "{prefix}: {:?}", p.errors);
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
        }
        // the deepest legal file still has room for a session with an end tag
        let deep = doc(&format!(
            "{}<session name=\"a\" protocol=\"ssh\" host=\"h\"></session>{}\n",
            "<folder name=\"f\">".repeat(MAX_DEPTH),
            "</folder>".repeat(MAX_DEPTH)
        ));
        ok(&deep);
    }

    #[test]
    fn comments_are_ignored() {
        let xml = "<?xml version=\"1.0\"?>\n<!-- Kundenliste, Stand Mai -->\n<rak-sessions version=\"1\">\n\
                   <!-- Web & Co: <session> nur lesen -->\n<folder name=\"f\"><!-- in a folder -->\n\
                   <session name=\"a\" protocol=\"ssh\" host=\"h\"><!-- in a session --></session>\n</folder>\n\
                   <!--\n multi\n line\n-->\n<session name=\"b\" protocol=\"ssh\" host=\"h\"/>\n</rak-sessions>\n<!-- end -->\n";
        let d = ok(xml);
        assert_eq!((d.folders[1].sessions[0].name.as_str(), d.folders[1].sessions[0].line), ("a", 6));
        assert_eq!((d.folders[0].sessions[0].name.as_str(), d.folders[0].sessions[0].line), ("b", 12));
        // an entity outside a comment is still checked, `--` inside one is not well-formed,
        // and a comment cannot come before the XML declaration
        assert!(has(&errors(&doc("<!-- & -->\n<session name=\"&x;\" protocol=\"ssh\" host=\"h\"/>\n")), 4, "entity"));
        assert!(has(&errors(&doc("<!-- a -- b -->\n")), 3, "syntax"));
        assert!(!errors(&format!("<!-- x -->\n{}", doc(""))).is_empty());
    }

    #[test]
    fn errors_are_capped() {
        let e = errors(&doc(&"<session nme=\"a\" protocol=\"ssh\" host=\"h\"/>\n".repeat(200)));
        assert_eq!(e.len(), MAX_ERRORS);
        assert_eq!(e[0].line, 3);
    }

    #[test]
    fn tree_shape_and_lines() {
        let d = ok(&doc(&format!("<folder name=\"A\">\n<folder name=\"B\">\n{S}</folder>\n{S}</folder>\n<folder name=\"C\"/>\n{S}")));
        assert_eq!(d.folders.len(), 3);
        let root = &d.folders[0];
        assert_eq!((root.name.as_str(), root.id, root.line, root.children.len(), root.sessions.len()), ("", None, 2, 0, 1));
        assert_eq!(root.sessions[0].line, 10);
        let a = &d.folders[1];
        assert_eq!((a.name.as_str(), a.line, a.sessions[0].line), ("A", 3, 7));
        assert_eq!((a.children[0].name.as_str(), a.children[0].sessions[0].line), ("B", 5));
        assert_eq!(d.folders[2].name, "C");
        // an empty list and a session written with an end tag
        assert_eq!(ok("<rak-sessions version=\"1\"/>").folders.len(), 1);
        let d = ok(&doc("<session name=\"a\" protocol=\"vnc\" host=\"h\">\n</session>\n"));
        assert_eq!(d.folders[0].sessions[0].protocol, Protocol::Vnc);
    }

    #[test]
    fn large_values_stay_linear() {
        let notes = "&amp;&#10;x".repeat(200_000);
        let d = ok(&doc(&format!("<session name=\"a\" protocol=\"ssh\" host=\"h\" notes=\"{notes}\"/>\n")));
        assert_eq!(d.folders[0].sessions[0].notes.len(), 600_000);
        // a file of bare `&`: capped errors, no quadratic search for `;`
        let e = errors(&doc(&format!("<session name=\"{}\"/>\n", "&".repeat(2_000_000))));
        assert_eq!(e.len(), MAX_ERRORS);
    }

    #[test]
    fn random_bytes_never_panic() {
        // deterministic xorshift; the fuzz smoke test mutates real documents much further
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let alphabet = b"<>/=\"'&#;x!-?[] \n\rabcdefghijklmnopqrstuvwxyz0123456789\xEF\xBB\xBF\xC3\xA4\x00";
        let seed = doc(S).into_bytes();
        for i in 0..5_000 {
            let len = (next() % 200) as usize;
            let mut input: Vec<u8> = if i % 2 == 0 {
                (0..len).map(|_| alphabet[(next() % alphabet.len() as u64) as usize]).collect()
            } else {
                seed.clone()
            };
            for _ in 0..(next() % 8) {
                if input.is_empty() {
                    break;
                }
                let at = (next() % input.len() as u64) as usize;
                input[at] = alphabet[(next() % alphabet.len() as u64) as usize];
            }
            let _ = parse(&input);
        }
    }
}
