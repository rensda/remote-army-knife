//! Plain data stored inside the encrypted vault.
//!
//! Every entry carries a UUID and a modification timestamp so that a real merge of
//! concurrently edited vaults can be added later without changing the format.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
pub use uuid::Uuid;

use crate::Secret;

/// Current schema of [`VaultData`].
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Telnet,
    Sftp,
    Rdp,
    Vnc,
    /// Serial console (format 5).
    Serial,
    /// Hyper-V VM console (format 5).
    #[serde(rename = "hyperv")]
    HyperV,
}

impl Protocol {
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Ssh | Protocol::Sftp => 22,
            Protocol::Telnet => 23,
            Protocol::Rdp => 3389,
            Protocol::Vnc => 5900,
            Protocol::Serial => 0,
            Protocol::HyperV => 2179,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Auth {
    None,
    Password {
        password: Secret,
    },
    Key {
        private_key: Secret,
        passphrase: Option<Secret>,
    },
    Agent,
    /// Username and password come from a central entry in [`VaultData::credentials`].
    Credential {
        id: Uuid,
    },
}

/// A central username/password pair that sessions refer to (`Auth::Credential`). The
/// password exists only here, never as a copy in a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub id: Uuid,
    pub name: String,
    pub username: String,
    pub password: Secret,
    #[serde(default)]
    pub notes: String,
    pub modified_ms: i64,
    /// Who changed this entry last (team vaults).
    #[serde(default)]
    pub modified_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub name: String,
    pub modified_ms: i64,
    /// Who changed this entry last (team vaults).
    #[serde(default)]
    pub modified_by: Option<String>,
    /// Icon key (`FOLDER_ICONS`); an unknown key from a newer version is kept as read.
    #[serde(default)]
    pub icon: Option<String>,
    /// Colour key (`FOLDER_COLORS`); an unknown key is kept as read.
    #[serde(default)]
    pub color: Option<String>,
}

/// The folder icon keys a new value may use. Absent = `folder`.
pub const FOLDER_ICONS: [&str; 10] =
    ["folder", "company", "site", "datacenter", "cloud", "network", "customer", "lab", "security", "home"];
/// The folder colour keys a new value may use. Absent = no colour.
pub const FOLDER_COLORS: [&str; 8] = ["red", "orange", "yellow", "green", "teal", "blue", "purple", "gray"];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TerminalTheme {
    #[default]
    Dark,
    Light,
    Solarized,
}

/// Character set the remote side speaks (terminal protocols).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Charset {
    #[default]
    #[serde(rename = "utf-8")]
    Utf8,
    #[serde(rename = "iso-8859-1")]
    Latin1,
    #[serde(rename = "windows-1252")]
    Windows1252,
}

pub const DEFAULT_FONT_SIZE: u16 = 14;

fn default_font_size() -> u16 {
    DEFAULT_FONT_SIZE
}

/// Protocol specific options. New fields always get `#[serde(default)]` so older vaults
/// keep loading and unknown fields from newer versions are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOptions {
    /// Allow outdated SSH algorithms (old switches/routers). Shown as a warning on the tab.
    pub legacy_algorithms: bool,
    #[serde(default = "default_font_size")]
    pub font_size: u16,
    pub theme: TerminalTheme,
    pub charset: Charset,
    /// Telnet: the user confirmed the "unencrypted" warning for this session.
    pub insecure_ack: bool,
    /// RDP: desktop size.
    pub rdp_resolution: RdpResolution,
    /// RDP: colour depth, 16, 24 or 32.
    pub rdp_color_depth: u8,
    /// RDP: share clipboard text in both directions.
    pub rdp_clipboard: bool,
    /// VNC: picture quality.
    pub vnc_quality: VncQuality,
    /// VNC: show only, send no input.
    pub vnc_view_only: bool,
    /// VNC: share clipboard text in both directions.
    pub vnc_clipboard: bool,
    /// VNC: SSH session used as tunnel host (VNC host/port as seen from there).
    pub vnc_tunnel: Option<Uuid>,
    /// SSH/Telnet: record every connection as readable text.
    pub log_enabled: bool,
    /// SSH/Telnet: folder for recordings; `None` = the default folder.
    pub log_dir: Option<String>,
    /// Connect in a window of its own instead of a tab in the main window.
    pub open_in_window: bool,
    /// Serial: the line settings (format 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialLine>,
    /// Hyper-V: the VM (name or id) on the session's host (format 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hyperv_vm: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Parity {
    #[default]
    None,
    Even,
    Odd,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowControl {
    #[default]
    None,
    RtsCts,
    XonXoff,
}

/// What the Enter key (and a sent password) appends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineEnd {
    #[default]
    Cr,
    CrLf,
}

/// Serial line settings. The port itself is not part of the session: it is chosen on
/// connect, as device names differ from PC to PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SerialLine {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
    pub flow: FlowControl,
    pub line_end: LineEnd,
    pub local_echo: bool,
}

impl Default for SerialLine {
    fn default() -> Self {
        SerialLine {
            baud: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow: FlowControl::None,
            line_end: LineEnd::Cr,
            local_echo: false,
        }
    }
}

/// RDP desktop size: follow the tab, or a fixed size that is only scaled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase")]
pub enum RdpResolution {
    #[default]
    Fit,
    Fixed { width: u16, height: u16 },
}

pub const DEFAULT_RDP_COLOR_DEPTH: u8 = 32;

/// VNC picture quality: 32 bpp, or 16 bpp for slow links.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VncQuality {
    #[default]
    High,
    Low,
}

impl Default for SessionOptions {
    fn default() -> Self {
        SessionOptions {
            legacy_algorithms: false,
            font_size: DEFAULT_FONT_SIZE,
            theme: TerminalTheme::default(),
            charset: Charset::default(),
            insecure_ack: false,
            rdp_resolution: RdpResolution::Fit,
            rdp_color_depth: DEFAULT_RDP_COLOR_DEPTH,
            rdp_clipboard: true,
            vnc_quality: VncQuality::High,
            vnc_view_only: false,
            vnc_clipboard: true,
            vnc_tunnel: None,
            log_enabled: false,
            log_dir: None,
            open_in_window: false,
            serial: None,
            hyperv_vm: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub folder: Option<Uuid>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub auth: Auth,
    pub favorite: bool,
    pub notes: String,
    #[serde(default)]
    pub options: SessionOptions,
    pub modified_ms: i64,
    /// Who changed this entry last (team vaults).
    #[serde(default)]
    pub modified_by: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustKind {
    SshHostKey,
    RdpCert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    pub id: Uuid,
    pub host: String,
    pub port: u16,
    pub kind: TrustKind,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub added_ms: i64,
    /// Who added or changed this entry last (team vaults).
    #[serde(default)]
    pub modified_by: Option<String>,
}

/// Who wrote a team vault last, and when (milliseconds since the Unix epoch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Writer {
    pub who: String,
    pub at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultData {
    pub schema: u32,
    pub folders: Vec<Folder>,
    pub sessions: Vec<Session>,
    pub known_hosts: Vec<KnownHost>,
    /// Central credentials (missing in vaults written before 1.1).
    #[serde(default)]
    pub credentials: Vec<Credential>,
    /// Identity of a team vault; set means format version 3.
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    /// The last writer of a team vault.
    #[serde(default)]
    pub last_writer: Option<Writer>,
    /// Hash-chained audit log (empty in vaults written before 1.5).
    #[serde(default)]
    pub audit: Vec<crate::audit::AuditEntry>,
    /// Retention of the audit log; `None` means the defaults.
    #[serde(default)]
    pub audit_policy: Option<crate::audit::AuditPolicy>,
}

impl VaultData {
    /// Vaults that use central credentials are written as format version 2, so that
    /// RAK 1.0 refuses them instead of dropping the entries on its next save.
    pub fn needs_v2(&self) -> bool {
        !self.credentials.is_empty() || self.sessions.iter().any(|s| matches!(s.auth, Auth::Credential { .. }))
    }

    pub fn credential(&self, id: Uuid) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.id == id)
    }
}

impl Default for VaultData {
    fn default() -> Self {
        VaultData {
            schema: SCHEMA_VERSION,
            folders: Vec::new(),
            sessions: Vec::new(),
            known_hosts: Vec::new(),
            credentials: Vec::new(),
            vault_id: None,
            last_writer: None,
            audit: Vec::new(),
            audit_policy: None,
        }
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session_with_password(pw: &str) -> Session {
        Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "web01".into(),
            protocol: Protocol::Ssh,
            host: "web01.example".into(),
            port: 22,
            username: Some("admin".into()),
            auth: Auth::Password { password: Secret::new(pw.into()) },
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: now_ms(),
            modified_by: None,
        }
    }

    #[test]
    fn old_vault_without_vnc_fields_loads_with_defaults() {
        #[derive(serde::Serialize)]
        struct OldOptions {
            font_size: u16,
        }
        let bytes = rmp_serde::to_vec_named(&OldOptions { font_size: 12 }).unwrap();
        let o: SessionOptions = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(o.vnc_quality, VncQuality::High);
        assert!(!o.vnc_view_only);
        assert!(o.vnc_clipboard);
        assert_eq!(o.vnc_tunnel, None);
    }

    #[test]
    fn old_vault_without_rdp_fields_loads_with_defaults() {
        #[derive(serde::Serialize)]
        struct OldOptions {
            legacy_algorithms: bool,
            font_size: u16,
            insecure_ack: bool,
        }
        let bytes = rmp_serde::to_vec_named(&OldOptions { legacy_algorithms: false, font_size: 12, insecure_ack: true })
            .unwrap();
        let o: SessionOptions = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(o.font_size, 12);
        assert_eq!(o.rdp_resolution, RdpResolution::Fit);
        assert_eq!(o.rdp_color_depth, 32);
        assert!(o.rdp_clipboard);
    }

    #[test]
    fn rdp_resolution_roundtrip() {
        let o = SessionOptions { rdp_resolution: RdpResolution::Fixed { width: 1280, height: 720 }, ..Default::default() };
        let back: SessionOptions = rmp_serde::from_slice(&rmp_serde::to_vec_named(&o).unwrap()).unwrap();
        assert_eq!(back, o);
    }

    #[test]
    fn old_session_without_new_option_fields_gets_defaults() {
        #[derive(serde::Serialize)]
        struct Empty {}
        #[derive(serde::Serialize)]
        struct OldSession<'a> {
            id: Uuid,
            folder: Option<Uuid>,
            name: &'a str,
            protocol: Protocol,
            host: &'a str,
            port: u16,
            username: Option<&'a str>,
            auth: Auth,
            favorite: bool,
            notes: &'a str,
            options: Empty,
            modified_ms: i64,
        }
        let old = OldSession {
            id: Uuid::new_v4(),
            folder: None,
            name: "n",
            protocol: Protocol::Ssh,
            host: "h",
            port: 22,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: "",
            options: Empty {},
            modified_ms: 1,
        };
        let s: Session = rmp_serde::from_slice(&rmp_serde::to_vec_named(&old).unwrap()).unwrap();
        assert!(!s.options.legacy_algorithms);
        assert_eq!(s.options.font_size, 14);
        assert_eq!(s.options.theme, TerminalTheme::Dark);
        assert_eq!(s.options.charset, Charset::Utf8);
        assert!(!s.options.insecure_ack, "older vaults: the Telnet warning was never confirmed");
    }

    #[test]
    fn charset_serializes_as_iana_names() {
        let json = |c: Charset| serde_json_like(&c);
        assert_eq!(json(Charset::Utf8), "utf-8");
        assert_eq!(json(Charset::Latin1), "iso-8859-1");
        assert_eq!(json(Charset::Windows1252), "windows-1252");
    }

    /// Serialize a unit enum through msgpack and read back the string.
    fn serde_json_like<T: serde::Serialize>(v: &T) -> String {
        rmp_serde::from_slice::<String>(&rmp_serde::to_vec(v).unwrap()).unwrap()
    }

    #[test]
    fn default_ports() {
        assert_eq!(Protocol::Ssh.default_port(), 22);
        assert_eq!(Protocol::Telnet.default_port(), 23);
        assert_eq!(Protocol::Sftp.default_port(), 22);
        assert_eq!(Protocol::Rdp.default_port(), 3389);
        assert_eq!(Protocol::Vnc.default_port(), 5900);
    }

    #[test]
    fn vault_data_default_schema_is_1() {
        assert_eq!(VaultData::default().schema, 1);
    }

    #[test]
    fn vault_data_msgpack_roundtrip() {
        let mut d = VaultData::default();
        d.sessions.push(sample_session_with_password("pw1"));
        let bytes = rmp_serde::to_vec_named(&d).unwrap();
        let back: VaultData = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(back.sessions[0].name, d.sessions[0].name);
        match &back.sessions[0].auth {
            Auth::Password { password } => assert_eq!(password.expose(), "pw1"),
            other => panic!("unexpected auth {other:?}"),
        }
    }

    #[test]
    fn session_debug_does_not_leak_password() {
        let s = sample_session_with_password("Canary-pw-42");
        assert!(!format!("{s:?}").contains("Canary-pw-42"));
    }

    /// A session written by a newer version may carry option fields we don't know yet,
    /// and one written by an older version may lack `options` entirely.
    #[test]
    fn unknown_session_option_fields_are_ignored_and_missing_default() {
        #[derive(serde::Serialize)]
        struct FutureOptions {
            some_future_flag: bool,
        }
        #[derive(serde::Serialize)]
        struct FutureSession<'a> {
            id: Uuid,
            folder: Option<Uuid>,
            name: &'a str,
            protocol: Protocol,
            host: &'a str,
            port: u16,
            username: Option<&'a str>,
            auth: Auth,
            favorite: bool,
            notes: &'a str,
            options: FutureOptions,
            modified_ms: i64,
        }
        let future = FutureSession {
            id: Uuid::new_v4(),
            folder: None,
            name: "n",
            protocol: Protocol::Rdp,
            host: "h",
            port: 3389,
            username: None,
            auth: Auth::None,
            favorite: true,
            notes: "",
            options: FutureOptions { some_future_flag: true },
            modified_ms: 1,
        };
        let bytes = rmp_serde::to_vec_named(&future).unwrap();
        let s: Session = rmp_serde::from_slice(&bytes).unwrap();
        assert!(s.favorite);

        #[derive(serde::Serialize)]
        struct OldSession<'a> {
            id: Uuid,
            folder: Option<Uuid>,
            name: &'a str,
            protocol: Protocol,
            host: &'a str,
            port: u16,
            username: Option<&'a str>,
            auth: Auth,
            favorite: bool,
            notes: &'a str,
            modified_ms: i64,
        }
        let old = OldSession {
            id: Uuid::new_v4(),
            folder: None,
            name: "n",
            protocol: Protocol::Vnc,
            host: "h",
            port: 5900,
            username: None,
            auth: Auth::None,
            favorite: false,
            notes: "",
            modified_ms: 1,
        };
        let bytes = rmp_serde::to_vec_named(&old).unwrap();
        let s: Session = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(s.options, SessionOptions::default());
    }
}
