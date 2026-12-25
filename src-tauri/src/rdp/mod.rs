//! RDP client on top of IronRDP: TLS + NLA only, certificate policy of spec 7, image to a
//! canvas, input, dynamic resolution and text clipboard.

use rm_vault::RdpResolution;
use zeroize::Zeroizing;

/// What a connection needs, with its own copy of the password. No `Debug`: it holds secrets.
pub struct RdpParams {
    pub host: String,
    pub port: u16,
    /// As typed: `DOMAIN\user`, `user@domain` or `user`.
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub resolution: RdpResolution,
    pub color_depth: u8,
    pub clipboard: bool,
    /// Stored session, for "save password"; `None` for quick connect.
    pub session_id: Option<String>,
    /// Keyboard layout (KLID, e.g. 0x0407 German) sent to the server; 0 = server default.
    pub keyboard_layout: u32,
    /// Hyper-V console: the VM (id or name) named in the Preconnection PDU sent before anything else.
    pub vm_id: Option<String>,
}

pub mod cert;
pub mod config;
pub mod connect;
pub mod kerberos;

pub mod clipboard;
pub mod creds;
pub mod input;
pub mod session;
pub mod tauri_ui;
mod updates;
