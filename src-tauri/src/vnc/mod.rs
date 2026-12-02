//! VNC (RFB 3.3/3.7/3.8) client: security None and VNC authentication, Raw/CopyRect/ZRLE,
//! optional SSH tunnel (direct-tcpip), text clipboard, view-only mode.

use rm_vault::VncQuality;
use zeroize::Zeroizing;

use crate::ssh::client::ConnectParams;

/// What a VNC connection needs. No `Debug`: holds passwords.
pub struct VncParams {
    /// As seen from the tunnel host when `tunnel` is set.
    pub host: String,
    pub port: u16,
    /// Mac sign-in (security type 30) when the server offers it; otherwise ignored.
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub quality: VncQuality,
    pub view_only: bool,
    pub clipboard: bool,
    /// SSH connection to tunnel through.
    pub tunnel: Option<ConnectParams>,
    /// Name of the tunnel session, for the status bar.
    pub tunnel_name: Option<String>,
    /// The tunnel session, for "save password" of the SSH login.
    pub tunnel_session_id: Option<String>,
    /// Stored session, for "save password"; `None` for quick connect.
    pub session_id: Option<String>,
}

pub mod ard;
pub mod auth;
pub mod proto;
pub mod client;
pub mod decode;
pub mod tunnel;
pub mod tauri_ui;
