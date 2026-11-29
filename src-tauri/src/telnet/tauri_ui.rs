//! Telnet in the app: output and events go to the tab over two IPC channels (same event
//! type as SSH, so the terminal tab handles both alike).

use tauri::ipc::{Channel, InvokeResponseBody};

use super::client::{TelnetConnection, TermUi};
use crate::ssh::client::DisconnectReason;
use crate::ssh::manager::Closeable;
use crate::ssh::tauri_ui::SshEvent;

pub struct TauriTermUi {
    pub events: Channel<SshEvent>,
    pub data: Channel<InvokeResponseBody>,
}

impl TauriTermUi {
    pub fn send(&self, e: SshEvent) {
        let _ = self.events.send(e);
    }
}

impl TermUi for TauriTermUi {
    fn connected(&self) {
        self.send(SshEvent::Connected { legacy: false, mode: None });
    }

    fn output(&self, utf8: Vec<u8>) {
        let _ = self.data.send(InvokeResponseBody::Raw(utf8));
    }

    fn closed(&self, reason: DisconnectReason) {
        let (reason, exit_status, message) = match reason {
            DisconnectReason::ServerClosed { exit_status } => ("server", exit_status, None),
            DisconnectReason::Network(m) => ("network", None, Some(m)),
            DisconnectReason::UserClosed => ("user", None, None),
        };
        self.send(SshEvent::Closed { reason, exit_status, message });
    }
}

/// A connected Telnet tab; the session id lets "send password" find the stored password.
pub struct TelnetTab {
    pub conn: TelnetConnection,
    pub session_id: Option<String>,
    /// Where this tab is connected; "send password" refuses if the session now points elsewhere.
    pub host: String,
    pub port: u16,
}

impl Closeable for TelnetTab {
    fn close(&self) {
        self.conn.close();
    }
}
