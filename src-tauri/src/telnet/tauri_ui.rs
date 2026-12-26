//! Telnet in the app: output and events go to the tab over two IPC channels (same event
//! type as SSH, so the terminal tab handles both alike).

use tauri::ipc::{Channel, InvokeResponseBody};

use super::client::{TelnetConnection, TermUi};
use crate::ssh::client::DisconnectReason;
use crate::ssh::manager::Closeable;
use crate::ssh::tauri_ui::{send_end, send_output, SshEvent};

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
        send_output(&self.data, utf8);
    }

    fn closed(&self, reason: DisconnectReason) {
        send_end(&self.data);
        let (reason, exit_status, message) = match reason {
            DisconnectReason::ServerClosed { exit_status } => ("server", exit_status, None),
            DisconnectReason::Network(m) => ("network", None, Some(m)),
            // Not here: only SSH has host keys.
            DisconnectReason::HostKeyChanged { .. } => ("network", None, None),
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

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn an_empty_message_is_the_end_of_the_output_and_nothing_else() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (d, e) = (sent.clone(), sent.clone());
        let ui = TauriTermUi {
            data: Channel::new(move |body| {
                let InvokeResponseBody::Raw(bytes) = body else { panic!("output is raw") };
                d.lock().unwrap().push(String::from_utf8(bytes).unwrap());
                Ok(())
            }),
            events: Channel::new(move |body| {
                let InvokeResponseBody::Json(json) = body else { panic!("events are JSON") };
                e.lock().unwrap().push(json);
                Ok(())
            }),
        };
        for output in ["log", "", "out"] {
            ui.output(output.into());
        }
        ui.closed(DisconnectReason::UserClosed);
        let closed = r#"{"type":"closed","reason":"user","exitStatus":null,"message":null}"#;
        assert_eq!(*sent.lock().unwrap(), ["log", "out", "", closed]);
    }
}
