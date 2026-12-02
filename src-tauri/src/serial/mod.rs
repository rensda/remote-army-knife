//! Serial console sessions: port list and connection.

pub mod client;
pub mod ports;

use client::SerialConnection;

/// A connected serial tab; the session id lets "send password" find the stored password.
pub struct SerialTab {
    pub conn: SerialConnection,
    pub session_id: String,
}

impl crate::ssh::manager::Closeable for SerialTab {
    fn close(&self) {
        self.conn.close();
    }
}
