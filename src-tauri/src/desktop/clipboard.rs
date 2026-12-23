//! The local (system) clipboard, shared by RDP and VNC. Text only.

/// The machine's clipboard (text only).
pub trait LocalClipboard: Send {
    fn get_text(&mut self) -> Option<String>;
    fn set_text(&mut self, t: &str);
}

impl<L: LocalClipboard + ?Sized> LocalClipboard for Box<L> {
    fn get_text(&mut self) -> Option<String> {
        (**self).get_text()
    }
    fn set_text(&mut self, t: &str) {
        (**self).set_text(t)
    }
}

/// The system clipboard through `arboard`; opened per operation.
pub struct SystemClipboard;

impl LocalClipboard for SystemClipboard {
    fn get_text(&mut self) -> Option<String> {
        let mut c = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "clipboard: cannot open the local clipboard");
                return None;
            }
        };
        match c.get_text() {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::debug!(error = %e, "clipboard: no local text");
                None
            }
        }
    }
    fn set_text(&mut self, t: &str) {
        let result = arboard::Clipboard::new().and_then(|mut c| c.set_text(t.to_string()));
        match result {
            Ok(()) => tracing::debug!(chars = t.chars().count(), "clipboard: local clipboard set"),
            Err(e) => tracing::warn!(error = %e, "clipboard: cannot write the local clipboard"),
        }
    }
}
