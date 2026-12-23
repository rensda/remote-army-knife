//! Text clipboard over CLIPRDR, both directions (spec 9). Only `CF_UNICODETEXT`, at most
//! [`MAX_CLIP_BYTES`] per direction. Text from the server goes straight into the local
//! clipboard (never through the UI). Local text is announced to the server when it changed
//! and sent only when the server asks for it (delayed rendering).
//!
//! The server decides how long the session waits for it. So what may be shared is decided when
//! the clipboard is polled ([`poll`]), not when the session gets to the poll: only the text
//! found then is ever offered ([`ClipBridge::offer`]) and sent.
//!
//! IronRDP's backend callbacks are synchronous; they only queue messages that the session
//! loop then sends on the channel.

use std::sync::{Arc, Mutex};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId,
};
use ironrdp_cliprdr::CliprdrClient;
use sha2::{Digest, Sha256};

/// Largest clipboard text per direction, in UTF-16 bytes.
pub const MAX_CLIP_BYTES: usize = 4 << 20;

pub use crate::desktop::clipboard::{LocalClipboard, SystemClipboard};

/// Messages the backend produced, for the session loop to send.
#[derive(Clone, Default)]
pub struct ClipQueue(Arc<Mutex<Vec<ClipboardMessage>>>);

impl ClipQueue {
    fn push(&self, m: ClipboardMessage) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(m);
    }

    pub fn take(&self) -> Vec<ClipboardMessage> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The clipboard backend of a session.
pub type SessionBridge = ClipBridge<Box<dyn LocalClipboard>>;

/// The CLIPRDR channel of a session.
pub fn channel(local: Box<dyn LocalClipboard>, queue: ClipQueue) -> CliprdrClient {
    CliprdrClient::new(Box::new(SessionBridge::new(local, queue)))
}

/// Hash of a clipboard text. RAK keeps this, not the text.
pub type TextHash = [u8; 32];

fn digest(t: &str) -> TextHash {
    Sha256::digest(t.as_bytes()).into()
}

/// The local text that may be offered: not empty and not a vault secret.
fn offerable_text(local: &mut impl LocalClipboard, is_secret: fn(&str) -> bool) -> Option<String> {
    local.get_text().filter(|t| !t.is_empty() && !is_secret(t))
}

/// Look for local text to offer, for [`ClipBridge::offer`]. The UI has this done while the tab
/// has focus, and the caller has just checked that the text may be shared.
pub fn poll(local: &mut impl LocalClipboard) -> Option<TextHash> {
    offerable_text(local, crate::clipboard::is_pending_secret).map(|t| digest(&t))
}

fn unicode_text() -> Vec<ClipboardFormat> {
    vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
}

/// Clipboard logic for one session. Keeps only a hash of the last text, not the text.
pub struct ClipBridge<L: LocalClipboard> {
    local: L,
    queue: ClipQueue,
    /// Hash of the text last announced to or received from the server (no echo).
    last: Option<TextHash>,
    /// Hash of the text we announced: the only text the server may fetch.
    announced: Option<TextHash>,
    /// A vault secret copied with "copy password" never leaves the machine (spec 9).
    is_secret: fn(&str) -> bool,
}

impl<L: LocalClipboard> std::fmt::Debug for ClipBridge<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClipBridge")
    }
}

impl<L: LocalClipboard + 'static> ironrdp_core::AsAny for ClipBridge<L> {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl<L: LocalClipboard> ClipBridge<L> {
    pub fn new(local: L, queue: ClipQueue) -> Self {
        Self::with_secret_check(local, queue, crate::clipboard::is_pending_secret)
    }

    pub fn with_secret_check(local: L, queue: ClipQueue, is_secret: fn(&str) -> bool) -> Self {
        ClipBridge { local, queue, last: None, announced: None, is_secret }
    }

    fn offerable_text(&mut self) -> Option<String> {
        offerable_text(&mut self.local, self.is_secret)
    }

    #[cfg(test)]
    fn local(&self) -> &L {
        &self.local
    }

    #[cfg(test)]
    fn local_mut(&mut self) -> &mut L {
        &mut self.local
    }

    /// A poll the session gets to at once.
    #[cfg(test)]
    fn poll(&mut self) {
        if let Some(text) = self.offerable_text() {
            self.offer(digest(&text));
        }
    }

    /// Offer the text a [`poll`] found to the server if it is new. Not if the clipboard has
    /// changed since, by the user (perhaps to something the server must not get) or by the server.
    pub fn offer(&mut self, polled: TextHash) {
        if self.last == Some(polled) {
            return;
        }
        let Some(text) = self.offerable_text().filter(|t| digest(t) == polled) else { return };
        tracing::debug!(chars = text.chars().count(), "clipboard: announcing local text in a format list");
        self.last = Some(polled);
        self.announced = Some(polled);
        self.queue.push(ClipboardMessage::SendInitiateCopy(unicode_text()));
    }
}

impl<L: LocalClipboard + 'static> CliprdrBackend for ClipBridge<L> {
    fn temporary_directory(&self) -> &str {
        ""
    }

    /// Text only: no file transfer, no locking.
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }

    /// The format list already went out with `on_request_format_list`.
    fn on_ready(&mut self) {}

    /// Monitor Ready. The server decides when it comes (it may hold back the first one and
    /// send it at any time, also again), so it never reads the local clipboard: it repeats
    /// what a focused poll offered before, or sends an empty format list. A format list must
    /// go out even when there is nothing to offer: the channel only becomes ready after the
    /// first one. The focused poll then offers the local text.
    fn on_request_format_list(&mut self) {
        tracing::debug!(announced = self.announced.is_some(), "clipboard: monitor ready, repeating the last format list");
        let formats = if self.announced.is_some() { unicode_text() } else { Vec::new() };
        self.queue.push(ClipboardMessage::SendInitiateCopy(formats));
    }

    fn on_format_list_response(&mut self, ok: bool) {
        tracing::debug!(ok, "clipboard: server answered our format list");
    }

    fn on_process_negotiated_capabilities(&mut self, _capabilities: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let ids: Vec<u32> = available_formats.iter().map(|f| f.id.value()).collect();
        let text = available_formats.iter().any(|f| f.id == ClipboardFormatId::CF_UNICODETEXT);
        tracing::debug!(formats = ?ids, text, "clipboard: server format list (remote copy)");
        if text {
            self.queue.push(ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        // Only the text we announced (while the tab had focus) may leave the machine; the
        // server must not read whatever was copied since, e.g. a password in another tab.
        let text = (request.format == ClipboardFormatId::CF_UNICODETEXT)
            .then(|| self.offerable_text())
            .flatten()
            .filter(|t| self.announced.is_some() && self.announced == Some(digest(t)))
            .filter(|t| t.encode_utf16().count() * 2 <= MAX_CLIP_BYTES);
        tracing::debug!(
            format = request.format.value(),
            answered = text.is_some(),
            announced = self.announced.is_some(),
            "clipboard: server data request"
        );
        let response = match text {
            Some(t) => FormatDataResponse::new_unicode_string(&t),
            None => FormatDataResponse::new_error(),
        };
        self.queue.push(ClipboardMessage::SendFormatData(response));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        tracing::debug!(error = response.is_error(), bytes = response.data().len(), "clipboard: server data response");
        // + 2 for the terminating NUL
        if response.is_error() || response.data().len() > MAX_CLIP_BYTES + 2 {
            return;
        }
        match response.to_unicode_string() {
            Ok(text) => {
                self.last = Some(digest(&text));
                self.local.set_text(&text);
            }
            Err(e) => tracing::debug!(error = %e, "clipboard: server text is not valid UTF-16"),
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeClip {
        text: Option<String>,
        sets: Vec<String>,
    }

    impl LocalClipboard for FakeClip {
        fn get_text(&mut self) -> Option<String> {
            self.text.clone()
        }
        fn set_text(&mut self, t: &str) {
            self.text = Some(t.to_string());
            self.sets.push(t.to_string());
        }
    }

    fn bridge(text: Option<&str>) -> (ClipBridge<FakeClip>, ClipQueue) {
        let q = ClipQueue::default();
        let b = ClipBridge::new(FakeClip { text: text.map(String::from), sets: Vec::new() }, q.clone());
        (b, q)
    }

    fn unicode() -> Vec<ClipboardFormat> {
        vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
    }

    #[test]
    fn remote_copy_of_text_requests_it() {
        let (mut b, q) = bridge(None);
        b.on_remote_copy(&unicode());
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiatePaste(id)] if *id == ClipboardFormatId::CF_UNICODETEXT));
        b.on_remote_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_DIB)]);
        assert!(q.take().is_empty(), "no text, nothing requested");
    }

    #[test]
    fn server_text_lands_in_local_clipboard() {
        let (mut b, _q) = bridge(None);
        b.on_format_data_response(FormatDataResponse::new_unicode_string("hallo"));
        assert_eq!(b.local().sets, vec!["hallo"]);
    }

    #[test]
    fn server_text_over_limit_is_dropped() {
        let (mut b, _q) = bridge(None);
        let big = "x".repeat(MAX_CLIP_BYTES / 2 + 1);
        b.on_format_data_response(FormatDataResponse::new_unicode_string(&big));
        assert!(b.local().sets.is_empty());
        b.on_format_data_response(FormatDataResponse::new_error());
        assert!(b.local().sets.is_empty());
    }

    #[test]
    fn rdp_clipboard_never_offers_pending_secret() {
        let q = ClipQueue::default();
        let clip = FakeClip { text: Some("Tresor-Geheimnis".into()), sets: Vec::new() };
        let mut b = ClipBridge::with_secret_check(clip, q.clone(), |t| t == "Tresor-Geheimnis");
        b.on_request_format_list();
        assert!(
            matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()),
            "forced announce offers nothing"
        );
        b.poll();
        assert!(q.take().is_empty(), "the secret is never announced");
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        // once the clipboard holds normal text again, it is offered as before
        b.local_mut().text = Some("normal".into());
        b.poll();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()));
    }

    #[test]
    fn a_secret_copied_after_the_announce_is_not_sent() {
        let q = ClipQueue::default();
        let clip = FakeClip { text: Some("Geheim".into()), sets: Vec::new() };
        let mut b = ClipBridge::with_secret_check(clip, q.clone(), |t| t == "Geheim-markiert");
        b.poll();
        q.take();
        // the announced text later becomes the pending secret (same text copied via "copy password")
        b.is_secret = |t| t == "Geheim";
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn local_change_is_announced_once() {
        let (mut b, q) = bridge(Some("eins"));
        b.poll();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()));
        b.poll();
        assert!(q.take().is_empty(), "unchanged");
        b.local_mut().text = Some("zwei".into());
        b.poll();
        assert_eq!(q.take().len(), 1);
        b.local_mut().text = None;
        b.poll();
        assert!(q.take().is_empty(), "empty clipboard is not announced");
    }

    #[test]
    fn text_from_server_is_not_echoed_back() {
        let (mut b, q) = bridge(None);
        b.on_format_data_response(FormatDataResponse::new_unicode_string("vom Server"));
        b.poll();
        assert!(q.take().is_empty());
    }

    #[test]
    fn data_request_sends_current_text_or_error() {
        let (mut b, q) = bridge(Some("Grüße 👋"));
        b.poll();
        let _ = q.take();
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        match q.take().as_slice() {
            [ClipboardMessage::SendFormatData(r)] => {
                assert!(!r.is_error());
                assert_eq!(r.to_unicode_string().unwrap(), "Grüße 👋");
            }
            other => panic!("{other:?}"),
        }
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_DIB });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        b.local_mut().text = Some("y".repeat(MAX_CLIP_BYTES / 2 + 1));
        b.poll();
        let _ = q.take();
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn utf16_roundtrip_with_umlauts_and_emoji() {
        let (mut b, _q) = bridge(None);
        b.on_format_data_response(FormatDataResponse::new_unicode_string("Grüße 👋\r\nzweite Zeile"));
        assert_eq!(b.local().sets, vec!["Grüße 👋\r\nzweite Zeile"]);
    }

    #[test]
    fn server_asking_for_format_list_announces_current_text() {
        let (mut b, q) = bridge(Some("x"));
        b.poll();
        let _ = q.take();
        b.on_request_format_list();
        assert!(
            matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()),
            "announced again even though unchanged"
        );
    }

    #[test]
    fn first_monitor_ready_offers_nothing_until_the_focused_poll() {
        let (mut b, q) = bridge(Some("beim Verbinden"));
        b.on_request_format_list();
        assert!(
            matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()),
            "a format list goes out, but monitor ready does not read the clipboard"
        );
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        // the tab has focus: the poll offers the text
        b.poll();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        match q.take().as_slice() {
            [ClipboardMessage::SendFormatData(r)] => assert_eq!(r.to_unicode_string().unwrap(), "beim Verbinden"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn first_monitor_ready_after_a_focused_poll_repeats_the_offer() {
        let (mut b, q) = bridge(Some("beim Verbinden"));
        b.poll();
        let _ = q.take();
        b.on_request_format_list();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if !r.is_error()));
    }

    #[test]
    fn late_first_monitor_ready_without_poll_does_not_read_the_clipboard() {
        // the server holds back monitor ready; meanwhile the tab never had focus
        let (mut b, q) = bridge(None);
        b.local_mut().text = Some("Passwort".into());
        b.on_request_format_list();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn repeated_monitor_ready_does_not_expose_text_copied_without_focus() {
        let (mut b, q) = bridge(Some("eins"));
        b.poll();
        b.on_request_format_list();
        let _ = q.take();
        // copied in another app while the tab had no focus (no poll)
        b.local_mut().text = Some("Passwort aus anderem Programm".into());
        b.on_request_format_list();
        assert!(
            matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()),
            "repeats the earlier offer, it does not announce the new text"
        );
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        // with focus again, the poll offers it as usual
        b.poll();
        assert_eq!(q.take().len(), 1);
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if !r.is_error()));
    }

    #[test]
    fn late_first_monitor_ready_does_not_read_text_copied_without_focus() {
        let (mut b, q) = bridge(Some("eins"));
        b.poll();
        let _ = q.take();
        b.local_mut().text = Some("Passwort".into());
        b.on_request_format_list();
        let _ = q.take();
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    /// A poll the session gets to only later: it found "eins", and then `meanwhile` happened.
    fn late_offer(meanwhile: impl FnOnce(&mut ClipBridge<FakeClip>)) -> (ClipBridge<FakeClip>, ClipQueue) {
        let (mut b, q) = bridge(Some("eins"));
        let polled = poll(b.local_mut()).unwrap();
        meanwhile(&mut b);
        b.offer(polled);
        (b, q)
    }

    #[test]
    fn a_late_poll_offers_the_text_it_found() {
        let (mut b, q) = late_offer(|_| {});
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f == &unicode()));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.to_unicode_string().unwrap() == "eins"));
    }

    #[test]
    fn a_late_poll_does_not_offer_text_copied_since() {
        let (mut b, q) = late_offer(|b| b.local_mut().text = Some("Passwort".into()));
        assert!(q.take().is_empty());
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn a_late_poll_does_not_take_the_clipboard_back_from_the_server() {
        let (_b, q) = late_offer(|b| b.on_format_data_response(FormatDataResponse::new_unicode_string("vom Server")));
        assert!(q.take().is_empty());
    }

    #[test]
    fn a_late_poll_does_not_offer_a_text_that_is_a_vault_secret_by_now() {
        let (_b, q) = late_offer(|b| b.is_secret = |t| t == "eins");
        assert!(q.take().is_empty());
    }

    #[test]
    fn repeated_monitor_ready_without_earlier_offer_offers_nothing() {
        let (mut b, q) = bridge(None);
        b.on_request_format_list();
        let _ = q.take();
        b.local_mut().text = Some("später kopiert".into());
        b.on_request_format_list();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    struct Clip(Option<String>);
    impl LocalClipboard for Clip {
        fn get_text(&mut self) -> Option<String> {
            self.0.clone()
        }
        fn set_text(&mut self, t: &str) {
            self.0 = Some(t.to_string());
        }
    }

    #[test]
    fn format_list_is_sent_even_without_local_text() {
        let q = ClipQueue::default();
        let mut b = ClipBridge::new(Clip(None), q.clone());
        b.on_request_format_list();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()));
    }

    #[test]
    fn data_request_only_answers_the_announced_text() {
        let q = ClipQueue::default();
        let mut b = ClipBridge::new(Clip(Some("eins".into())), q.clone());
        b.poll();
        let _ = q.take();
        b.local_mut().0 = Some("secret copied in another tab".into());
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn data_request_without_any_announcement_is_refused() {
        let q = ClipQueue::default();
        let mut b = ClipBridge::new(Clip(Some("x".into())), q.clone());
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }
}
