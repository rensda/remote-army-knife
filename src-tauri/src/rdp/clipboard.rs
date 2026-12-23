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
//! loop then sends on the channel. The clipboard itself is used on a [`ClipboardThread`], whose
//! results go into the same queue.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp_cliprdr::CliprdrClient;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

/// Largest clipboard text per direction, in UTF-16 bytes.
pub const MAX_CLIP_BYTES: usize = 4 << 20;

/// How long a data request of the server may wait for the local clipboard. Only the paste on the
/// server waits for it, so a slow program has plenty of time; one that hangs has no more than this.
const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// Data requests that may wait at the same time. A server normally waits for each answer.
const MAX_REQUESTS: usize = 4;

pub use crate::desktop::clipboard::{ClipboardThread, LocalClipboard, SystemClipboard};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the session loop has to send: the messages of the backend and of the clipboard thread.
#[derive(Clone, Default)]
pub struct ClipQueue(Arc<Outbox>);

#[derive(Default)]
struct Outbox {
    out: Mutex<Out>,
    changed: Notify,
    closed: AtomicBool,
}

#[derive(Default)]
struct Out {
    messages: Vec<ClipboardMessage>,
    /// Data requests without an answer, the oldest first: number and time limit.
    requests: VecDeque<(u64, Instant)>,
    /// Number of the last request.
    asked: u64,
    /// The clipboard thread works on the requests, or is about to.
    answering: bool,
}

impl ClipQueue {
    fn push(&self, m: ClipboardMessage) {
        lock(&self.0.out).messages.push(m);
        self.0.changed.notify_one();
    }

    pub fn take(&self) -> Vec<ClipboardMessage> {
        std::mem::take(&mut lock(&self.0.out).messages)
    }

    /// Wait until there is something to send. This is also where a data request is refused that
    /// has reached its time limit.
    pub async fn ready(&self) {
        let limit = lock(&self.0.out).requests.front().map(|r| r.1);
        tokio::select! {
            _ = self.0.changed.notified() => {}
            _ = tokio::time::sleep_until(limit.unwrap_or_else(Instant::now)), if limit.is_some() => self.refuse_late(),
        }
    }

    fn refuse_late(&self) {
        let now = Instant::now();
        let late: Vec<u64> = lock(&self.0.out).requests.iter().filter(|r| r.1 <= now).map(|r| r.0).collect();
        for id in late {
            tracing::debug!("clipboard: the local clipboard did not answer in time");
            self.answer(id, None);
        }
    }

    /// The tab is closed: texts of the server stay out of the local clipboard from now on.
    pub fn close(&self) {
        self.0.closed.store(true, Ordering::SeqCst);
    }

    fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::SeqCst)
    }

    fn respond(&self, text: Option<&str>) {
        let response = text.map_or_else(OwnedFormatDataResponse::new_error, FormatDataResponse::new_unicode_string);
        self.push(ClipboardMessage::SendFormatData(response));
    }

    /// Take a data request of the server. `true`: the clipboard thread has to be sent to
    /// [`ClipQueue::next_request`].
    fn request(&self) -> bool {
        let mut out = lock(&self.0.out);
        if out.requests.len() >= MAX_REQUESTS {
            drop(out);
            self.respond(None);
            return false;
        }
        out.asked += 1;
        let id = out.asked;
        out.requests.push_back((id, Instant::now() + ANSWER_LIMIT));
        !std::mem::replace(&mut out.answering, true)
    }

    /// The oldest request without an answer.
    fn next_request(&self) -> Option<u64> {
        let mut out = lock(&self.0.out);
        let id = out.requests.front().map(|r| r.0);
        out.answering = id.is_some();
        id
    }

    /// Answer request `id`, or refuse it. Not if that has happened already.
    fn answer(&self, id: u64, text: Option<&str>) {
        let mut out = lock(&self.0.out);
        if out.requests.front().is_some_and(|r| r.0 == id) {
            out.requests.pop_front();
            drop(out);
            self.respond(text);
        }
    }
}

/// The CLIPRDR channel of a session.
pub fn channel(local: Box<dyn LocalClipboard>, queue: ClipQueue) -> CliprdrClient {
    CliprdrClient::new(Box::new(ClipBridge::new(local, queue)))
}

/// Hash of a clipboard text. RAK keeps this, not the text.
pub type TextHash = [u8; 32];

fn digest(t: &str) -> TextHash {
    Sha256::digest(t.as_bytes()).into()
}

/// The local text that may be offered: not empty and not a vault secret.
fn offerable_text(local: &mut (impl LocalClipboard + ?Sized), is_secret: fn(&str) -> bool) -> Option<String> {
    local.get_text().filter(|t| !t.is_empty() && !is_secret(t))
}

/// Look for local text to offer, for [`ClipBridge::offer`]. The UI has this done while the tab
/// has focus, and the caller has just checked that the text may be shared.
pub fn poll(local: &mut impl LocalClipboard) -> Option<TextHash> {
    let text = crate::clipboard::read_other_than_secret(|| local.get_text());
    text.filter(|t| !t.is_empty()).map(|t| digest(&t))
}

fn unicode_text() -> Vec<ClipboardFormat> {
    vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
}

/// Clipboard logic for one session. Keeps only a hash of the last text, not the text.
pub struct ClipBridge {
    local: ClipboardThread,
    queue: ClipQueue,
    texts: Arc<Mutex<Texts>>,
    /// A vault secret copied with "copy password" never leaves the machine (spec 9).
    is_secret: fn(&str) -> bool,
}

#[derive(Default)]
struct Texts {
    /// Hash of the text last announced to or received from the server (no echo).
    last: Option<TextHash>,
    /// Hash of the text we announced: the only text the server may fetch.
    announced: Option<TextHash>,
}

impl std::fmt::Debug for ClipBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClipBridge")
    }
}

ironrdp_core::impl_as_any!(ClipBridge);

impl ClipBridge {
    pub fn new(local: impl LocalClipboard + 'static, queue: ClipQueue) -> Self {
        Self::with_secret_check(local, queue, crate::clipboard::is_pending_secret)
    }

    pub fn with_secret_check(local: impl LocalClipboard + 'static, queue: ClipQueue, is_secret: fn(&str) -> bool) -> Self {
        ClipBridge { local: ClipboardThread::new(local), queue, texts: Arc::default(), is_secret }
    }

    /// Offer the text a [`poll`] found to the server if it is new. Not if the clipboard has
    /// changed since, by the user (perhaps to something the server must not get) or by the server.
    /// `next_poll` is dropped when that is decided: no other poll before, so offers do not pile up.
    pub fn offer(&mut self, polled: TextHash, next_poll: impl Send + 'static) {
        let last = lock(&self.texts).last;
        if last == Some(polled) {
            return;
        }
        let (texts, queue, is_secret) = (self.texts.clone(), self.queue.clone(), self.is_secret);
        self.local.run(move |local| {
            let _next_poll = next_poll;
            let Some(text) = offerable_text(local, is_secret).filter(|t| digest(t) == polled) else { return };
            let mut texts = lock(&texts);
            if texts.last != last {
                return; // The server has copied something meanwhile.
            }
            tracing::debug!(chars = text.chars().count(), "clipboard: announcing local text in a format list");
            *texts = Texts { last: Some(polled), announced: Some(polled) };
            queue.push(ClipboardMessage::SendInitiateCopy(unicode_text()));
        });
    }

    /// Answer the data requests in the queue, each with what the clipboard holds then. Only the
    /// text we announced (while the tab had focus) may leave the machine; the server must not
    /// read whatever was copied since, e.g. a password in another tab.
    fn answer_requests(&self) {
        let (texts, queue, is_secret) = (self.texts.clone(), self.queue.clone(), self.is_secret);
        self.local.run(move |local| {
            while let Some(id) = queue.next_request() {
                let text = offerable_text(local, is_secret)
                    .filter(|t| lock(&texts).announced == Some(digest(t)))
                    .filter(|t| t.encode_utf16().count() * 2 <= MAX_CLIP_BYTES);
                tracing::debug!(answered = text.is_some(), "clipboard: read for a data request");
                queue.answer(id, text.as_deref());
            }
        });
    }
}

impl CliprdrBackend for ClipBridge {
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
        let announced = lock(&self.texts).announced.is_some();
        tracing::debug!(announced, "clipboard: monitor ready, repeating the last format list");
        let formats = if announced { unicode_text() } else { Vec::new() };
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
        let announced = lock(&self.texts).announced.is_some();
        tracing::debug!(format = request.format.value(), announced, "clipboard: server data request");
        if request.format != ClipboardFormatId::CF_UNICODETEXT || !announced {
            self.queue.respond(None);
        } else if self.queue.request() {
            self.answer_requests();
        }
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        tracing::debug!(error = response.is_error(), bytes = response.data().len(), "clipboard: server data response");
        // + 2 for the terminating NUL
        if response.is_error() || response.data().len() > MAX_CLIP_BYTES + 2 || self.queue.is_closed() {
            return;
        }
        match response.to_unicode_string() {
            Ok(text) => {
                lock(&self.texts).last = Some(digest(&text));
                let queue = self.queue.clone();
                self.local.set_text(text, move || !queue.is_closed());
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
    pub struct FakeClip {
        pub text: Option<String>,
        sets: Vec<String>,
        pub reads: usize,
    }

    impl LocalClipboard for FakeClip {
        fn get_text(&mut self) -> Option<String> {
            self.reads += 1;
            self.text.clone()
        }
        fn set_text(&mut self, t: &str) {
            self.text = Some(t.to_string());
            self.sets.push(t.to_string());
        }
    }

    /// A test that holds the lock is a program that hangs.
    #[derive(Clone, Default)]
    struct SharedClip(Arc<Mutex<FakeClip>>);

    impl LocalClipboard for SharedClip {
        fn get_text(&mut self) -> Option<String> {
            lock(&self.0).get_text()
        }
        fn set_text(&mut self, t: &str) {
            lock(&self.0).set_text(t)
        }
    }

    /// A bridge and its clipboard, which a test sees once the clipboard thread has nothing to do.
    pub struct TestBridge {
        bridge: ClipBridge,
        clip: SharedClip,
    }

    impl std::ops::Deref for TestBridge {
        type Target = ClipBridge;
        fn deref(&self) -> &ClipBridge {
            &self.bridge
        }
    }

    impl std::ops::DerefMut for TestBridge {
        fn deref_mut(&mut self) -> &mut ClipBridge {
            &mut self.bridge
        }
    }

    impl TestBridge {
        pub fn local(&self) -> MutexGuard<'_, FakeClip> {
            self.bridge.local.wait();
            lock(&self.clip.0)
        }

        pub fn local_mut(&mut self) -> MutexGuard<'_, FakeClip> {
            self.local()
        }

        /// A poll the session gets to at once.
        pub fn poll(&mut self) {
            let text = offerable_text(&mut *self.local(), self.is_secret);
            if let Some(text) = text {
                self.offer(digest(&text), ());
            }
        }
    }

    /// The queue once the clipboard thread has nothing to do.
    pub struct TestQueue(ClipQueue, ClipboardThread);

    impl TestQueue {
        pub fn take(&self) -> Vec<ClipboardMessage> {
            self.1.wait();
            self.0.take()
        }
    }

    pub fn bridge(text: Option<&str>) -> (TestBridge, TestQueue) {
        bridge_with(text, crate::clipboard::is_pending_secret)
    }

    fn bridge_with(text: Option<&str>, is_secret: fn(&str) -> bool) -> (TestBridge, TestQueue) {
        let queue = ClipQueue::default();
        let clip = SharedClip::default();
        lock(&clip.0).text = text.map(String::from);
        let bridge = ClipBridge::with_secret_check(clip.clone(), queue.clone(), is_secret);
        let thread = bridge.local.clone();
        (TestBridge { bridge, clip }, TestQueue(queue, thread))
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
    fn server_text_stays_out_of_the_local_clipboard_after_the_close() {
        let (mut b, _q) = bridge(None);
        let clip = b.clip.clone();
        let hung = lock(&clip.0);
        b.on_format_data_response(FormatDataResponse::new_unicode_string("waits for the clipboard"));
        b.queue.close();
        b.on_format_data_response(FormatDataResponse::new_unicode_string("comes later"));
        drop(hung);
        // The first one was perhaps being written already.
        assert!(!b.local().sets.contains(&"comes later".to_string()));
        b.on_format_data_response(FormatDataResponse::new_unicode_string("comes last"));
        assert!(!b.local().sets.contains(&"comes last".to_string()));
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
        let (mut b, q) = bridge_with(Some("Tresor-Geheimnis"), |t| t == "Tresor-Geheimnis");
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
        let (mut b, q) = bridge_with(Some("Geheim"), |t| t == "Geheim-markiert");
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

    /// The runtime of a test with a clock that jumps to the next time limit.
    fn paused() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap()
    }

    #[test]
    fn a_data_request_is_refused_when_the_clipboard_hangs_for_too_long() {
        let (mut b, q) = bridge(Some("eins"));
        b.poll();
        let _ = q.take();
        let (rt, clip) = (paused(), b.clip.clone());
        let request = FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT };
        let hung = lock(&clip.0);
        rt.block_on(async {
            // Notified of the offer above.
            q.0.ready().await;
            let start = Instant::now();
            b.on_format_data_request(request.clone());
            q.0.ready().await;
            assert_eq!(start.elapsed(), ANSWER_LIMIT);
        });
        assert!(matches!(q.0.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        drop(hung);
        assert!(q.take().is_empty(), "one answer per request, so no text once the clipboard is there");
        rt.block_on(async { b.on_format_data_request(request) });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.to_unicode_string().unwrap() == "eins"));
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
    fn late_offer(meanwhile: impl FnOnce(&mut TestBridge)) -> (TestBridge, TestQueue) {
        let (mut b, q) = bridge(Some("eins"));
        let mut polled = None;
        // No poll finds anything while another test changes the marked secret.
        crate::clipboard::with_secret_for_test("Tresor-Kennwort", || polled = poll(&mut *b.local_mut()));
        meanwhile(&mut b);
        b.offer(polled.unwrap(), ());
        (b, q)
    }

    /// The 30 seconds of a copied password end between the read and the look at what it got.
    #[test]
    fn a_poll_does_not_take_a_secret_that_is_cleared_meanwhile_for_other_text() {
        struct Cleared;
        impl LocalClipboard for Cleared {
            fn get_text(&mut self) -> Option<String> {
                crate::clipboard::with_secret_for_test("Kopiertes-Kennwort", || {});
                Some("Kopiertes-Kennwort".into())
            }
            fn set_text(&mut self, _: &str) {}
        }
        assert_eq!(poll(&mut Cleared), None);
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
    use super::tests::bridge;
    use super::*;

    #[test]
    fn format_list_is_sent_even_without_local_text() {
        let (mut b, q) = bridge(None);
        b.on_request_format_list();
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendInitiateCopy(f)] if f.is_empty()));
    }

    #[test]
    fn data_request_only_answers_the_announced_text() {
        let (mut b, q) = bridge(Some("eins"));
        b.poll();
        let _ = q.take();
        b.local_mut().text = Some("secret copied in another tab".into());
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
    }

    #[test]
    fn data_request_without_any_announcement_is_refused() {
        let (mut b, q) = bridge(Some("x"));
        b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
        assert!(matches!(q.take().as_slice(), [ClipboardMessage::SendFormatData(r)] if r.is_error()));
        assert_eq!(b.local().reads, 0, "no need to read the clipboard");
    }
}
