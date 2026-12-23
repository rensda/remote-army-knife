//! The clipboard diagnostic log (RM_RDP_LOG) shows the flow but never clipboard content.
//! Own test binary: a global log subscriber must not race with other tests.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId, FormatDataRequest, FormatDataResponse};
use remote_manager_lib::rdp::clipboard::{poll, ClipBridge, ClipQueue, LocalClipboard};

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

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
fn log_shows_the_flow_but_never_the_text() {
    let buf = Buf::default();
    let w = buf.clone();
    tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG).with_writer(move || w.clone()).with_ansi(false).init();
    let log = || String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    // The local text is read on another thread.
    let wait_for = |part: &str| {
        let start = Instant::now();
        while !log().contains(part) {
            assert!(start.elapsed() < Duration::from_secs(10), "no {part:?}: {}", log());
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let clip = || Clip(Some("Geheim-Local-123".into()));
    let mut b = ClipBridge::new(clip(), ClipQueue::default());
    b.on_request_format_list();
    b.offer(poll(&mut clip()).unwrap(), ());
    wait_for("announcing local text");
    b.on_format_data_request(FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT });
    wait_for("answered=true");
    b.on_remote_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]);
    b.on_format_data_response(FormatDataResponse::new_unicode_string("Geheim-Remote-456"));
    let log = log();
    assert!(log.contains("format list"), "{log}");
    assert!(log.contains("data request"), "{log}");
    assert!(log.contains("data response"), "{log}");
    assert!(!log.contains("Geheim"), "content must never be logged: {log}");
}
