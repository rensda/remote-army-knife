//! Frame packets for the canvas and a once-per-second throughput report.

use std::time::Instant;

use tauri::ipc::Channel;

/// `[x u16][y u16][w u16][h u16]` (little endian) followed by `w*h` RGBA pixels taken from
/// a full framebuffer of `fb_width` pixels per row.
pub fn rect_packet(fb: &[u8], fb_width: u16, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let stride = usize::from(fb_width) * 4;
    let row = usize::from(w) * 4;
    let mut out = Vec::with_capacity(8 + row * usize::from(h));
    for v in [x, y, w, h] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for r in 0..usize::from(h) {
        let start = (usize::from(y) + r) * stride + usize::from(x) * 4;
        out.extend_from_slice(&fb[start..start + row]);
    }
    out
}

pub struct Stats {
    status: Channel<String>,
    label: &'static str,
    since: Instant,
    rects: u32,
    bytes: usize,
}

impl Stats {
    pub fn new(status: Channel<String>, label: &'static str) -> Stats {
        Stats { status, label, since: Instant::now(), rects: 0, bytes: 0 }
    }

    pub fn frame(&mut self, bytes: usize) {
        self.rects += 1;
        self.bytes += bytes;
        let elapsed = self.since.elapsed();
        if elapsed.as_millis() >= 1000 {
            let secs = elapsed.as_secs_f64();
            let _ = self.status.send(format!(
                "{}: {:.0} rects/s, {:.1} MB/s to the UI",
                self.label,
                f64::from(self.rects) / secs,
                self.bytes as f64 / secs / 1e6
            ));
            self.since = Instant::now();
            self.rects = 0;
            self.bytes = 0;
        }
    }
}
