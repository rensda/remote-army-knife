//! Changed rectangles to the canvas, with flow control: the UI acknowledges what it drew;
//! above [`FRAME_HIGH_WATER`] unacknowledged bytes only the changed area is remembered and
//! sent, from the then current image, once the UI has caught up. The same holds for a new
//! desktop size, and for many small packets (see [`crate::flow`]).

use crate::flow::Unacked;

/// Unacknowledged frame bytes before the core stops sending and only remembers changes.
pub const FRAME_HIGH_WATER: usize = 32 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    /// From IronRDP's inclusive rectangle, clamped to the image; `None` if nothing is left.
    pub fn from_inclusive(left: u16, top: u16, right: u16, bottom: u16, img_w: u16, img_h: u16) -> Option<Rect> {
        if left >= img_w || top >= img_h || right < left || bottom < top {
            return None;
        }
        let right = right.min(img_w - 1);
        let bottom = bottom.min(img_h - 1);
        Some(Rect { x: left, y: top, w: right - left + 1, h: bottom - top + 1 })
    }

    pub fn union(self, o: Rect) -> Rect {
        let x = self.x.min(o.x);
        let y = self.y.min(o.y);
        let r = (u32::from(self.x) + u32::from(self.w)).max(u32::from(o.x) + u32::from(o.w));
        let b = (u32::from(self.y) + u32::from(self.h)).max(u32::from(o.y) + u32::from(o.h));
        Rect { x, y, w: (r - u32::from(x)) as u16, h: (b - u32::from(y)) as u16 }
    }
}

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

/// Pixels to draw before other tasks get their turn: two 4K pictures, some 10 ms of work.
const PIXELS_PER_TURN: u64 = 2 * 3840 * 2160;

/// Lets other tasks run between large screen updates. A few bytes can stand for the whole
/// picture, so a session may have many of them to draw without waiting for the network.
#[derive(Default)]
pub struct Turn(u64);

impl Turn {
    /// Call it before drawing `pixels`.
    pub async fn draw(&mut self, pixels: u64) {
        self.0 += pixels;
        if self.0 >= PIXELS_PER_TURN {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// Flow control for frame packets (see module docs).
pub struct FrameSink {
    high_water: usize,
    unacked: Unacked,
    dirty: Option<Rect>,
    /// A new desktop size the UI has not been told yet.
    resize: Option<(u16, u16)>,
}

impl Default for FrameSink {
    fn default() -> Self {
        FrameSink::with_high_water(FRAME_HIGH_WATER)
    }
}

impl FrameSink {
    pub fn with_high_water(high_water: usize) -> Self {
        FrameSink { high_water, unacked: Unacked::default(), dirty: None, resize: None }
    }

    pub fn unacked(&self) -> usize {
        self.unacked.bytes()
    }

    /// The UI has more than half of what it may have still to draw.
    pub fn behind(&self) -> bool {
        !self.unacked.drained(self.high_water / 2)
    }

    fn send(&mut self, fb: &[u8], fb_width: u16, r: Rect, send: &mut impl FnMut(Vec<u8>)) {
        let p = rect_packet(fb, fb_width, r.x, r.y, r.w, r.h);
        self.unacked.sent(p.len());
        send(p);
    }

    fn send_marker(&mut self, (width, height): (u16, u16), send: &mut impl FnMut(Vec<u8>)) {
        let mut p = Vec::with_capacity(8);
        for v in [width, height, 0, 0] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        self.unacked.sent(p.len());
        send(p);
    }

    /// The image changed in `rect`.
    pub fn update(&mut self, fb: &[u8], fb_width: u16, rect: Rect, mut send: impl FnMut(Vec<u8>)) {
        if self.resize.is_none() && !self.unacked.full(self.high_water) {
            let r = self.dirty.take().map_or(rect, |d| d.union(rect));
            self.send(fb, fb_width, r, &mut send);
        } else {
            self.dirty = Some(self.dirty.map_or(rect, |d| d.union(rect)));
        }
    }

    /// The UI drew `bytes`. Sends the remembered size and area once it has caught up halfway.
    /// Returns the desktop size if the UI was told a new one.
    pub fn ack(&mut self, bytes: usize, fb: &[u8], fb_width: u16, mut send: impl FnMut(Vec<u8>)) -> Option<(u16, u16)> {
        self.unacked.ack(bytes);
        if self.behind() {
            return None;
        }
        let size = self.resize.take();
        if let Some(size) = size {
            self.send_marker(size, &mut send);
        }
        if let Some(d) = self.dirty.take() {
            self.send(fb, fb_width, d, &mut send);
        }
        size
    }

    /// Tell the UI, in order with the pixels, that the desktop now has this size: a packet
    /// with `w = h = 0` carrying the size in the `x`/`y` fields. Frames and events travel on
    /// different channels, so the size must not come only as an event. While the UI is behind,
    /// only the latest size is remembered; `true` if the packet went out now.
    pub fn resize_marker(&mut self, width: u16, height: u16, mut send: impl FnMut(Vec<u8>)) -> bool {
        if self.unacked.full(self.high_water) {
            self.resize = Some((width, height));
            return false;
        }
        self.resize = None;
        self.send_marker((width, height), &mut send);
        true
    }

    /// New desktop size: everything has to be drawn again.
    pub fn reset(&mut self, width: u16, height: u16) {
        self.dirty = (width > 0 && height > 0).then_some(Rect { x: 0, y: 0, w: width, h: height });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 4×2 image, pixel (x, y) = [x, y, 0, 255].
    fn image(w: u16, h: u16) -> Vec<u8> {
        let mut v = Vec::new();
        for y in 0..h {
            for x in 0..w {
                v.extend_from_slice(&[x as u8, y as u8, 0, 255]);
            }
        }
        v
    }

    fn header(p: &[u8]) -> (u16, u16, u16, u16) {
        let r = |i: usize| u16::from_le_bytes([p[i], p[i + 1]]);
        (r(0), r(2), r(4), r(6))
    }

    #[test]
    fn rect_packet_layout() {
        let fb = image(4, 2);
        let p = rect_packet(&fb, 4, 1, 0, 2, 2);
        assert_eq!(header(&p), (1, 0, 2, 2));
        assert_eq!(&p[8..], &[1, 0, 0, 255, 2, 0, 0, 255, 1, 1, 0, 255, 2, 1, 0, 255]);
    }

    #[test]
    fn rect_union_covers_both() {
        let a = Rect { x: 1, y: 1, w: 2, h: 2 };
        let b = Rect { x: 5, y: 0, w: 1, h: 1 };
        assert_eq!(a.union(b), Rect { x: 1, y: 0, w: 5, h: 3 });
    }

    #[test]
    fn rect_from_inclusive_is_clamped_to_image() {
        assert_eq!(Rect::from_inclusive(2, 1, 9, 9, 4, 2), Some(Rect { x: 2, y: 1, w: 2, h: 1 }));
        assert_eq!(Rect::from_inclusive(5, 0, 6, 1, 4, 2), None, "outside");
        assert_eq!(Rect::from_inclusive(3, 1, 2, 1, 4, 2), None, "inverted");
    }

    #[test]
    fn backpressure_merges_dirty_rects_and_flushes_on_ack() {
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let mut fb = image(4, 2);
        let mut sink = FrameSink::with_high_water(40);
        sink.update(&fb, 4, Rect { x: 0, y: 0, w: 4, h: 2 }, |p| sent.push(p)); // 8 + 32 bytes
        assert_eq!(sent.len(), 1);
        // At the high-water mark: nothing more goes out, the areas are merged.
        sink.update(&fb, 4, Rect { x: 0, y: 0, w: 1, h: 1 }, |p| sent.push(p));
        sink.update(&fb, 4, Rect { x: 2, y: 1, w: 1, h: 1 }, |p| sent.push(p));
        assert_eq!(sent.len(), 1);
        // The image changes meanwhile; the flush must carry the current pixels.
        fb[0] = 99;
        sink.ack(40, &fb, 4, |p| sent.push(p));
        assert_eq!(sent.len(), 2);
        assert_eq!(header(&sent[1]), (0, 0, 3, 2));
        assert_eq!(sent[1][8], 99);
        // Nothing dirty any more.
        sink.ack(sent[1].len(), &fb, 4, |p| sent.push(p));
        assert_eq!(sent.len(), 2);
    }

    #[test]
    fn ack_more_than_sent_does_not_underflow() {
        let mut sink = FrameSink::with_high_water(40);
        sink.ack(1_000, &[], 0, |_| panic!("nothing to send"));
        assert_eq!(sink.unacked(), 0);
    }

    #[test]
    fn reset_marks_whole_image_dirty() {
        let mut sent = Vec::new();
        let fb = image(4, 2);
        let mut sink = FrameSink::with_high_water(1);
        sink.update(&fb, 4, Rect { x: 0, y: 0, w: 1, h: 1 }, |p| sent.push(p));
        sink.reset(4, 2);
        sink.ack(usize::MAX, &fb, 4, |p| sent.push(p));
        assert_eq!(header(sent.last().unwrap()), (0, 0, 4, 2));
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;

    #[test]
    fn resize_marker_is_counted_and_shaped() {
        let mut sent = Vec::new();
        let mut sink = FrameSink::with_high_water(1 << 20);
        sink.resize_marker(1920, 1080, |p| sent.push(p));
        assert_eq!(sent, vec![vec![0x80, 0x07, 0x38, 0x04, 0, 0, 0, 0]]);
        assert_eq!(sink.unacked(), 8);
    }

    /// A server that changes the desktop size (or sends 1×1 updates) in a loop.
    #[test]
    fn tiny_packets_stop_while_the_ui_is_behind() {
        use crate::flow::MAX_MESSAGES;
        let mut sent = Vec::new();
        let fb = vec![7u8; 9 * 4];
        let mut sink = FrameSink::with_high_water(FRAME_HIGH_WATER);
        for i in 0..100_000u32 {
            let w = 1 + (i % 9) as u16;
            sink.resize_marker(w, 1, |p| sent.push(p));
            sink.reset(w, 1);
            sink.update(&fb, w, Rect { x: 0, y: 0, w: 1, h: 1 }, |p| sent.push(p));
        }
        assert_eq!(sent.len(), MAX_MESSAGES);
        assert!(sink.behind());
        // 99_999 % 9 = 0: the last size is 1×1. It comes first, then its picture.
        let drawn = sent.iter().map(Vec::len).sum();
        assert_eq!(sink.ack(drawn, &fb, 1, |p| sent.push(p)), Some((1, 1)));
        assert_eq!(sent[MAX_MESSAGES], vec![1, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(sent[MAX_MESSAGES + 1], vec![0, 0, 0, 0, 1, 0, 1, 0, 7, 7, 7, 7]);
        assert_eq!(sent.len(), MAX_MESSAGES + 2);
    }
}
