//! The framebuffer (RGBA for the canvas) and the encodings we accept: Raw, CopyRect and
//! ZRLE. ZRLE uses one zlib stream for the whole connection; every rectangle's output is
//! bounded by what its tiles can legitimately need.

use flate2::{Decompress, FlushDecompress, Status};

use super::proto::{check_rect, check_size, PixelFormat, ProtoError, RectHeader};

const TILE: usize = 64;

/// The remote screen as RGBA (alpha always 255).
pub struct Framebuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

impl Framebuffer {
    pub fn new(width: u16, height: u16) -> Self {
        let mut fb = Framebuffer { width: 0, height: 0, rgba: Vec::new() };
        fb.resize(width, height);
        fb
    }

    /// New size; the content is cleared (the caller asks for a full update).
    pub fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
        let len = usize::from(width) * usize::from(height) * 4;
        self.rgba.clear();
        // The same memory again, unless it is too small or far too large. Then the old picture
        // goes first: together they could take half a gigabyte.
        if !(len..=2 * len).contains(&self.rgba.capacity()) {
            self.rgba = Vec::new();
        }
        self.rgba.reserve_exact(len);
        while self.rgba.len() < len {
            match self.rgba.len() {
                0 => self.rgba.extend_from_slice(&[0, 0, 0, 255]),
                n => self.rgba.extend_from_within(..n.min(len - n)),
            }
        }
    }

    fn put(&mut self, x: usize, y: usize, px: [u8; 4]) {
        let i = (y * usize::from(self.width) + x) * 4;
        self.rgba[i..i + 4].copy_from_slice(&px);
    }
}

/// Copy a rectangle from (`src_x`, `src_y`); overlapping areas are copied correctly.
pub fn copy_rect(fb: &mut Framebuffer, r: &RectHeader, src_x: u16, src_y: u16) -> Result<(), ProtoError> {
    check_rect(r, fb.width, fb.height)?;
    check_rect(&RectHeader { x: src_x, y: src_y, ..*r }, fb.width, fb.height)?;
    let stride = usize::from(fb.width) * 4;
    let row = usize::from(r.w) * 4;
    let (h, down) = (usize::from(r.h), r.y > src_y);
    for i in 0..h {
        // Downwards the last row goes first: a row must be read before it is overwritten.
        let dy = if down { h - 1 - i } else { i };
        let at = |x: u16, y: u16| (usize::from(y) + dy) * stride + usize::from(x) * 4;
        let src = at(src_x, src_y);
        fb.rgba.copy_within(src..src + row, at(r.x, r.y));
    }
    Ok(())
}

/// Pixel decoding for one connection (pixel format + the shared ZRLE zlib stream).
pub struct Decoder {
    pf: PixelFormat,
    zlib: Decompress,
}

/// A bounded reader over inflated ZRLE data.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], ProtoError> {
        let end = self.i.checked_add(n).filter(|&e| e <= self.b.len()).ok_or(ProtoError::TooLarge("truncated ZRLE data"))?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn byte(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }
    /// ZRLE run length: bytes of 255 add up, the last one ends; +1.
    fn run(&mut self) -> Result<usize, ProtoError> {
        let mut n = 1usize;
        loop {
            let b = self.byte()?;
            n += usize::from(b);
            if b != 255 {
                return Ok(n);
            }
        }
    }
}

impl Decoder {
    pub fn pixel_format(&self) -> PixelFormat {
        self.pf
    }

    pub fn new(pf: PixelFormat) -> Self {
        Decoder { pf, zlib: Decompress::new(true) }
    }

    fn rgba(&self, v: u32) -> [u8; 4] {
        let c = |shift: u8, max: u16| -> u8 {
            let max = u32::from(max.max(1));
            (((v >> shift) & max) * 255 / max) as u8
        };
        [
            c(self.pf.red_shift, self.pf.red_max),
            c(self.pf.green_shift, self.pf.green_max),
            c(self.pf.blue_shift, self.pf.blue_max),
            255,
        ]
    }

    /// A little-endian pixel of `n` bytes.
    fn pixel(&self, b: &[u8]) -> [u8; 4] {
        let v = b.iter().rev().fold(0u32, |acc, &x| (acc << 8) | u32::from(x));
        self.rgba(v)
    }

    /// ZRLE "compressed pixel": 3 bytes for 32 bpp true colour that fits into 24 bits.
    fn cpixel_len(&self) -> usize {
        let pf = &self.pf;
        let fits = |max: u16, shift: u8| (u32::from(max) << shift) <= 0x00ff_ffff;
        if pf.bpp == 32
            && pf.true_colour
            && pf.depth <= 24
            && fits(pf.red_max, pf.red_shift)
            && fits(pf.green_max, pf.green_shift)
            && fits(pf.blue_max, pf.blue_shift)
        {
            3
        } else {
            self.pf.bytes_per_pixel()
        }
    }

    pub fn raw(&self, fb: &mut Framebuffer, r: &RectHeader, data: &[u8]) -> Result<(), ProtoError> {
        check_rect(r, fb.width, fb.height)?;
        let bpp = self.pf.bytes_per_pixel();
        if data.len() != usize::from(r.w) * usize::from(r.h) * bpp {
            return Err(ProtoError::TooLarge("raw rectangle length"));
        }
        for (i, p) in data.chunks_exact(bpp).enumerate() {
            let (dx, dy) = (i % usize::from(r.w), i / usize::from(r.w));
            fb.put(usize::from(r.x) + dx, usize::from(r.y) + dy, self.pixel(p));
        }
        Ok(())
    }

    /// Inflate one rectangle's ZRLE data, at most `cap` bytes.
    fn inflate(&mut self, compressed: &[u8], cap: usize) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(cap.min(1 << 20));
        let mut input = compressed;
        loop {
            if out.len() == out.capacity() {
                if out.capacity() >= cap {
                    return Err(ProtoError::TooLarge("inflated ZRLE data"));
                }
                out.reserve((out.capacity() * 2).min(cap) - out.len());
            }
            let (before, len) = (self.zlib.total_in(), out.len());
            let status = self
                .zlib
                .decompress_vec(input, &mut out, FlushDecompress::Sync)
                .map_err(|_| ProtoError::Unsupported("ZRLE zlib data"))?;
            let used = (self.zlib.total_in() - before) as usize;
            input = &input[used..];
            // The end is a call that has room and still neither takes nor gives anything. Less
            // will not do: which zlib flate2 uses depends on what other crates ask for, and
            // miniz_oxide keeps back output for calls of its own that take no input.
            if status == Status::StreamEnd || (used == 0 && out.len() == len && len < out.capacity()) {
                return Ok(out);
            }
        }
    }

    pub fn zrle(&mut self, fb: &mut Framebuffer, r: &RectHeader, compressed: &[u8]) -> Result<(), ProtoError> {
        check_rect(r, fb.width, fb.height)?;
        check_size(r.w.max(1), r.h.max(1))?;
        let cp = self.cpixel_len();
        let (w, h) = (usize::from(r.w), usize::from(r.h));
        let tiles = w.div_ceil(TILE) * h.div_ceil(TILE);
        // Worst legitimate case per pixel: a plain-RLE run per pixel (cpixel + 1 length byte);
        // per tile: sub-encoding byte and a 127-entry palette.
        let cap = w * h * (cp + 1) + tiles * (1 + 127 * cp) + 64;
        let data = self.inflate(compressed, cap)?;
        let mut cur = Cursor { b: &data, i: 0 };
        for ty in (0..h).step_by(TILE) {
            for tx in (0..w).step_by(TILE) {
                let (tw, th) = ((w - tx).min(TILE), (h - ty).min(TILE));
                let pixels = self.tile(&mut cur, tw, th, cp)?;
                for (i, p) in pixels.into_iter().enumerate() {
                    fb.put(usize::from(r.x) + tx + i % tw, usize::from(r.y) + ty + i / tw, p);
                }
            }
        }
        Ok(())
    }

    fn tile(&self, cur: &mut Cursor<'_>, tw: usize, th: usize, cp: usize) -> Result<Vec<[u8; 4]>, ProtoError> {
        let n = tw * th;
        let sub = cur.byte()?;
        let palette = |cur: &mut Cursor<'_>, size: usize| -> Result<Vec<[u8; 4]>, ProtoError> {
            (0..size).map(|_| Ok(self.pixel(cur.take(cp)?))).collect()
        };
        match sub {
            0 => (0..n).map(|_| Ok(self.pixel(cur.take(cp)?))).collect(),
            1 => Ok(vec![self.pixel(cur.take(cp)?); n]),
            2..=16 => {
                let pal = palette(cur, usize::from(sub))?;
                let bits = match sub {
                    2 => 1,
                    3..=4 => 2,
                    _ => 4,
                };
                let mut out = Vec::with_capacity(n);
                for _ in 0..th {
                    let row = cur.take((tw * bits).div_ceil(8))?;
                    for x in 0..tw {
                        let bit = x * bits;
                        let idx = (row[bit / 8] >> (8 - bits - bit % 8)) & ((1 << bits) - 1);
                        out.push(*pal.get(usize::from(idx)).ok_or(ProtoError::OutOfBounds)?);
                    }
                }
                Ok(out)
            }
            128 => {
                let mut out = Vec::with_capacity(n);
                while out.len() < n {
                    let p = self.pixel(cur.take(cp)?);
                    let run = cur.run()?;
                    if out.len() + run > n {
                        return Err(ProtoError::OutOfBounds);
                    }
                    out.extend(std::iter::repeat_n(p, run));
                }
                Ok(out)
            }
            130..=255 => {
                let pal = palette(cur, usize::from(sub - 128))?;
                let mut out = Vec::with_capacity(n);
                while out.len() < n {
                    let b = cur.byte()?;
                    let p = *pal.get(usize::from(b & 0x7f)).ok_or(ProtoError::OutOfBounds)?;
                    let run = if b & 0x80 != 0 { cur.run()? } else { 1 };
                    if out.len() + run > n {
                        return Err(ProtoError::OutOfBounds);
                    }
                    out.extend(std::iter::repeat_n(p, run));
                }
                Ok(out)
            }
            _ => Err(ProtoError::Unsupported("ZRLE sub-encoding")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vnc::proto::{PixelFormat, RectHeader};
    use flate2::{Compress, Compression, FlushCompress};

    fn rect(x: u16, y: u16, w: u16, h: u16) -> RectHeader {
        RectHeader { x, y, w, h, encoding: 0 }
    }

    fn px(fb: &Framebuffer, x: usize, y: usize) -> [u8; 4] {
        let i = (y * usize::from(fb.width) + x) * 4;
        fb.rgba[i..i + 4].try_into().unwrap()
    }

    /// One ZRLE segment as a server sends it (sync flush on a shared stream).
    fn zlib(c: &mut Compress, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() * 2 + 64);
        c.compress_vec(data, &mut out, FlushCompress::Sync).unwrap();
        out
    }

    /// High-quality CPIXEL: 3 bytes R, G, B.
    fn cp(r: u8, g: u8, b: u8) -> [u8; 3] {
        [r, g, b]
    }

    #[test]
    fn raw_32bpp_and_16bpp_to_rgba() {
        let mut fb = Framebuffer::new(4, 2);
        let d = Decoder::new(PixelFormat::high());
        let data = [10, 20, 30, 0, 40, 50, 60, 0];
        d.raw(&mut fb, &rect(1, 1, 2, 1), &data).unwrap();
        assert_eq!(px(&fb, 1, 1), [10, 20, 30, 255]);
        assert_eq!(px(&fb, 2, 1), [40, 50, 60, 255]);
        assert_eq!(px(&fb, 0, 0), [0, 0, 0, 255]);
        let low = Decoder::new(PixelFormat::low());
        // RGB565: pure red = 0xF800, little endian
        low.raw(&mut fb, &rect(0, 0, 1, 1), &[0x00, 0xF8]).unwrap();
        assert_eq!(px(&fb, 0, 0), [255, 0, 0, 255]);
        assert!(d.raw(&mut fb, &rect(0, 0, 2, 1), &data[..7]).is_err(), "wrong length");
    }

    #[test]
    fn copy_rect_overlapping_moves_correctly() {
        let mut fb = Framebuffer::new(4, 1);
        let d = Decoder::new(PixelFormat::high());
        d.raw(&mut fb, &rect(0, 0, 4, 1), &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]).unwrap();
        copy_rect(&mut fb, &rect(1, 0, 3, 1), 0, 0).unwrap();
        let reds: Vec<u8> = (0..4).map(|x| px(&fb, x, 0)[0]).collect();
        assert_eq!(reds, vec![1, 1, 2, 3]);
    }

    /// Every way two 3×3 areas can overlap in a 6×6 picture, against a copy through a second one.
    #[test]
    fn copy_rect_overlapping_in_any_direction_moves_correctly() {
        for i in 0..4u32.pow(4) {
            let [x, y, sx, sy] = [0, 1, 2, 3].map(|n| (i / 4u32.pow(n) % 4) as u16);
            let mut fb = Framebuffer::new(6, 6);
            fb.rgba.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
            let mut want = Framebuffer { rgba: fb.rgba.clone(), ..fb };
            for (dx, dy) in (0..9).map(|n| (n % 3, n / 3)) {
                want.put(usize::from(x + dx), usize::from(y + dy), px(&fb, usize::from(sx + dx), usize::from(sy + dy)));
            }
            copy_rect(&mut fb, &rect(x, y, 3, 3), sx, sy).unwrap();
            assert!(fb.rgba == want.rgba, "from {sx},{sy} to {x},{y}");
        }
    }

    #[test]
    fn copy_rect_source_outside_is_rejected() {
        let mut fb = Framebuffer::new(4, 2);
        assert!(copy_rect(&mut fb, &rect(0, 0, 2, 2), 3, 0).is_err());
        assert!(copy_rect(&mut fb, &rect(0, 0, 2, 2), 0, 1).is_err());
    }

    #[test]
    fn zrle_solid_tile() {
        let mut fb = Framebuffer::new(8, 8);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![1];
        t.extend_from_slice(&cp(9, 8, 7));
        d.zrle(&mut fb, &rect(0, 0, 8, 8), &zlib(&mut c, &t)).unwrap();
        assert_eq!(px(&fb, 7, 7), [9, 8, 7, 255]);
    }

    #[test]
    fn zrle_raw_tile_32bpp_cpixel_3_bytes() {
        let mut fb = Framebuffer::new(2, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![0];
        t.extend_from_slice(&cp(1, 2, 3));
        t.extend_from_slice(&cp(4, 5, 6));
        d.zrle(&mut fb, &rect(0, 0, 2, 1), &zlib(&mut c, &t)).unwrap();
        assert_eq!(px(&fb, 1, 0), [4, 5, 6, 255]);
    }

    #[test]
    fn zrle_packed_palette_4_colours() {
        // 4 colours → 2 bits per pixel; 3 pixels in one row → 1 byte (padded).
        let mut fb = Framebuffer::new(3, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![4];
        for v in [10, 20, 30, 40] {
            t.extend_from_slice(&cp(v, 0, 0));
        }
        t.push(0b11_01_10_00); // indices 3, 1, 2 (MSB first)
        d.zrle(&mut fb, &rect(0, 0, 3, 1), &zlib(&mut c, &t)).unwrap();
        let reds: Vec<u8> = (0..3).map(|x| px(&fb, x, 0)[0]).collect();
        assert_eq!(reds, vec![40, 20, 30]);
    }

    #[test]
    fn zrle_plain_rle() {
        let mut fb = Framebuffer::new(300, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        // tiles are 64 wide: 5 tiles (64*4 + 44); each tile one run.
        let mut data = Vec::new();
        for w in [64usize, 64, 64, 64, 44] {
            data.push(128);
            data.extend_from_slice(&cp(7, 7, 7));
            // run length w: (w - 1) as 255-chunks + rest
            let mut n = w - 1;
            while n >= 255 {
                data.push(255);
                n -= 255;
            }
            data.push(n as u8);
        }
        d.zrle(&mut fb, &rect(0, 0, 300, 1), &zlib(&mut c, &data)).unwrap();
        assert_eq!(px(&fb, 299, 0), [7, 7, 7, 255]);
    }

    #[test]
    fn zrle_palette_rle() {
        let mut fb = Framebuffer::new(5, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![130];
        t.extend_from_slice(&cp(1, 0, 0));
        t.extend_from_slice(&cp(2, 0, 0));
        t.extend_from_slice(&[0x80 | 1, 2, 0]); // index 1 run 3, then index 0 single
        t.push(0x80); // index 0 run …
        t.push(0); // … of 1
        d.zrle(&mut fb, &rect(0, 0, 5, 1), &zlib(&mut c, &t)).unwrap();
        let reds: Vec<u8> = (0..5).map(|x| px(&fb, x, 0)[0]).collect();
        assert_eq!(reds, vec![2, 2, 2, 1, 1]);
    }

    #[test]
    fn zrle_partial_edge_tiles() {
        let mut fb = Framebuffer::new(70, 70);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut data = Vec::new();
        for v in [1u8, 2, 3, 4] {
            data.push(1);
            data.extend_from_slice(&cp(v, 0, 0));
        }
        d.zrle(&mut fb, &rect(0, 0, 70, 70), &zlib(&mut c, &data)).unwrap();
        assert_eq!(px(&fb, 0, 0)[0], 1);
        assert_eq!(px(&fb, 69, 0)[0], 2);
        assert_eq!(px(&fb, 0, 69)[0], 3);
        assert_eq!(px(&fb, 69, 69)[0], 4);
    }

    #[test]
    fn zrle_stream_continues_across_rects() {
        let mut fb = Framebuffer::new(2, 2);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let a = zlib(&mut c, &[1, 5, 5, 5]);
        let b = zlib(&mut c, &[1, 6, 6, 6]);
        d.zrle(&mut fb, &rect(0, 0, 2, 1), &a).unwrap();
        d.zrle(&mut fb, &rect(0, 1, 2, 1), &b).unwrap();
        assert_eq!(px(&fb, 0, 1), [6, 6, 6, 255]);
    }

    #[test]
    fn zrle_palette_too_big_is_rejected() {
        let mut fb = Framebuffer::new(4, 4);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        assert!(d.zrle(&mut fb, &rect(0, 0, 4, 4), &zlib(&mut c, &[17])).is_err(), "17..127 unused");
        let mut c = Compress::new(Compression::default(), true);
        let mut d = Decoder::new(PixelFormat::high());
        assert!(d.zrle(&mut fb, &rect(0, 0, 4, 4), &zlib(&mut c, &[129])).is_err(), "129 unused");
    }

    #[test]
    fn zrle_run_longer_than_tile_is_rejected() {
        let mut fb = Framebuffer::new(4, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![128];
        t.extend_from_slice(&cp(1, 1, 1));
        t.push(9); // run of 10 in a 4-pixel tile
        assert!(d.zrle(&mut fb, &rect(0, 0, 4, 1), &zlib(&mut c, &t)).is_err());
    }

    #[test]
    fn zrle_palette_index_out_of_range_is_rejected() {
        let mut fb = Framebuffer::new(2, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let mut t = vec![130];
        t.extend_from_slice(&cp(1, 0, 0));
        t.extend_from_slice(&cp(2, 0, 0));
        t.extend_from_slice(&[5, 0]); // index 5 of 2
        assert!(d.zrle(&mut fb, &rect(0, 0, 2, 1), &zlib(&mut c, &t)).is_err());
    }

    #[test]
    fn zrle_inflated_too_much_is_rejected() {
        let mut fb = Framebuffer::new(2, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        let bomb = vec![0u8; 10 << 20]; // compresses to a few KiB
        assert!(matches!(d.zrle(&mut fb, &rect(0, 0, 2, 1), &zlib(&mut c, &bomb)), Err(ProtoError::TooLarge(_))));
    }

    /// Larger than the first output buffer. Every zlib that flate2 can use must get this right.
    #[test]
    fn zrle_large_rects_arrive_complete() {
        let (w, h) = (1024usize, 1024usize);
        let mut fb = Framebuffer::new(w as u16, h as u16);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::fast(), true);
        // Noise, which does not get smaller, and long runs, which take next to no input.
        for noise in [true, false] {
            let mut x = 1u32;
            let mut byte = || {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if noise {
                    (x >> 24) as u8
                } else {
                    7
                }
            };
            let mut data = Vec::new();
            for _ in 0..(w / TILE) * (h / TILE) {
                data.push(0);
                data.extend((0..TILE * TILE * 3).map(|_| byte()));
            }
            d.zrle(&mut fb, &rect(0, 0, w as u16, h as u16), &zlib(&mut c, &data)).unwrap();
            assert_eq!(px(&fb, w - 1, h - 1)[..3], data[data.len() - 3..], "noise: {noise}");
        }
    }

    #[test]
    fn zrle_truncated_is_rejected() {
        let mut fb = Framebuffer::new(2, 1);
        let mut d = Decoder::new(PixelFormat::high());
        let mut c = Compress::new(Compression::default(), true);
        assert!(d.zrle(&mut fb, &rect(0, 0, 2, 1), &zlib(&mut c, &[0, 1, 2])).is_err());
    }

    #[test]
    fn framebuffer_resize_uses_its_memory_again() {
        let mut fb = Framebuffer::new(64, 64);
        let memory = fb.rgba.as_ptr();
        for (w, h) in [(64, 64), (64, 63), (64, 64), (33, 64)] {
            fb.rgba.fill(7);
            fb.resize(w, h);
            assert_eq!(fb.rgba.as_ptr(), memory, "{w}x{h}");
            assert!(fb.rgba == [0, 0, 0, 255].repeat(usize::from(w) * usize::from(h)), "{w}x{h}: cleared");
        }
        fb.resize(8, 8);
        assert!(fb.rgba.capacity() < 1000, "a much smaller picture gives the memory back");
    }

    #[test]
    fn framebuffer_resize_clears() {
        let mut fb = Framebuffer::new(2, 2);
        fb.resize(3, 1);
        assert_eq!((fb.width, fb.height, fb.rgba.len()), (3, 1, 12));
        assert_eq!(px(&fb, 2, 0), [0, 0, 0, 255]);
    }
}
