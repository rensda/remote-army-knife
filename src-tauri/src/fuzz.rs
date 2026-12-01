//! Fuzzing entry points (feature `fuzzing`) for the parsers that read data from servers:
//! Telnet, RFB (VNC) messages, ZRLE rectangles and the SCP `ls` listing; and for the session
//! list XML a colleague or a text editor writes. Each function
//! must only ever return; a panic, endless loop or unbounded allocation is a finding.

use std::hint::black_box;
use std::io::Write;

use crate::files::ls::{mode_from_ls, parse_ls_line};
use crate::telnet::proto::Telnet;
use crate::vnc::decode::{Decoder, Framebuffer};
use crate::vnc::proto::{self, PixelFormat, RectHeader, Version};

/// Server bytes in chunks of a size taken from the first byte; then the client side.
pub fn telnet(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else { return };
    let mut t = Telnet::new("xterm-256color");
    let _ = black_box(t.initial());
    for chunk in rest.chunks(usize::from(first % 32) + 1) {
        let _ = black_box(t.feed(chunk));
        let _ = black_box(t.remote_echo());
        let _ = black_box(t.sb_len());
    }
    let _ = black_box(t.encode_input(rest));
    if rest.len() >= 4 {
        let _ = black_box(t.resize(u16::from_be_bytes([rest[0], rest[1]]), u16::from_be_bytes([rest[2], rest[3]])));
    }
}

/// Every handshake parser on the input, then a stream of server messages.
pub fn rfb(data: &[u8]) {
    if let Some(v) = data.get(..12) {
        let _ = black_box(proto::parse_version(v.try_into().expect("12 bytes")));
    }
    let _ = black_box(proto::parse_server_init(data));
    let _ = black_box(proto::parse_reason(data));
    let _ = black_box(proto::parse_security_types(data));
    let _ = black_box(proto::parse_security_v33(data));
    for v in [Version::V3_3, Version::V3_7, Version::V3_8] {
        let _ = black_box(proto::parse_security_result(data, v));
    }
    let mut rest = data;
    while let Ok(Some((_, used))) = proto::parse_server_msg(rest) {
        assert!(used > 0 && used <= rest.len(), "parser must consume 1..=len bytes");
        rest = &rest[used..];
    }
}

/// Bytes 0–3: x, y, w, h of a rectangle in a 256 × 256 framebuffer; byte 4: bit 0 = the
/// rest is the uncompressed ZRLE stream (compressed here, so the tile parser is reached),
/// bit 1 = 16-bit pixel format. The rest is split in two rectangles to exercise the
/// zlib stream that persists across rectangles.
pub fn zrle(data: &[u8]) {
    if data.len() < 5 {
        return;
    }
    let r = RectHeader {
        x: u16::from(data[0]),
        y: u16::from(data[1]),
        w: u16::from(data[2]),
        h: u16::from(data[3]),
        encoding: 16,
    };
    let pf = if data[4] & 2 != 0 { PixelFormat::low() } else { PixelFormat::high() };
    let stream = &data[5..];
    let mut fb = Framebuffer::new(256, 256);
    let mut dec = Decoder::new(pf);
    let _ = black_box(dec.raw(&mut fb, &r, stream));
    if data[4] & 1 != 0 {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        let half = stream.len() / 2;
        z.write_all(&stream[..half]).expect("in-memory");
        z.flush().expect("in-memory");
        let first = z.get_ref().clone();
        z.write_all(&stream[half..]).expect("in-memory");
        z.flush().expect("in-memory");
        let second = z.get_ref()[first.len()..].to_vec();
        let _ = black_box(dec.zrle(&mut fb, &r, &first));
        let _ = black_box(dec.zrle(&mut fb, &r, &second));
    } else {
        let half = stream.len() / 2;
        let _ = black_box(dec.zrle(&mut fb, &r, &stream[..half]));
        let _ = black_box(dec.zrle(&mut fb, &r, &stream[half..]));
    }
    let _ = black_box(&fb);
}

/// A session list file as a colleague or a text editor could write it (spec 10.7).
pub fn sessions_xml(data: &[u8]) {
    let _ = black_box(crate::sessions_xml::parse(data));
}

/// An `ls -lan` listing as an SCP server could send it.
pub fn scp_listing(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        let _ = black_box(parse_ls_line(line));
        let _ = black_box(mode_from_ls(line));
    }
}

pub fn seeds_telnet() -> Vec<Vec<u8>> {
    vec![
        [&[0u8][..], b"login: ".as_slice()].concat(),
        vec![3, 255, 251, 1, 255, 251, 3, 255, 253, 24, 255, 253, 31, b'x', b'\r', 0],
        vec![7, 255, 250, 24, 1, 255, 240, 255, 250, 31, 0, 80, 0, 24, 255, 240, 255, 255, b'a'],
        vec![1, b'\r', b'\n', 255, 254, 1, 255, 252, 1, 255, 241, 255, 249],
    ]
}

pub fn seeds_rfb() -> Vec<Vec<u8>> {
    let mut init = vec![0x04, 0x00, 0x03, 0x00];
    init.extend_from_slice(&PixelFormat::high().encode());
    init.extend_from_slice(&[0, 0, 0, 4]);
    init.extend_from_slice(b"qemu");
    vec![
        b"RFB 003.008\n".to_vec(),
        vec![2, 1, 2],
        vec![0, 0, 0, 2],
        init,
        vec![0, 0, 0, 0, 0, 0, 0, 12, b'b', b'a', b'd', b' ', b'p', b'a', b's', b's', b'w', b'o', b'r', b'd'],
        vec![0, 0, 0, 2, 2, 3, 0, 0, 0, 0, 0, 2, b'h', b'i', 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    ]
}

pub fn seeds_zrle() -> Vec<Vec<u8>> {
    // uncompressed ZRLE (bit 0 set): one 16 × 16 tile each
    let raw_tile = [&[0u8, 0, 16, 16, 1, 0][..], &[0x40; 16 * 16 * 3]].concat();
    let solid = vec![0, 0, 16, 16, 1, 1, 0x10, 0x20, 0x30];
    let palette = [&[8u8, 8, 16, 16, 1, 2, 1, 2, 3, 4, 5, 6][..], &[0x5a; 32]].concat();
    let plain_rle = vec![0, 0, 16, 16, 1, 128, 9, 8, 7, 255, 0, 9, 8, 7, 0];
    let palette_rle = vec![0, 0, 16, 16, 1, 130, 1, 2, 3, 4, 5, 6, 0x80, 255, 0, 1];
    let low = [&[0u8, 0, 4, 4, 3, 0][..], &[0x11; 32]].concat();
    vec![raw_tile, solid, palette, plain_rle, palette_rle, low, vec![0, 0, 16, 16, 0, 0x78, 0x9c, 3, 0]]
}

pub fn seeds_sessions_xml() -> Vec<Vec<u8>> {
    let notepad = "\u{FEFF}<?xml version=\"1.0\"?>\r\n<rak-sessions version=\"1\">\r\n  <folder name=\"a\" icon=\"site\">\r\n    \
                   <folder name=\"b\"><session name=\"x\" protocol=\"rdp\" host=\"h\" port=\"3389\" notes=\"&#10;&amp;&#x1F600;\"></session></folder>\r\n  \
                   </folder>\r\n</rak-sessions>\r\n";
    vec![
        include_bytes!("../tests/fixtures/sessions-export.xml").to_vec(),
        notepad.as_bytes().to_vec(),
        b"<rak-sessions version=\"1\"><session name=\"&lol;\" prot=\"ssh\"/><!-- c --></rak-sessions>".to_vec(),
    ]
}

pub fn seeds_scp_listing() -> Vec<Vec<u8>> {
    vec![
        b"total 8\ndrwxr-xr-x  2 0 0 4096 Nov 29 10:00 .\n-rw-r--r--  1 1000 1000 12 Jan  1  2025 a b.txt\nlrwxrwxrwx 1 0 0 4 Nov 29 10:00 l -> /etc\n".to_vec(),
        b"crw-rw-rw- 1 0 0 1, 3 Nov 29 10:00 null\nbrw-rw---- 1 0 6 8, 0 Nov 29 10:00 sda\n-rwsr-sr-t 1 0 0 0 Nov 29 2024 s\n".to_vec(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zrle_seeds_reach_the_tile_parser() {
        // the raw-tile seed must decode without error, so mutations start from valid data
        let seed = &seeds_zrle()[0];
        let r = RectHeader { x: 0, y: 0, w: 16, h: 16, encoding: 16 };
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        z.write_all(&seed[5..]).unwrap();
        z.flush().unwrap();
        let mut fb = Framebuffer::new(256, 256);
        Decoder::new(PixelFormat::high()).zrle(&mut fb, &r, z.get_ref()).expect("seed decodes");
    }

    #[test]
    fn all_seeds_run() {
        seeds_telnet().iter().for_each(|s| telnet(s));
        seeds_rfb().iter().for_each(|s| rfb(s));
        seeds_zrle().iter().for_each(|s| zrle(s));
        seeds_scp_listing().iter().for_each(|s| scp_listing(s));
        seeds_sessions_xml().iter().for_each(|s| sessions_xml(s));
        // the first two seeds are valid, so mutations start from files that parse
        for s in &seeds_sessions_xml()[..2] {
            crate::sessions_xml::parse(s).expect("seed parses");
        }
    }
}
