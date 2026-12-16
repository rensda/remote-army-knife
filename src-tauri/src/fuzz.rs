//! Fuzzing entry points (feature `fuzzing`) for the parsers that read data from servers:
//! Telnet, RFB (VNC) messages, ZRLE rectangles, the Apple Screen Sharing sign-in, KDC replies
//! and the SCP `ls` listing; and for the session list XML a colleague or a text editor writes.
//! Each function must only ever return; a panic, endless loop or unbounded allocation is a
//! finding.

use std::future::Future;
use std::hint::black_box;
use std::io::Write;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::files::ls::{mode_from_ls, parse_ls_line};
use crate::rdp::kerberos;
use crate::telnet::proto::Telnet;
use crate::vnc::ard;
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
        let _ = black_box(proto::parse_version(v.try_into().expect("get(..12) is 12 bytes long")));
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
        z.write_all(&stream[..half]).expect("writing to a Vec cannot fail");
        z.flush().expect("writing to a Vec cannot fail");
        let first = z.get_ref().clone();
        z.write_all(&stream[half..]).expect("writing to a Vec cannot fail");
        z.flush().expect("writing to a Vec cannot fail");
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

/// Largest DH key the [`ard`] target computes with. The parser takes keys up to
/// [`ard::MAX_KEY`] (1024 bytes); two modular exponentiations of that size cost far more than
/// every other step, would slow the fuzzer to a crawl and only test num-bigint.
const ARD_FUZZ_KEY: usize = 256;

/// Deterministic RNG (xorshift64*) for the client's DH key and the padding of the fields.
struct Xorshift(u64);

impl rand_core::RngCore for Xorshift {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = (self.next_u64() >> 32) as u8;
        }
    }
}

/// Apple Screen Sharing sign-in (RFB security type 30): the server's DH parameters as sent
/// on the wire, then one byte that splits the rest into user name and password; the client's
/// answer is computed from them.
pub fn ard(data: &[u8]) {
    let Ok(Some((p, used))) = ard::parse_params(data) else { return };
    assert!(used > 4 && used <= data.len(), "parser must consume 5..=len bytes");
    assert_eq!(ard::parse_params(&data[..used - 1]), Ok(None), "a prefix is never a whole message");
    assert_eq!((p.prime.len(), p.server_pub.len()), ((used - 4) / 2, (used - 4) / 2));
    if p.prime.len() > ARD_FUZZ_KEY {
        return;
    }
    let (split, creds) = data[used..].split_first().unwrap_or((&0, &[]));
    let (user, password) = creds.split_at(usize::from(*split).min(creds.len()));
    let (user, password) = (String::from_utf8_lossy(user), String::from_utf8_lossy(password));
    let seed = 0x5EED ^ used as u64;
    if let Ok((cipher, client_pub)) = ard::ard_response(&p.generator, &p.prime, &p.server_pub, &user, &password, &mut Xorshift(seed)) {
        assert_eq!(cipher.len(), 128);
        assert_eq!(client_pub.len(), p.prime.len());
    }
}

/// A KDC's answer on the TCP connection (4-byte length, then the message), then the same bytes
/// as the message alone: the check for a refused sign-in and the KDC reply types sspi reads.
pub fn kdc_reply(data: &[u8]) {
    let mut stream = data;
    // A byte slice never blocks, so one poll finishes the read.
    let read = pin!(kerberos::read_reply(&mut stream)).poll(&mut Context::from_waker(Waker::noop()));
    match read {
        Poll::Ready(Ok(reply)) => {
            assert!(reply.len() >= 4 && reply.len() <= data.len(), "reply within the input");
            let _ = black_box(kerberos::rejection(&reply[4..]).is_some());
        }
        Poll::Ready(Err(_)) => {}
        Poll::Pending => panic!("reading from a byte slice returned Pending"),
    }
    let _ = black_box(kerberos::rejection(data).is_some());
    let _ = black_box(picky_asn1_der::from_bytes::<picky_krb::messages::AsRep>(data).is_ok());
    let _ = black_box(picky_asn1_der::from_bytes::<picky_krb::messages::TgsRep>(data).is_ok());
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

pub fn seeds_ard() -> Vec<Vec<u8>> {
    // 2^127 - 1 and generator 2, as in the unit tests; then a 128-byte key like macOS sends.
    let mut prime = vec![0xFF; 16];
    prime[0] = 0x7F;
    let small = [&[0u8, 2, 0, 16][..], &prime, &[0x42; 16], &[4], b"reneGeheim-\xc3\xa41".as_slice()].concat();
    let mut big_prime = vec![0xFF; 128];
    big_prime[127] = 0x61;
    let mac = [&[0u8, 2, 0, 128][..], &big_prime, &[0x24; 128], &[5], b"adminpassword".as_slice()].concat();
    let long_user = [&[0u8, 5, 0, 16][..], &prime, &prime, &[64], &[b'u'; 70][..]].concat();
    vec![small, mac, long_user, vec![0, 2, 0, 0], vec![0, 2, 4, 1]]
}

pub fn seeds_kdc_reply() -> Vec<Vec<u8>> {
    // Wrong password, locked account, expired password, PREAUTH_REQUIRED (passed on to sspi).
    let framed = |m: Vec<u8>| [&(m.len() as u32).to_be_bytes()[..], &m].concat();
    let mut seeds: Vec<Vec<u8>> = [24, 18, 23, 25].into_iter().map(|c| framed(kerberos::krb_error(c))).collect();
    seeds.push(kerberos::krb_error(24));
    seeds.push(vec![0, 0x10, 0, 1, 0x30]);
    seeds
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
    fn ard_seeds_reach_the_response() {
        for s in &seeds_ard()[..3] {
            let (p, used) = ard::parse_params(s).unwrap().unwrap();
            assert!(p.prime.len() <= ARD_FUZZ_KEY);
            let cut = usize::from(s[used]);
            let user = std::str::from_utf8(&s[used + 1..][..cut.min(s.len() - used - 1)]).unwrap();
            let r = ard::ard_response(&p.generator, &p.prime, &p.server_pub, user, "pw", &mut Xorshift(1));
            assert_eq!(r.is_ok(), user.len() < 64, "{user:?}");
        }
    }

    #[test]
    fn kdc_reply_seeds_are_rejections_or_passed_on() {
        let seeds = seeds_kdc_reply();
        for (s, refused) in seeds.iter().zip([true, true, true, false]) {
            assert_eq!(kerberos::rejection(&s[4..]).is_some(), refused);
        }
    }

    #[test]
    fn all_seeds_run() {
        seeds_telnet().iter().for_each(|s| telnet(s));
        seeds_rfb().iter().for_each(|s| rfb(s));
        seeds_zrle().iter().for_each(|s| zrle(s));
        seeds_scp_listing().iter().for_each(|s| scp_listing(s));
        seeds_sessions_xml().iter().for_each(|s| sessions_xml(s));
        seeds_ard().iter().for_each(|s| ard(s));
        seeds_kdc_reply().iter().for_each(|s| kdc_reply(s));
        // the first two seeds are valid, so mutations start from files that parse
        for s in &seeds_sessions_xml()[..2] {
            crate::sessions_xml::parse(s).expect("seed parses");
        }
    }
}
