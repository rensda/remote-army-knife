//! RFB 3.3/3.7/3.8 messages, pure: encoders for client messages, incremental parsers for
//! server messages (`Ok(None)` = not enough bytes yet), hard limits against hostile servers.

/// Largest framebuffer side we accept.
pub const MAX_SIDE: u16 = 8192;
/// Largest desktop name.
pub const MAX_NAME: usize = 4096;
/// Largest server clipboard text; longer ones are skipped.
pub const MAX_CUT_TEXT: usize = 4 << 20;
/// Largest failure reason.
pub const MAX_REASON: usize = 4096;

/// Pseudo-encodings and encodings we use.
pub const ENC_RAW: i32 = 0;
pub const ENC_COPY_RECT: i32 = 1;
pub const ENC_ZRLE: i32 = 16;
pub const ENC_DESKTOP_SIZE: i32 = -223;
pub const ENC_QEMU_EXTENDED_KEY: i32 = -258;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    Version,
    TooLarge(&'static str),
    OutOfBounds,
    Unsupported(&'static str),
    /// The server refused the connection with this reason.
    Refused(String),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::Version => f.write_str("unsupported RFB version"),
            ProtoError::TooLarge(what) => write!(f, "{what} too large"),
            ProtoError::OutOfBounds => f.write_str("rectangle outside the framebuffer"),
            ProtoError::Unsupported(what) => write!(f, "unsupported {what}"),
            ProtoError::Refused(_) => f.write_str("refused by the server"),
        }
    }
}

type Parsed<T> = Result<Option<(T, usize)>, ProtoError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V3_3,
    V3_7,
    V3_8,
}

impl Version {
    /// Our answer line.
    pub fn reply(&self) -> &'static [u8; 12] {
        match self {
            Version::V3_3 => b"RFB 003.003\n",
            Version::V3_7 => b"RFB 003.007\n",
            Version::V3_8 => b"RFB 003.008\n",
        }
    }
}

/// `RFB xxx.yyy\n` → the highest version both sides speak (3.4–3.6 count as 3.3).
pub fn parse_version(b: &[u8; 12]) -> Result<Version, ProtoError> {
    if &b[..4] != b"RFB " || b[7] != b'.' || b[11] != b'\n' {
        return Err(ProtoError::Version);
    }
    let num = |s: &[u8]| std::str::from_utf8(s).ok().and_then(|s| s.parse::<u32>().ok()).ok_or(ProtoError::Version);
    let (major, minor) = (num(&b[4..7])?, num(&b[8..11])?);
    match (major, minor) {
        (3, 0..=2) | (0..=2, _) => Err(ProtoError::Version),
        (3, 3..=6) => Ok(Version::V3_3),
        (3, 7) => Ok(Version::V3_7),
        _ => Ok(Version::V3_8),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    pub bpp: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// 32 bpp, depth 24, R/G/B in bytes 0/1/2 (little endian).
    pub fn high() -> Self {
        PixelFormat {
            bpp: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 0,
            green_shift: 8,
            blue_shift: 16,
        }
    }

    /// 16 bpp RGB565.
    pub fn low() -> Self {
        PixelFormat {
            bpp: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        }
    }

    pub fn bytes_per_pixel(&self) -> usize {
        usize::from(self.bpp / 8)
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.bpp;
        b[1] = self.depth;
        b[2] = u8::from(self.big_endian);
        b[3] = u8::from(self.true_colour);
        b[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        b[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        b[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        b[10] = self.red_shift;
        b[11] = self.green_shift;
        b[12] = self.blue_shift;
        b
    }
}

// ----- client messages ----------------------------------------------------------------------

pub fn set_pixel_format(pf: &PixelFormat) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0];
    m.extend_from_slice(&pf.encode());
    m
}

pub fn set_encodings(encodings: &[i32]) -> Vec<u8> {
    let mut m = vec![2, 0];
    m.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for e in encodings {
        m.extend_from_slice(&e.to_be_bytes());
    }
    m
}

pub fn update_request(incremental: bool, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let mut m = vec![3, u8::from(incremental)];
    for v in [x, y, w, h] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m
}

pub fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    let mut m = vec![4, u8::from(down), 0, 0];
    m.extend_from_slice(&keysym.to_be_bytes());
    m
}

pub fn pointer_event(mask: u8, x: u16, y: u16) -> Vec<u8> {
    let mut m = vec![5, mask];
    m.extend_from_slice(&x.to_be_bytes());
    m.extend_from_slice(&y.to_be_bytes());
    m
}

pub fn client_cut_text(latin1: &[u8]) -> Vec<u8> {
    let mut m = vec![6, 0, 0, 0];
    m.extend_from_slice(&(latin1.len() as u32).to_be_bytes());
    m.extend_from_slice(latin1);
    m
}

/// QEMU Extended Key Event: keysym plus the QEMU keycode ("qnum": extended keys as
/// `0x80 | code`, see `client::qemu_keycode`).
pub fn qemu_key_event(down: bool, keysym: u32, scancode: u32) -> Vec<u8> {
    let mut m = vec![255, 0];
    m.extend_from_slice(&u16::from(down).to_be_bytes());
    m.extend_from_slice(&keysym.to_be_bytes());
    m.extend_from_slice(&scancode.to_be_bytes());
    m
}

// ----- server messages ----------------------------------------------------------------------

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

pub fn check_size(w: u16, h: u16) -> Result<(), ProtoError> {
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE {
        return Err(ProtoError::TooLarge("framebuffer"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub name: String,
}

pub fn parse_server_init(b: &[u8]) -> Parsed<ServerInit> {
    if b.len() < 24 {
        return Ok(None);
    }
    let (width, height) = (u16_at(b, 0), u16_at(b, 2));
    check_size(width, height)?;
    let len = u32_at(b, 20) as usize;
    if len > MAX_NAME {
        return Err(ProtoError::TooLarge("desktop name"));
    }
    if b.len() < 24 + len {
        return Ok(None);
    }
    let name = String::from_utf8_lossy(&b[24..24 + len]).into_owned();
    Ok(Some((ServerInit { width, height, name }, 24 + len)))
}

/// A length-prefixed reason string (u32 + text), bounded.
pub fn parse_reason(b: &[u8]) -> Parsed<String> {
    if b.len() < 4 {
        return Ok(None);
    }
    let len = u32_at(b, 0) as usize;
    if len > MAX_REASON {
        return Err(ProtoError::TooLarge("reason"));
    }
    if b.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some((String::from_utf8_lossy(&b[4..4 + len]).into_owned(), 4 + len)))
}

/// RFB 3.7/3.8: count + types; count 0 = refused with a reason.
pub fn parse_security_types(b: &[u8]) -> Parsed<Vec<u8>> {
    let Some(&n) = b.first() else { return Ok(None) };
    if n == 0 {
        return match parse_reason(&b[1..])? {
            Some((reason, _)) => Err(ProtoError::Refused(reason)),
            None => Ok(None),
        };
    }
    let n = usize::from(n);
    if b.len() < 1 + n {
        return Ok(None);
    }
    Ok(Some((b[1..1 + n].to_vec(), 1 + n)))
}

/// RFB 3.3: the server picks the type (u32); 0 = refused with a reason.
pub fn parse_security_v33(b: &[u8]) -> Parsed<u32> {
    if b.len() < 4 {
        return Ok(None);
    }
    let t = u32_at(b, 0);
    if t == 0 {
        return match parse_reason(&b[4..])? {
            Some((reason, _)) => Err(ProtoError::Refused(reason)),
            None => Ok(None),
        };
    }
    Ok(Some((t, 4)))
}

/// SecurityResult: `Ok(())` or `Err(reason)`; the reason only exists from 3.8 on.
pub fn parse_security_result(b: &[u8], v: Version) -> Parsed<Result<(), String>> {
    if b.len() < 4 {
        return Ok(None);
    }
    if u32_at(b, 0) == 0 {
        return Ok(Some((Ok(()), 4)));
    }
    if v != Version::V3_8 {
        return Ok(Some((Err(String::new()), 4)));
    }
    Ok(parse_reason(&b[4..])?.map(|(r, n)| (Err(r), 4 + n)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMsg {
    /// A framebuffer update with this many rectangles follows.
    Update {
        rects: u16,
    },
    /// Colour map entries (ignored: we always ask for true colour).
    ColourMap,
    Bell,
    /// Latin-1 text.
    CutText(Vec<u8>),
    /// Text longer than [`MAX_CUT_TEXT`]: the caller skips this many bytes.
    CutTextTooLarge(u32),
}

pub fn parse_server_msg(b: &[u8]) -> Parsed<ServerMsg> {
    let Some(&kind) = b.first() else { return Ok(None) };
    match kind {
        0 => Ok((b.len() >= 4).then(|| (ServerMsg::Update { rects: u16_at(b, 2) }, 4))),
        1 => {
            if b.len() < 6 {
                return Ok(None);
            }
            let total = 6 + usize::from(u16_at(b, 4)) * 6;
            Ok((b.len() >= total).then_some((ServerMsg::ColourMap, total)))
        }
        2 => Ok(Some((ServerMsg::Bell, 1))),
        3 => {
            if b.len() < 8 {
                return Ok(None);
            }
            let len = u32_at(b, 4);
            if len as usize > MAX_CUT_TEXT {
                return Ok(Some((ServerMsg::CutTextTooLarge(len), 8)));
            }
            let total = 8 + len as usize;
            Ok((b.len() >= total).then(|| (ServerMsg::CutText(b[8..total].to_vec()), total)))
        }
        _ => Err(ProtoError::Unsupported("server message")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectHeader {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub encoding: i32,
}

pub fn parse_rect_header(b: &[u8; 12]) -> RectHeader {
    RectHeader {
        x: u16_at(b, 0),
        y: u16_at(b, 2),
        w: u16_at(b, 4),
        h: u16_at(b, 6),
        encoding: i32::from_be_bytes([b[8], b[9], b[10], b[11]]),
    }
}

/// The rectangle lies completely inside a `fb_w` × `fb_h` framebuffer.
pub fn check_rect(r: &RectHeader, fb_w: u16, fb_h: u16) -> Result<(), ProtoError> {
    let inside = u32::from(r.x) + u32::from(r.w) <= u32::from(fb_w) && u32::from(r.y) + u32::from(r.h) <= u32::from(fb_h);
    if inside {
        Ok(())
    } else {
        Err(ProtoError::OutOfBounds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[u8; 12]) -> Result<Version, ProtoError> {
        parse_version(s)
    }

    #[test]
    fn versions_3_3_3_7_3_8_and_newer() {
        assert_eq!(v(b"RFB 003.003\n").unwrap(), Version::V3_3);
        assert_eq!(v(b"RFB 003.005\n").unwrap(), Version::V3_3);
        assert_eq!(v(b"RFB 003.007\n").unwrap(), Version::V3_7);
        assert_eq!(v(b"RFB 003.008\n").unwrap(), Version::V3_8);
        assert_eq!(v(b"RFB 003.889\n").unwrap(), Version::V3_8);
        assert_eq!(v(b"RFB 004.001\n").unwrap(), Version::V3_8);
        assert_eq!(Version::V3_7.reply(), b"RFB 003.007\n");
    }

    #[test]
    fn version_below_3_3_is_rejected() {
        assert!(v(b"RFB 003.002\n").is_err());
        assert!(v(b"RFB 002.009\n").is_err());
        assert!(v(b"SSH-2.0-xxxx").is_err());
    }

    #[test]
    fn pixel_formats_encode() {
        assert_eq!(PixelFormat::high().encode(), [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
        assert_eq!(PixelFormat::low().encode(), [16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0]);
        assert_eq!(PixelFormat::high().bytes_per_pixel(), 4);
        assert_eq!(PixelFormat::low().bytes_per_pixel(), 2);
    }

    #[test]
    fn client_messages_have_exact_bytes() {
        assert_eq!(key_event(true, 0xffe3), vec![4, 1, 0, 0, 0, 0, 0xff, 0xe3]);
        assert_eq!(pointer_event(0b101, 300, 2), vec![5, 5, 1, 44, 0, 2]);
        assert_eq!(update_request(true, 0, 0, 1920, 1080), vec![3, 1, 0, 0, 0, 0, 7, 128, 4, 56]);
        assert_eq!(set_encodings(&[16, -258]), vec![2, 0, 0, 2, 0, 0, 0, 16, 0xff, 0xff, 0xfe, 0xfe]);
        assert_eq!(qemu_key_event(false, 0xf6, 0x27), vec![255, 0, 0, 0, 0, 0, 0, 0xf6, 0, 0, 0, 0x27]);
        assert_eq!(client_cut_text(b"hi"), vec![6, 0, 0, 0, 0, 0, 0, 2, b'h', b'i']);
        let spf = set_pixel_format(&PixelFormat::high());
        assert_eq!(&spf[..4], &[0, 0, 0, 0]);
        assert_eq!(&spf[4..], &PixelFormat::high().encode());
    }

    #[test]
    fn server_init_parses_name() {
        let mut b = vec![0, 64, 0, 48];
        b.extend_from_slice(&PixelFormat::high().encode());
        b.extend_from_slice(&[0, 0, 0, 4]);
        b.extend_from_slice(b"qemu");
        let (init, used) = parse_server_init(&b).unwrap().unwrap();
        assert_eq!((init.width, init.height, init.name.as_str(), used), (64, 48, "qemu", b.len()));
        assert!(parse_server_init(&b[..b.len() - 1]).unwrap().is_none());
    }

    fn update(n: u16) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend_from_slice(&n.to_be_bytes());
        b
    }

    fn cut(text: &[u8]) -> Vec<u8> {
        let mut b = vec![3, 0, 0, 0];
        b.extend_from_slice(&(text.len() as u32).to_be_bytes());
        b.extend_from_slice(text);
        b
    }

    #[test]
    fn server_msg_needs_more_bytes_returns_none() {
        assert!(parse_server_msg(&[]).unwrap().is_none());
        assert!(parse_server_msg(&[0, 0, 0]).unwrap().is_none());
        assert!(parse_server_msg(&cut(b"hello")[..9]).unwrap().is_none());
    }

    #[test]
    fn split_reads_equal_whole_reads() {
        let colour_map = vec![1, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        for msg in [update(3), vec![2], cut("Grüße".as_bytes()), colour_map] {
            let whole = parse_server_msg(&msg).unwrap().unwrap();
            assert_eq!(whole.1, msg.len());
            for i in 0..msg.len() {
                assert!(parse_server_msg(&msg[..i]).unwrap().is_none(), "prefix {i} of {msg:?}");
            }
        }
        assert_eq!(parse_server_msg(&update(3)).unwrap().unwrap().0, ServerMsg::Update { rects: 3 });
        assert_eq!(parse_server_msg(&[2]).unwrap().unwrap().0, ServerMsg::Bell);
    }

    #[test]
    fn cut_text_over_limit_is_reported_for_skipping() {
        let mut b = vec![3, 0, 0, 0];
        b.extend_from_slice(&((MAX_CUT_TEXT as u32) + 1).to_be_bytes());
        assert_eq!(parse_server_msg(&b).unwrap().unwrap(), (ServerMsg::CutTextTooLarge(MAX_CUT_TEXT as u32 + 1), 8));
    }

    #[test]
    fn unknown_server_message_is_rejected() {
        assert!(matches!(parse_server_msg(&[77]), Err(ProtoError::Unsupported(_))));
    }

    #[test]
    fn rect_outside_framebuffer_is_rejected() {
        let h = |x, y, w, h| RectHeader { x, y, w, h, encoding: 0 };
        assert!(check_rect(&h(0, 0, 64, 48), 64, 48).is_ok());
        assert!(check_rect(&h(1, 0, 64, 48), 64, 48).is_err());
        assert!(check_rect(&h(0, 47, 1, 2), 64, 48).is_err());
        assert!(check_rect(&h(65535, 0, 2, 1), 64, 48).is_err(), "no overflow");
        let raw = [0, 5, 0, 6, 0, 7, 0, 8, 0xff, 0xff, 0xff, 0x21];
        assert_eq!(parse_rect_header(&raw), RectHeader { x: 5, y: 6, w: 7, h: 8, encoding: -223 });
    }

    #[test]
    fn huge_framebuffer_is_rejected() {
        let mut b = vec![0x20, 0x01, 0, 48];
        b.extend_from_slice(&PixelFormat::high().encode());
        b.extend_from_slice(&[0, 0, 0, 0]);
        assert!(matches!(parse_server_init(&b), Err(ProtoError::TooLarge(_))));
        assert!(check_size(8192, 8192).is_ok());
        assert!(check_size(8193, 1).is_err());
        assert!(check_size(0, 1).is_err());
    }

    #[test]
    fn long_desktop_name_is_rejected() {
        let mut b = vec![0, 64, 0, 48];
        b.extend_from_slice(&PixelFormat::high().encode());
        b.extend_from_slice(&((MAX_NAME as u32) + 1).to_be_bytes());
        assert!(matches!(parse_server_init(&b), Err(ProtoError::TooLarge(_))));
    }

    #[test]
    fn security_types_and_refusal() {
        assert_eq!(parse_security_types(&[2, 1, 2]).unwrap().unwrap(), (vec![1, 2], 3));
        assert!(parse_security_types(&[2, 1]).unwrap().is_none());
        let mut refused = vec![0, 0, 0, 0, 5];
        refused.extend_from_slice(b"busy!");
        assert_eq!(parse_security_types(&refused), Err(ProtoError::Refused("busy!".into())));
        assert_eq!(parse_security_v33(&[0, 0, 0, 2]).unwrap().unwrap(), (2, 4));
    }

    #[test]
    fn security_result_with_reason_in_3_8() {
        assert_eq!(parse_security_result(&[0, 0, 0, 0], Version::V3_8).unwrap().unwrap(), (Ok(()), 4));
        assert_eq!(parse_security_result(&[0, 0, 0, 1], Version::V3_7).unwrap().unwrap(), (Err(String::new()), 4));
        let mut b = vec![0, 0, 0, 1, 0, 0, 0, 3];
        b.extend_from_slice(b"bad");
        assert_eq!(parse_security_result(&b, Version::V3_8).unwrap().unwrap(), (Err("bad".into()), 11));
        assert!(parse_security_result(&b[..9], Version::V3_8).unwrap().is_none());
    }

    #[test]
    fn long_reason_is_rejected() {
        let mut b = vec![0];
        b.extend_from_slice(&((MAX_REASON as u32) + 1).to_be_bytes());
        assert!(matches!(parse_security_types(&b), Err(ProtoError::TooLarge(_))));
    }
}
