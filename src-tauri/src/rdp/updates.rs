//! Limits for the screen updates of the server, checked before IronRDP gets them.
//!
//! IronRDP draws all rectangles of a bitmap update in one go, and one of 18 bytes can stand for the
//! whole picture: it needs no compressed data. A message of 32 KB could so keep a thread busy for
//! minutes, and closing the tab would have to wait for it. Hence [`MAX_PIXELS`].
//!
//! Surface commands can do the same with their own codecs. RAK does not announce them, but IronRDP
//! draws them anyway, so they end the session. What else a server can send is not drawn: RAK asks
//! for no drawing orders and no server pointers.

use ironrdp_core::{decode_cursor, ReadCursor};
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
use ironrdp_pdu::mcs::{decode_send_data_indication, SendDataIndicationCtx};
use ironrdp_pdu::rdp::headers::{decode_io_channel, IoChannelPdu, ShareDataCtx, ShareDataPdu};
use ironrdp_pdu::surface_commands::{SurfaceCommand, SURFACE_COMMAND_HEADER_SIZE};
use ironrdp_pdu::Action;

/// How much larger than the uncompressed picture an update may be that comes in fragments. IronRDP
/// has no limit and would collect until the memory is used up, which ends the whole app. The
/// client's own limit in the capabilities is no measure: the server may set it.
const MAX_FRAGMENTS_OVER_PICTURE: usize = 64 << 20;

/// Pixels the bitmap updates of one message may hold: twice the largest desktop
/// ([`super::config::MAX_SIZE`]), under a second of work.
const MAX_PIXELS: u64 = 2 * 8192 * 8192;

/// Follows the updates of a session.
#[derive(Default)]
pub struct Updates {
    /// Bytes of the fast-path update whose last fragment is still to come.
    collected: usize,
    /// The rectangles in them.
    bitmap: BitmapPixels,
}

impl Updates {
    /// The pixels that a message makes IronRDP draw. `picture`: bytes of the uncompressed picture.
    pub fn check(&mut self, action: Action, frame: &[u8], io_channel: u16, picture: usize) -> Result<u64, &'static str> {
        let pixels = match action {
            Action::FastPath => self.fast_path(frame, picture)?,
            Action::X224 => slow_path(frame, io_channel),
        };
        if pixels > MAX_PIXELS {
            return Err("bitmap update too large");
        }
        Ok(pixels)
    }

    fn fast_path(&mut self, frame: &[u8], picture: usize) -> Result<u64, &'static str> {
        let mut pixels = 0;
        let mut rest = ReadCursor::new(frame);
        if decode_cursor::<FastPathHeader>(&mut rest).is_err() {
            return Ok(0); // IronRDP ends the session.
        }
        while !rest.is_empty() {
            let Ok(update) = decode_cursor::<FastPathUpdatePdu<'_>>(&mut rest) else {
                // IronRDP drops what it has collected, or ends the session.
                *self = Updates::default();
                break;
            };
            if matches!(update.fragmentation, Fragmentation::Single | Fragmentation::First) {
                *self = Updates::default();
            }
            self.collected += update.data.len();
            if self.collected > picture + MAX_FRAGMENTS_OVER_PICTURE {
                return Err("screen update too large");
            }
            match update.update_code {
                UpdateCode::Bitmap => self.bitmap.add(update.data),
                UpdateCode::SurfaceCommands if update.fragmentation != Fragmentation::Single || !only_frame_markers(update.data) => {
                    return Err("surface commands were not announced");
                }
                _ => {}
            }
            if matches!(update.fragmentation, Fragmentation::Single | Fragmentation::Last) {
                pixels += std::mem::take(self).bitmap.pixels;
            }
        }
        Ok(pixels)
    }
}

/// Frame markers draw nothing, so a server that sends them all the same keeps its session. IronRDP
/// takes several times their size in memory: only a whole update is short enough for that.
fn only_frame_markers(commands: &[u8]) -> bool {
    let mut rest = ReadCursor::new(commands);
    while rest.len() >= SURFACE_COMMAND_HEADER_SIZE {
        if !matches!(decode_cursor(&mut rest), Ok(SurfaceCommand::FrameMarker(_))) {
            return false;
        }
    }
    true
}

/// The pixels of the bitmap updates in a slow-path message, which can hold several.
fn slow_path(frame: &[u8], io_channel: u16) -> u64 {
    let Ok(ctx) = decode_send_data_indication(frame) else { return 0 };
    if ctx.channel_id != io_channel {
        return 0;
    }
    let mut pixels = 0;
    let mut rest = ctx.user_data;
    while let [a, b, ..] = *rest {
        // As IronRDP does: a length that cannot be right takes in all the rest.
        let len = Some(usize::from(u16::from_le_bytes([a, b]))).filter(|&n| n > 0 && n <= rest.len()).unwrap_or(rest.len());
        let (user_data, next) = rest.split_at(len);
        rest = next;
        let pdu = decode_io_channel(SendDataIndicationCtx { user_data, ..ctx });
        if let Ok(IoChannelPdu::Data(ShareDataCtx { pdu: ShareDataPdu::Update(update), .. })) = pdu {
            if update.starts_with(&BITMAP_UPDATE) {
                let mut bitmap = BitmapPixels::default();
                bitmap.add(&update);
                pixels += bitmap.pixels;
            }
        }
    }
    pixels
}

/// `updateType` of a slow-path bitmap update.
const BITMAP_UPDATE: [u8; 2] = [1, 0];

/// Adds up the rectangles of a bitmap update (MS-RDPBCGR 2.2.9.1.1.3.1.2), which may come in pieces
/// cut anywhere.
#[derive(Default)]
struct BitmapPixels {
    /// Beginning of the next header: type and number of rectangles, then one for each rectangle.
    header: Vec<u8>,
    /// Rectangles still to come, once their number is known.
    rects: Option<u16>,
    /// Bytes of the current rectangle's data before the next header.
    data: usize,
    pixels: u64,
}

impl BitmapPixels {
    fn add(&mut self, mut piece: &[u8]) {
        while self.rects != Some(0) {
            let data = self.data.min(piece.len());
            self.data -= data;
            piece = &piece[data..];
            let size = if self.rects.is_none() { 4 } else { 18 };
            let part = (size - self.header.len()).min(piece.len());
            self.header.extend_from_slice(&piece[..part]);
            piece = &piece[part..];
            if self.header.len() < size {
                return;
            }
            let field = |i: usize| u16::from_le_bytes([self.header[2 * i], self.header[2 * i + 1]]);
            match self.rects {
                None => self.rects = Some(field(1)),
                Some(n) => {
                    // After the destination: width, height, colour depth, flags, length of the data.
                    self.pixels += u64::from(field(4)) * u64::from(field(5));
                    self.data = usize::from(field(8));
                    self.rects = Some(n - 1);
                }
            }
            self.header.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::fast_path::EncryptionFlags;

    /// Bytes of a 100×100 picture.
    const PICTURE: usize = 40_000;
    const IO_CHANNEL: u16 = 1003;

    fn message(updates: &[(Fragmentation, UpdateCode, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for &(fragmentation, update_code, data) in updates {
            let update = FastPathUpdatePdu { fragmentation, update_code, compression_flags: None, compression_type: None, data };
            body.extend(encode_vec(&update).unwrap());
        }
        [encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), body.len())).unwrap(), body].concat()
    }

    /// Pieces of drawing orders, of these lengths.
    fn pieces(pieces: &[(Fragmentation, usize)]) -> Vec<u8> {
        message(&pieces.iter().map(|&(f, len)| (f, UpdateCode::Orders, &[0; 1000][..len])).collect::<Vec<_>>())
    }

    /// Pieces up to the limit, less `room`.
    fn filled(room: usize) -> Updates {
        let mut u = Updates::default();
        u.fast_path(&pieces(&[(Fragmentation::First, 0)]), PICTURE).unwrap();
        u.collected = PICTURE + MAX_FRAGMENTS_OVER_PICTURE - room;
        u
    }

    #[test]
    fn pieces_are_collected_up_to_the_limit() {
        assert!(filled(100).fast_path(&pieces(&[(Fragmentation::Next, 100)]), PICTURE).is_ok());
        assert!(filled(100).fast_path(&pieces(&[(Fragmentation::Next, 101)]), PICTURE).is_err());
        assert!(filled(100).fast_path(&pieces(&[(Fragmentation::Next, 60), (Fragmentation::Last, 41)]), PICTURE).is_err());
    }

    #[test]
    fn a_new_update_starts_again() {
        for start in [Fragmentation::Single, Fragmentation::First] {
            assert!(filled(0).fast_path(&pieces(&[(start, 1000)]), PICTURE).is_ok(), "{start:?}");
        }
        assert!(filled(100).fast_path(&pieces(&[(Fragmentation::Last, 100), (Fragmentation::First, 1000)]), PICTURE).is_ok());
        let mut cut_off = pieces(&[(Fragmentation::Next, 100)]);
        cut_off.pop();
        let mut u = filled(0);
        assert!(u.fast_path(&cut_off, PICTURE).is_ok());
        assert_eq!(u.collected, 0, "IronRDP has dropped the pieces, too");
    }

    /// A bitmap update of rectangles with this width, height and length of data.
    fn bitmap(rects: &[(u16, u16, u16)]) -> Vec<u8> {
        let mut update = [&BITMAP_UPDATE[..], &(rects.len() as u16).to_le_bytes()].concat();
        for &(width, height, len) in rects {
            update.extend([0xff; 8]); // the destination
            for field in [width, height, 24, 1, len] {
                update.extend(field.to_le_bytes());
            }
            update.extend(vec![0xff; usize::from(len)]);
        }
        update
    }

    #[test]
    fn pixels_are_counted_however_the_update_is_cut() {
        let update = bitmap(&[(64, 64, 100), (3, 5, 0), (0, 9, 1), (8192, 8192, 7)]);
        let pixels = 64 * 64 + 3 * 5 + 8192 * 8192;
        for size in 1..=update.len() {
            let mut u = Updates::default();
            let mut frames: Vec<_> = update.chunks(size).map(|c| (Fragmentation::Next, UpdateCode::Bitmap, c)).collect();
            let last = frames.len() - 1;
            frames[last].0 = Fragmentation::Last;
            frames[0].0 = if last == 0 { Fragmentation::Single } else { Fragmentation::First };
            // All pieces in one message, then one message for each.
            assert_eq!(u.fast_path(&message(&frames), PICTURE), Ok(pixels), "{size}");
            let each: Vec<_> = frames.iter().map(|&f| u.fast_path(&message(&[f]), PICTURE).unwrap()).collect();
            assert_eq!((each.iter().sum::<u64>(), each.last()), (pixels, Some(&pixels)), "{size}: drawn with the last piece");
        }
    }

    #[test]
    fn all_updates_of_a_message_count() {
        let (one, other) = (bitmap(&[(10, 10, 30)]), bitmap(&[(20, 10, 0), (1, 1, 5)]));
        let count = |updates: &[(UpdateCode, &[u8])]| {
            let updates: Vec<_> = updates.iter().map(|&(code, data)| (Fragmentation::Single, code, data)).collect();
            Updates::default().fast_path(&message(&updates), PICTURE)
        };
        assert_eq!(count(&[(UpdateCode::Bitmap, &one), (UpdateCode::Palette, &one), (UpdateCode::Bitmap, &other)]), Ok(301));
        // Less data than the header says, or more: only what is there counts.
        let twice = [&one[..], &one].concat();
        assert_eq!(count(&[(UpdateCode::Bitmap, &other[..30]), (UpdateCode::Bitmap, &twice)]), Ok(300));
    }

    #[test]
    fn only_whole_updates_of_frame_markers_pass_as_surface_commands() {
        use ironrdp_pdu::fast_path::FastPathUpdate;
        use ironrdp_pdu::geometry::ExclusiveRectangle;
        use ironrdp_pdu::surface_commands::{ExtendedBitmapDataPdu, FrameAction, FrameMarkerPdu, SurfaceBitsPdu};

        let marker = |frame_action| SurfaceCommand::FrameMarker(FrameMarkerPdu { frame_action, frame_id: Some(1) });
        let bits = SurfaceBitsPdu {
            destination: ExclusiveRectangle { left: 0, top: 0, right: 1, bottom: 1 },
            extended_bitmap_data: ExtendedBitmapDataPdu { bpp: 32, codec_id: 0, width: 1, height: 1, header: None, data: &[0; 4] },
        };
        let commands = |c| encode_vec(&FastPathUpdate::SurfaceCommands(c)).unwrap();
        let check = |fragmentation, data: &[u8]| {
            Updates::default().fast_path(&message(&[(fragmentation, UpdateCode::SurfaceCommands, data)]), PICTURE)
        };
        let markers = commands(vec![marker(FrameAction::Begin), marker(FrameAction::End)]);
        assert_eq!(check(Fragmentation::Single, &markers), Ok(0));
        // Without the frame's number: IronRDP knows Windows servers that leave it out.
        assert_eq!(check(Fragmentation::Single, &markers[..markers.len() - 4]), Ok(0));
        for piece in [Fragmentation::First, Fragmentation::Next, Fragmentation::Last] {
            assert!(check(piece, &markers).is_err(), "{piece:?}");
        }
        for command in [SurfaceCommand::SetSurfaceBits(bits.clone()), SurfaceCommand::StreamSurfaceBits(bits)] {
            let after_a_marker = commands(vec![marker(FrameAction::Begin), command]);
            assert!(check(Fragmentation::Single, &after_a_marker).is_err());
        }
        assert!(check(Fragmentation::Single, &[9, 0]).is_err(), "an unknown command");
    }

    #[test]
    fn a_message_may_draw_the_largest_picture_twice() {
        let check = |rects: &[_]| {
            let frame = message(&[(Fragmentation::Single, UpdateCode::Bitmap, &bitmap(rects))]);
            Updates::default().check(Action::FastPath, &frame, IO_CHANNEL, PICTURE)
        };
        assert_eq!(check(&[(8192, 8192, 0); 2]), Ok(MAX_PIXELS));
        assert!(check(&[(8192, 8192, 0), (8192, 8192, 0), (1, 1, 0)]).is_err());
    }

    /// A slow-path message on `channel_id` with these updates, one after the other.
    fn slow_message(channel_id: u16, updates: &[&[u8]]) -> Vec<u8> {
        use ironrdp_pdu::rdp::headers::{CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, StreamPriority};
        let user_data = updates.iter().flat_map(|u| {
            let update = ShareDataHeader {
                share_data_pdu: ShareDataPdu::Update(u.to_vec()),
                stream_priority: StreamPriority::Medium,
                compression_flags: CompressionFlags::empty(),
                compression_type: ironrdp_pdu::rdp::client_info::CompressionType::K8,
            };
            let share_control_pdu = ShareControlPdu::Data(update);
            encode_vec(&ShareControlHeader { share_control_pdu, pdu_source: 1002, share_id: 1 }).unwrap()
        });
        let user_data = std::borrow::Cow::Owned(user_data.collect());
        let msg = ironrdp_pdu::mcs::SendDataIndication { initiator_id: 1002, channel_id, user_data };
        encode_vec(&ironrdp_pdu::x224::X224(ironrdp_pdu::mcs::McsMessage::SendDataIndication(msg))).unwrap()
    }

    #[test]
    fn slow_path_updates_count() {
        let (one, other) = (bitmap(&[(10, 10, 30)]), bitmap(&[(20, 10, 0), (1, 1, 5)]));
        let palette = [&[2, 0], &one[2..]].concat();
        let count = |channel_id, updates: &[&[u8]]| {
            Updates::default().check(Action::X224, &slow_message(channel_id, updates), IO_CHANNEL, PICTURE)
        };
        assert_eq!(count(IO_CHANNEL, &[&one]), Ok(100));
        assert_eq!(count(IO_CHANNEL, &[&one, &palette, &other]), Ok(301));
        assert_eq!(count(IO_CHANNEL + 1, &[&one]), Ok(0));
        assert!(count(IO_CHANNEL, &[&bitmap(&[(8192, 8192, 0); 2]), &one]).is_err());
    }
}
