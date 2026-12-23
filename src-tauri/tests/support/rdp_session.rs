//! The server side of a running RDP session, played by the test. The login is left out: the
//! session starts from a made-up [`Connected`] over real TLS. The TCP buffers are small, so
//! RAK's writes wait as soon as the test stops reading.

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_cliprdr::pdu::{Capabilities, ClipboardFormatId, ClipboardGeneralCapabilityFlags, ClipboardPdu, FormatDataRequest};
use ironrdp_cliprdr::pdu::{ClipboardProtocolVersion, FormatDataResponse, FormatListResponse};
use ironrdp_connector::connection_activation::ConnectionActivationFactory;
use ironrdp_connector::{ConnectionResult, DesktopSize};
use ironrdp_core::{decode, encode_vec, Encode};
use ironrdp_pdu::fast_path::{EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::mcs::{DisconnectProviderUltimatum, DisconnectReason, McsMessage, SendDataIndication};
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::capability_sets::{Bitmap, BitmapDrawingFlags, CapabilitySet, DemandActive, InputFlags, ServerDemandActive};
use ironrdp_pdu::rdp::finalization_messages::FontPdu;
use ironrdp_pdu::rdp::headers::{ServerDeactivateAll, ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu};
use ironrdp_pdu::x224::X224;
use ironrdp_svc::StaticChannelSet;
use remote_manager_lib::desktop::clipboard::LocalClipboard;
use remote_manager_lib::rdp::cert::CertState;
use remote_manager_lib::rdp::clipboard::{channel, ClipQueue};
use remote_manager_lib::rdp::config::{build_config, split_account};
use remote_manager_lib::rdp::connect::{Connected, UpgradedFramed};
use remote_manager_lib::rdp::input::RdpInput;
use remote_manager_lib::rdp::session::{run, ClipOpts, RdpConn, RdpEvent, SessionOpts};
use remote_manager_lib::rdp::RdpParams;
use remote_manager_lib::ssh::manager::Closeable;
use remote_manager_lib::tcp::Tcp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

use super::rdp_server::{self_signed, tls_acceptor};

const IO_CHANNEL: u16 = 1003;
const USER_CHANNEL: u16 = 1004;
const CLIP_CHANNEL: u16 = 1005;
const SHARE_ID: u32 = 0x1_0001;

/// A fast-path update without content, the smallest message a server can send.
pub const EMPTY_UPDATE: [u8; 2] = [0, 2];

/// The clipboard of the PC.
#[derive(Clone, Default)]
pub struct FakeClip {
    text: Arc<Mutex<Option<String>>>,
    pub reads: Arc<AtomicUsize>,
    pub writes: Arc<AtomicUsize>,
    held: Arc<Mutex<Option<Receiver<()>>>>,
}

/// Longest wait for something that is to come, on a busy machine.
const PATIENCE: Duration = Duration::from_secs(20);

/// Longest wait of a held access, so a session that waits for it fails its test instead of
/// hanging it.
pub const HELD: Duration = Duration::from_secs(8);

impl FakeClip {
    pub fn with(text: &str) -> Self {
        let clip = FakeClip::default();
        clip.copy(text);
        clip
    }

    /// The user copies `text` in some program.
    pub fn copy(&self, text: &str) {
        *self.text.lock().unwrap() = Some(text.into());
    }

    /// The next access waits until the returned end is dropped, at most [`HELD`].
    pub fn hold(&self) -> Sender<()> {
        let (release, held) = std::sync::mpsc::channel();
        *self.held.lock().unwrap() = Some(held);
        release
    }

    pub fn text(&self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }

    /// Wait until `done`: a session uses the clipboard on another thread.
    pub async fn until(&self, done: impl Fn(&FakeClip) -> bool) {
        let start = Instant::now();
        while !done(self) {
            assert!(start.elapsed() < PATIENCE, "{:?}, {:?} reads, {:?} writes", self.text(), self.reads, self.writes);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn access(&self, count: &AtomicUsize) {
        count.fetch_add(1, Ordering::SeqCst);
        let held = self.held.lock().unwrap().take();
        if let Some(held) = held {
            let _ = held.recv_timeout(HELD);
        }
    }
}

impl LocalClipboard for FakeClip {
    fn get_text(&mut self) -> Option<String> {
        self.access(&self.reads);
        self.text()
    }
    fn set_text(&mut self, t: &str) {
        self.access(&self.writes);
        self.copy(t);
    }
}

/// What RAK sent, as far as the tests look at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// Scan code, and whether the key went down.
    Key(u8, bool),
    /// Format list, and whether it offers anything.
    Offer(bool),
    /// Answer to a data request; `None`: refused.
    Text(Option<String>),
    ShutdownRequest,
    Other,
}

/// A session with the test as its server.
pub struct Played {
    pub server: tokio_rustls::server::TlsStream<TcpStream>,
    pub conn: RdpConn,
    pub frames: UnboundedReceiver<Vec<u8>>,
    pub events: UnboundedReceiver<RdpEvent>,
}

pub async fn play(clip: Option<FakeClip>) -> Played {
    let (framed, server) = connection().await;
    let queue = ClipQueue::default();
    let mut static_channels = StaticChannelSet::new();
    if let Some(c) = &clip {
        let c = channel(Box::new(c.clone()), queue.clone());
        let id = std::any::Any::type_id(&c);
        static_channels.insert(c);
        static_channels.attach_channel_id(id, CLIP_CHANNEL);
    }
    let result = connection_result(static_channels);
    let (ftx, frames) = unbounded_channel();
    let (etx, events) = unbounded_channel();
    let conn = run(
        Connected { framed, result, cert: CertState::Pinned },
        Box::new(move |p| {
            let _ = ftx.send(p);
        }),
        Arc::new(move |e| {
            let _ = etx.send(e);
        }),
        SessionOpts { fit: true, clip: clip.map(|c| ClipOpts { queue, local: Box::new(c) }) },
    );
    // RAK reads the TLS session tickets: a connection closed with unread data drops what is
    // still to be sent.
    tokio::time::sleep(Duration::from_millis(50)).await;
    Played { server, conn, frames, events }
}

/// TLS over loopback, RAK's end and the server's.
async fn connection() -> (UpgradedFramed, tokio_rustls::server::TlsStream<TcpStream>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let client = TcpSocket::new_v4().unwrap();
    client.set_send_buffer_size(4096).unwrap();
    let (tcp, accepted) = tokio::join!(client.connect(listener.local_addr().unwrap()), listener.accept());
    let acceptor = tls_acceptor(&self_signed());
    let accept_all: ironrdp_tls::CertificateValidationCallback = Arc::new(|_, _, _| true);
    let (tls, server) = tokio::join!(
        ironrdp_tls::upgrade_with_certificate_validation_callback(Tcp::new(tcp.unwrap()), "localhost", accept_all),
        acceptor.accept(accepted.unwrap().0)
    );
    (UpgradedFramed::new(tls.unwrap().0), server.unwrap())
}

fn connection_result(static_channels: StaticChannelSet) -> ConnectionResult {
    let params = RdpParams {
        host: "localhost".into(),
        port: 3389,
        username: "alice".into(),
        password: None,
        resolution: rm_vault::RdpResolution::Fit,
        color_depth: 32,
        clipboard: true,
        session_id: None,
        keyboard_layout: 0,
        vm_id: None,
    };
    let config = build_config(&params, &split_account("alice"), "", (64, 48), 100);
    ConnectionResult {
        selected_protocol: SecurityProtocol::HYBRID,
        kerberos_authenticated: false,
        io_channel_id: IO_CHANNEL,
        user_channel_id: USER_CHANNEL,
        message_channel_id: None,
        share_id: SHARE_ID,
        static_channels,
        desktop_size: DesktopSize { width: 64, height: 48 },
        input_flags: InputFlags::FASTPATH_INPUT_2,
        enable_server_pointer: false,
        pointer_software_rendering: true,
        refresh_rect_support: false,
        suppress_output_support: false,
        window_support_level: None,
        rail_support_level: None,
        drawing_orders_color_depth: None,
        monitor_layout: None,
        network_characteristics: None,
        activation_factory: ConnectionActivationFactory::new(config, IO_CHANNEL, USER_CHANNEL),
        compression_type: None,
        server_rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
    }
}

fn indication(channel_id: u16, user_data: Vec<u8>) -> Vec<u8> {
    let msg = SendDataIndication { initiator_id: USER_CHANNEL, channel_id, user_data: Cow::Owned(user_data) };
    encode_vec(&X224(McsMessage::SendDataIndication(msg))).unwrap()
}

fn share_control(share_control_pdu: ShareControlPdu) -> Vec<u8> {
    indication(IO_CHANNEL, encode_vec(&ShareControlHeader { share_control_pdu, pdu_source: 1002, share_id: SHARE_ID }).unwrap())
}

/// A fast-path message with one update, or a piece of one.
pub fn fast_path(update_code: UpdateCode, fragmentation: Fragmentation, data: &[u8]) -> Vec<u8> {
    let update = FastPathUpdatePdu { fragmentation, update_code, compression_flags: None, compression_type: None, data };
    let body = encode_vec(&update).unwrap();
    [encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), body.len())).unwrap(), body].concat()
}

fn share_data(share_data_pdu: ShareDataPdu) -> Vec<u8> {
    share_control(ShareControlPdu::Data(ShareDataHeader {
        share_data_pdu,
        stream_priority: ironrdp_pdu::rdp::headers::StreamPriority::Medium,
        compression_flags: ironrdp_pdu::rdp::headers::CompressionFlags::empty(),
        compression_type: ironrdp_pdu::rdp::client_info::CompressionType::K8,
    }))
}

/// A slow-path message with one update.
pub fn slow_path(data: &[u8]) -> Vec<u8> {
    share_data(ShareDataPdu::Update(data.into()))
}

fn clip_message(pdu: &impl Encode) -> Vec<u8> {
    let body = encode_vec(pdu).unwrap();
    // Channel PDU header: total length, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST.
    indication(CLIP_CHANNEL, [&(body.len() as u32).to_le_bytes()[..], &[3, 0, 0, 0], &body].concat())
}

/// The server hands over its clipboard.
pub fn server_text() -> Vec<u8> {
    clip_message(&ClipboardPdu::FormatDataResponse(FormatDataResponse::new_unicode_string("server text")))
}

fn read_clip_message(m: &[u8]) -> Sent {
    let u16_at = |i: usize| u16::from_le_bytes([m[i], m[i + 1]]);
    match (u16_at(0), u16_at(2)) {
        (2, _) => Sent::Offer(m.len() > 8),
        (5, 1) => {
            let units: Vec<u16> = m[8..].as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            Sent::Text(Some(String::from_utf16(&units).unwrap().trim_end_matches('\0').into()))
        }
        (5, _) => Sent::Text(None),
        _ => Sent::Other,
    }
}

/// The messages in `bytes`, which must end with a whole one.
fn read_messages(mut bytes: &[u8]) -> Vec<Sent> {
    let mut all = Vec::new();
    while !bytes.is_empty() {
        if bytes[0] & 3 == 0 {
            let len = match bytes[1] {
                n if n & 0x80 != 0 => usize::from(n & 0x7f) << 8 | usize::from(bytes[2]),
                n => usize::from(n),
            };
            for e in decode::<FastPathInput>(&bytes[..len]).unwrap().input_events() {
                all.push(match e {
                    FastPathInputEvent::KeyboardEvent(flags, code) => Sent::Key(*code, !flags.contains(KeyboardFlags::RELEASE)),
                    _ => Sent::Other,
                });
            }
            bytes = &bytes[len..];
            continue;
        }
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let McsMessage::SendDataRequest(r) = decode::<X224<McsMessage<'_>>>(&bytes[..len]).unwrap().0 else {
            panic!("not a data request");
        };
        all.push(match r.channel_id {
            CLIP_CHANNEL => read_clip_message(&r.user_data[8..]),
            _ => match decode::<ShareControlHeader>(&r.user_data).unwrap().share_control_pdu {
                ShareControlPdu::Data(ShareDataHeader { share_data_pdu: ShareDataPdu::ShutdownRequest, .. }) => Sent::ShutdownRequest,
                _ => Sent::Other,
            },
        });
        bytes = &bytes[len..];
    }
    all
}

pub fn key(code: u16, down: bool) -> RdpInput {
    RdpInput::Key { scancode: code, down }
}

impl Played {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.server.write_all(bytes).await.unwrap();
        self.server.flush().await.unwrap();
    }

    /// Everything RAK sends until it is quiet or closes.
    pub async fn read_all(&mut self) -> Vec<Sent> {
        self.read_until(|_| true).await
    }

    /// Everything RAK sends until it is quiet, but at least `count` messages.
    pub async fn read(&mut self, count: usize) -> Vec<Sent> {
        self.read_until(|sent| sent.len() >= count).await
    }

    /// Everything RAK sends until it is quiet and has sent what `enough` looks for. A message that
    /// waits for the clipboard thread may come later than a moment of quiet.
    pub async fn read_until(&mut self, enough: impl Fn(&[Sent]) -> bool) -> Vec<Sent> {
        let start = Instant::now();
        let mut sent = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_millis(300), self.server.read_buf(&mut sent)).await {
                Ok(Ok(1..)) => {}
                Err(_) if start.elapsed() < PATIENCE && !enough(&read_messages(&sent)) => {}
                _ => return read_messages(&sent),
            }
        }
    }

    /// Open the clipboard channel. RAK answers with a format list.
    pub async fn open_clipboard(&mut self) -> Vec<Sent> {
        let caps = Capabilities::new(ClipboardProtocolVersion::V2, ClipboardGeneralCapabilityFlags::empty());
        self.send(&clip_message(&ClipboardPdu::Capabilities(caps))).await;
        self.send(&clip_message(&ClipboardPdu::MonitorReady)).await;
        self.send(&clip_message(&ClipboardPdu::FormatListResponse(FormatListResponse::Ok))).await;
        self.read_until(|sent| sent.iter().any(|s| matches!(s, Sent::Offer(_)))).await
    }

    pub async fn request_text(&mut self) {
        let request = FormatDataRequest { format: ClipboardFormatId::CF_UNICODETEXT };
        self.send(&clip_message(&ClipboardPdu::FormatDataRequest(request))).await;
    }

    /// Let the user type until RAK waits for the server to read.
    pub async fn stall(&mut self) {
        for _ in 0..1000 {
            self.conn.input(key(0x1e, true));
            self.conn.input(key(0x1e, false));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// The server takes the desktop away; until [`Self::reactivate`] RAK waits for the next one.
    pub async fn deactivate(&mut self) {
        self.send(&share_control(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll))).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pub async fn reactivate(&mut self) {
        self.demand_active().await;
        self.font_map().await;
    }

    /// First half of a reactivation. RAK answers and then waits for [`Self::font_map`].
    pub async fn demand_active(&mut self) {
        let bitmap = Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: 80,
            desktop_height: 60,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        };
        let pdu = DemandActive { source_descriptor: "RDP".into(), capability_sets: vec![CapabilitySet::Bitmap(bitmap)] };
        self.send(&share_control(ShareControlPdu::ServerDemandActive(ServerDemandActive { pdu }))).await;
    }

    pub async fn font_map(&mut self) {
        self.send(&share_data(ShareDataPdu::FontMap(FontPdu::default()))).await;
    }

    /// The server ends the connection because the user has signed out there.
    pub async fn log_off(&mut self) {
        let end = DisconnectProviderUltimatum::from_reason(DisconnectReason::UserRequested);
        self.send(&encode_vec(&X224(McsMessage::DisconnectProviderUltimatum(end))).unwrap()).await;
    }

    pub fn close(&self) {
        self.conn.close();
    }

    /// The events until the session has ended and let go of the connection.
    pub async fn end_events(&mut self) -> Vec<RdpEvent> {
        let mut all = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), self.events.recv()).await {
                Ok(Some(e)) => all.push(e),
                Ok(None) => return all,
                Err(_) => panic!("the session still holds the connection, events so far: {all:?}"),
            }
        }
    }
}
