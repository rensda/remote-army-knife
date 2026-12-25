//! The active RDP session: one task owns the connection, the IronRDP state and the image.
//! Server frames → image → changed rectangles to the UI; UI input → fast-path input.
//! Mouse moves are coalesced (only the latest position counts), so a flood of moves can
//! never queue up; keys and buttons are never dropped.
//!
//! The task waits for as long as the server does not read what it writes, or does not go on with
//! a reactivation. Closing the tab does not wait for that (see [`run`]).

use std::sync::{Arc, Mutex};

use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::Database;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason};
use ironrdp_tokio::FramedWrite as _;
use serde::Serialize;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify, OwnedMutexGuard};
use tokio::time::{Duration, Instant};

use ironrdp_connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationState};
use ironrdp_connector::Sequence as _;

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_cliprdr::CliprdrClient;

use super::cert::CertState;
use super::clipboard::{self, ClipBridge, ClipQueue, LocalClipboard, TextHash};
use super::config::DisplayControl;
use super::connect::{Connected, RdpError};
use super::input::{to_operations, RdpInput};
use super::updates::Updates;
use crate::desktop::frames::{FrameSink, Rect, Turn};
use crate::dto::AddressDto;
use crate::ssh::manager::Closeable;
use crate::tcp::END_GRACE;

/// Events for the UI (camelCase, tag `type`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RdpEvent {
    /// The first event of every attempt: `address` is where this one goes, for a Hyper-V session
    /// with the VM it names to the host.
    Connecting {
        address: AddressDto,
        #[serde(skip_serializing_if = "Option::is_none")]
        vm: Option<String>,
    },
    Credentials {
        prompt_id: u64,
        username: String,
        failed: u32,
    },
    Connected {
        width: u16,
        height: u16,
        cert: CertState,
        /// With the user name that logged in (the prompt may have asked for it).
        address: AddressDto,
    },
    /// The server can follow the tab size (DisplayControl channel is ready).
    Resizable,
    Resized {
        width: u16,
        height: u16,
    },
    Pointer {
        visible: bool,
    },
    Error {
        code: String,
    },
    Closed,
}

pub type FrameOut = Box<dyn FnMut(Vec<u8>) + Send>;
pub type EventOut = Arc<dyn Fn(RdpEvent) + Send + Sync>;

type SharedClipboard = AsyncMutex<Box<dyn LocalClipboard>>;

pub(crate) enum Cmd {
    Input(RdpInput),
    Ack(usize),
    Resize {
        width: u16,
        height: u16,
        scale: u32,
    },
    /// Local text a poll found. The lock on the clipboard goes along, so the next poll starts
    /// only once this one is settled.
    ClipboardOffer(TextHash, OwnedMutexGuard<Box<dyn LocalClipboard>>),
    Close,
}

/// Handle to a running session, which ends with [`Closeable::close`].
#[derive(Clone)]
pub struct RdpConn {
    cmd: mpsc::UnboundedSender<Cmd>,
    mouse: Arc<Mutex<Option<(u16, u16)>>>,
    mouse_moved: Arc<Notify>,
    /// `None`: the session does not share the clipboard.
    clip: Option<Arc<SharedClipboard>>,
    clip_queue: Option<ClipQueue>,
    closing: watch::Sender<bool>,
}

impl RdpConn {
    pub fn input(&self, ev: RdpInput) {
        if let RdpInput::Move { x, y } = ev {
            *self.mouse.lock().unwrap_or_else(|e| e.into_inner()) = Some((x, y));
            self.mouse_moved.notify_one();
        } else {
            // A click or key applies at the latest pointer position: send a pending move first,
            // on the same channel, so the session cannot reorder the two.
            let pending = self.mouse.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some((x, y)) = pending {
                let _ = self.cmd.send(Cmd::Input(RdpInput::Move { x, y }));
            }
            let _ = self.cmd.send(Cmd::Input(ev));
        }
    }

    pub fn ack(&self, bytes: usize) {
        let _ = self.cmd.send(Cmd::Ack(bytes));
    }

    /// A handle without a session behind it (tests).
    #[cfg(test)]
    pub(crate) fn with_receiver() -> (RdpConn, mpsc::UnboundedReceiver<Cmd>) {
        let (cmd, rx) = mpsc::unbounded_channel();
        (RdpConn { cmd, ..RdpConn::detached() }, rx)
    }

    #[cfg(test)]
    pub(crate) fn detached() -> RdpConn {
        let (cmd, _) = mpsc::unbounded_channel();
        RdpConn {
            cmd,
            mouse: Arc::default(),
            mouse_moved: Arc::default(),
            clip: None,
            clip_queue: None,
            closing: watch::Sender::new(false),
        }
    }

    /// Ask the server for a new desktop size (only if it supports DisplayControl).
    pub fn resize(&self, width: u16, height: u16, scale: u32) {
        let _ = self.cmd.send(Cmd::Resize { width, height, scale });
    }

    /// Check the local clipboard for new text to offer to the server, if `may_share` says that it
    /// may be shared now. It is read here and not when the session gets to it: the server decides
    /// how long the session waits. Skipped while an earlier poll still reads or waits; the next
    /// one comes a second later.
    ///
    /// Another program decides how long the read takes, so never call this on a thread of the
    /// runtime. `may_share` has to hold after the read as well: a slow one may have got a text
    /// copied since.
    pub fn clipboard_poll(&self, may_share: impl Fn() -> bool) {
        let Some(Ok(mut local)) = self.clip.clone().map(|c| c.try_lock_owned()) else { return };
        if !may_share() {
            return;
        }
        if let Some(text) = clipboard::poll(&mut *local).filter(|_| may_share()) {
            let _ = self.cmd.send(Cmd::ClipboardOffer(text, local));
        }
    }
}

impl Closeable for RdpConn {
    fn close(&self) {
        if let Some(q) = &self.clip_queue {
            q.close();
        }
        // The command marks the end of what is still to be sent. It comes before the signal, so
        // a closed session finds it before the server's next message.
        let _ = self.cmd.send(Cmd::Close);
        self.closing.send_replace(true);
    }
}

/// How a session ended, as an event for the UI.
pub fn terminate_event(reason: &GracefulDisconnectReason) -> RdpEvent {
    match reason {
        GracefulDisconnectReason::UserInitiated => RdpEvent::Closed,
        _ => RdpEvent::Error { code: RdpError::Disconnected.code().to_string() },
    }
}

/// Per-session options for [`run`].
pub struct SessionOpts {
    /// The desktop follows the tab size (resolution option "fit").
    pub fit: bool,
    /// `None`: the session does not share the clipboard.
    pub clip: Option<ClipOpts>,
}

pub struct ClipOpts {
    /// The queue the CLIPRDR backend writes to (see `config::channel_setup`).
    pub queue: ClipQueue,
    /// The clipboard that [`RdpConn::clipboard_poll`] reads.
    pub local: Box<dyn LocalClipboard>,
}

/// Start the session task for an established connection. It sends one end event, as the last
/// one: at once when the tab is closed, whatever the session waits for. What was typed before
/// closing is still sent, if the server takes it within [`END_GRACE`].
pub fn run(c: Connected, mut frames: FrameOut, events: EventOut, opts: SessionOpts) -> RdpConn {
    let (tx, rx) = mpsc::unbounded_channel();
    let mouse = Arc::new(Mutex::new(None));
    let mouse_moved = Arc::new(Notify::new());
    let (closing_tx, mut closing) = watch::channel(false);
    let (queue, local) = opts.clip.map(|c| (c.queue, c.local)).unzip();
    let conn = RdpConn {
        cmd: tx,
        mouse: mouse.clone(),
        mouse_moved: mouse_moved.clone(),
        clip: local.map(|l| Arc::new(AsyncMutex::new(l))),
        clip_queue: queue.clone(),
        closing: closing_tx,
    };
    let tcp = c.framed.get_inner().0.get_ref().0.end();
    tokio::spawn(async move {
        // The UI hears nothing of a closed session, although it may still go on for a moment.
        let (closed, tell) = (closing.clone(), events.clone());
        let session_events: EventOut = Arc::new(move |e| {
            if !*closed.borrow() {
                tell(e)
            }
        });
        let closed = closing.clone();
        let session_frames: FrameOut = Box::new(move |p| {
            if !*closed.borrow() {
                frames(p)
            }
        });
        let session = Session::new(c, session_frames, session_events, opts.fit, queue).run(rx, mouse, mouse_moved);
        tokio::pin!(session);
        let end = tokio::select! {
            biased;
            _ = closing.changed() => None,
            end = &mut session => Some(end),
        };
        let closed = end.is_none();
        events(end.unwrap_or(RdpEvent::Closed));
        if closed {
            tcp.soon();
            let _ = tokio::time::timeout(END_GRACE, session).await;
        }
    });
    conn
}

/// Shortest time between two pointer events for the UI. A server can show and hide the pointer
/// with a few bytes each, far faster than the UI handles events.
const POINTER_EVERY: Duration = Duration::from_millis(50);

/// Whether the remote pointer is visible, and what the UI knows of it.
struct Pointer {
    visible: bool,
    told: bool,
    /// Earliest time of the next event.
    next: Instant,
}

impl Pointer {
    fn new(now: Instant) -> Self {
        Pointer { visible: true, told: true, next: now }
    }

    fn pending(&self) -> bool {
        self.visible != self.told
    }

    /// The state to tell the UI now, if it changed and the last event is long enough ago.
    fn due(&mut self, now: Instant) -> Option<bool> {
        if !self.pending() || now < self.next {
            return None;
        }
        self.told = self.visible;
        self.next = now + POINTER_EVERY;
        Some(self.visible)
    }
}

struct Session {
    framed: super::connect::UpgradedFramed,
    stage: ActiveStage,
    image: DecodedImage,
    updates: Updates,
    turn: Turn,
    db: Database,
    sink: FrameSink,
    frames: FrameOut,
    events: EventOut,
    pointer: Pointer,
    resizable_sent: bool,
    fit: bool,
    clip: Option<ClipQueue>,
    activation: ConnectionActivationFactory,
}

enum Flow {
    Continue,
    End(RdpEvent),
}

async fn clipboard_ready(clip: &Option<ClipQueue>) {
    match clip {
        Some(queue) => queue.ready().await,
        None => std::future::pending().await,
    }
}

fn io_end(_: impl std::fmt::Display) -> RdpEvent {
    RdpEvent::Error { code: RdpError::Disconnected.code().to_string() }
}

/// Whether `frame` is a message on this channel.
fn on_channel(frame: &[u8], channel_id: u16) -> bool {
    ironrdp_pdu::mcs::decode_send_data_indication(frame).is_ok_and(|ctx| ctx.channel_id == channel_id)
}

fn protocol_end(_: impl std::fmt::Display) -> RdpEvent {
    RdpEvent::Error { code: RdpError::Protocol(String::new()).code().to_string() }
}

impl Session {
    fn new(c: Connected, frames: FrameOut, events: EventOut, fit: bool, clip: Option<ClipQueue>) -> Self {
        let r = c.result;
        let activation = r.activation_factory;
        let image = DecodedImage::new(PixelFormat::RgbA32, r.desktop_size.width, r.desktop_size.height);
        let stage = ActiveStageBuilder {
            static_channels: r.static_channels,
            user_channel_id: r.user_channel_id,
            io_channel_id: r.io_channel_id,
            message_channel_id: r.message_channel_id,
            share_id: r.share_id,
            compression_type: r.compression_type,
            enable_server_pointer: r.enable_server_pointer,
            pointer_software_rendering: r.pointer_software_rendering,
        }
        .build();
        Session {
            framed: c.framed,
            stage,
            image,
            updates: Updates::default(),
            turn: Turn::default(),
            db: Database::new(),
            sink: FrameSink::default(),
            frames,
            events,
            pointer: Pointer::new(Instant::now()),
            resizable_sent: false,
            fit,
            clip,
            activation,
        }
    }

    async fn run(
        mut self,
        mut rx: mpsc::UnboundedReceiver<Cmd>,
        mouse: Arc<Mutex<Option<(u16, u16)>>>,
        mouse_moved: Arc<Notify>,
    ) -> RdpEvent {
        let (w, h) = (self.image.width(), self.image.height());
        let frames = &mut self.frames;
        self.sink.resize_marker(w, h, frames);
        loop {
            // biased: user commands (close, keys, clicks) and mouse moves first, so a busy
            // screen cannot delay input or closing; server data when nothing else is waiting.
            let flow = tokio::select! {
                biased;
                cmd = rx.recv() => match cmd {
                    None | Some(Cmd::Close) => {
                        self.shutdown().await;
                        Flow::End(RdpEvent::Closed)
                    }
                    Some(cmd) => self.command(cmd).await,
                },
                _ = mouse_moved.notified() => {
                    let pos = mouse.lock().unwrap_or_else(|e| e.into_inner()).take();
                    match pos {
                        Some((x, y)) => self.input(RdpInput::Move { x, y }).await,
                        None => Flow::Continue,
                    }
                }
                _ = tokio::time::sleep_until(self.pointer.next), if self.pointer.pending() => self.tell_pointer(),
                _ = clipboard_ready(&self.clip) => self.clipboard_out().await,
                pdu = self.framed.read_pdu() => match pdu {
                    Ok((action, payload)) => {
                        // One read can bring thousands of tiny messages: let other tasks run.
                        tokio::task::coop::consume_budget().await;
                        self.server_frame(action, &payload).await
                    }
                    Err(e) => Flow::End(io_end(e)),
                },
            };
            if let Flow::End(e) = flow {
                return e;
            }
        }
    }

    async fn write(&mut self, frame: &[u8]) -> Flow {
        match self.framed.write_all(frame).await {
            Ok(()) => Flow::Continue,
            Err(e) => Flow::End(io_end(e)),
        }
    }

    async fn server_frame(&mut self, action: ironrdp_pdu::Action, payload: &[u8]) -> Flow {
        match self.updates.check(action, payload, self.activation.io_channel_id(), self.image.data().len()) {
            Ok(pixels) => self.turn.draw(pixels).await,
            Err(e) => return Flow::End(protocol_end(e)),
        }
        let outputs = match self.stage.process(&mut self.image, action, payload, self.framed.last_read_at()) {
            Ok(o) => o,
            Err(e) => return Flow::End(protocol_end(e)),
        };
        let mut flow = self.outputs(outputs).await;
        if matches!(flow, Flow::Continue) {
            flow = self.clipboard_out().await;
        }
        if self.fit && !self.resizable_sent && self.display_control_ready() {
            self.resizable_sent = true;
            (self.events)(RdpEvent::Resizable);
        }
        flow
    }

    async fn outputs(&mut self, outputs: Vec<ActiveStageOutput>) -> Flow {
        for out in outputs {
            let flow = match out {
                ActiveStageOutput::ResponseFrame(f) => self.write(&f).await,
                ActiveStageOutput::GraphicsUpdate(r) => {
                    let (w, h) = (self.image.width(), self.image.height());
                    if let Some(rect) = Rect::from_inclusive(r.left, r.top, r.right, r.bottom, w, h) {
                        let frames = &mut self.frames;
                        self.sink.update(self.image.data(), w, rect, frames);
                    }
                    Flow::Continue
                }
                ActiveStageOutput::PointerHidden => self.pointer(false),
                ActiveStageOutput::PointerDefault | ActiveStageOutput::PointerBitmap(_) => self.pointer(true),
                ActiveStageOutput::Terminate(reason) => Flow::End(terminate_event(&reason)),
                ActiveStageOutput::DeactivateAll => Box::pin(self.reactivate()).await,
                _ => Flow::Continue,
            };
            if let Flow::End(_) = flow {
                return flow;
            }
        }
        Flow::Continue
    }

    /// Ask for a new desktop size over DisplayControl. Without the channel, with a fixed
    /// resolution, or when the size is unchanged, nothing happens (the UI only scales).
    async fn resize(&mut self, width: u16, height: u16, scale: u32) -> Flow {
        let (width, height) = super::config::clamp_size(u32::from(width), u32::from(height));
        if !self.fit || (width, height) == (self.image.width(), self.image.height()) {
            return Flow::Continue;
        }
        match self.encode_resize(width, height, scale) {
            Some(Ok(frame)) => self.write(&frame).await,
            Some(Err(end)) => Flow::End(end),
            None => Flow::Continue,
        }
    }

    /// The resize request; `None` while the server cannot take one. (`ActiveStage::encode_resize`
    /// only finds an unwrapped `DisplayControlClient`.)
    fn encode_resize(&mut self, width: u16, height: u16, scale: u32) -> Option<Result<Vec<u8>, RdpEvent>> {
        let dvc = self.stage.get_dvc::<DisplayControl>().filter(|d| d.processor().0.ready())?;
        let client = &dvc.processor().0;
        let msgs = client.encode_single_primary_monitor(dvc.channel_id(), u32::from(width), u32::from(height), Some(scale), None);
        Some(msgs.map_err(protocol_end).and_then(|m| self.stage.encode_dvc_messages(m).map_err(protocol_end)))
    }

    /// The Display Control channel is open and the server sent its capabilities.
    fn display_control_ready(&self) -> bool {
        self.stage.get_dvc::<DisplayControl>().is_some_and(|d| d.processor().0.ready())
    }

    /// Deactivation-Reactivation Sequence (MS-RDPBCGR 1.3.1.3): the server changed the
    /// desktop (usually after our resize request). Run the activation again, then start
    /// over with an image of the new size.
    ///
    /// Only the picture and the input stop meanwhile (3.2.5.5.1), so messages for the channels
    /// are handled as usual: the programs of the server that send them, such as the one for the
    /// clipboard, know nothing of it.
    async fn reactivate(&mut self) -> Flow {
        let mut seq = self.activation.create();
        let mut buf = ironrdp_core::WriteBuf::new();
        loop {
            buf.clear();
            let step = match seq.next_pdu_hint() {
                Some(hint) => {
                    let pdu = match self.framed.read_by_hint(hint).await {
                        Ok(p) => p,
                        Err(e) => return Flow::End(io_end(e)),
                    };
                    if !on_channel(&pdu, seq.io_channel_id()) {
                        // One read can bring thousands of tiny messages: let other tasks run.
                        tokio::task::coop::consume_budget().await;
                        match self.server_frame(ironrdp_pdu::Action::X224, &pdu).await {
                            Flow::Continue => continue,
                            end => return end,
                        }
                    }
                    seq.step(&pdu, self.framed.last_read_at(), &mut buf)
                }
                None => seq.step_no_input(&mut buf),
            };
            if let Err(e) = step {
                return Flow::End(io_end(e));
            }
            if !buf.filled().is_empty() {
                if let Flow::End(e) = self.write(buf.filled()).await {
                    return Flow::End(e);
                }
            }
            match seq.connection_activation_state() {
                ConnectionActivationState::Finalized {
                    desktop_size,
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                    ..
                } => {
                    if !self.stage.reactivate(
                        seq.io_channel_id(),
                        seq.user_channel_id(),
                        share_id,
                        enable_server_pointer,
                        pointer_software_rendering,
                        static_channel_chunk_size,
                    ) {
                        return Flow::End(protocol_end("invalid static channel chunk size"));
                    }
                    if !super::config::server_size_ok(desktop_size.width, desktop_size.height) {
                        return Flow::End(protocol_end("desktop size out of range"));
                    }
                    self.image = DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                    let frames = &mut self.frames;
                    // Otherwise the event goes out with the marker, once the UI has caught up.
                    if self.sink.resize_marker(desktop_size.width, desktop_size.height, frames) {
                        (self.events)(RdpEvent::Resized { width: desktop_size.width, height: desktop_size.height });
                    }
                    self.sink.reset(desktop_size.width, desktop_size.height);
                    return Flow::Continue;
                }
                ConnectionActivationState::Redirected { .. } => {
                    return Flow::End(protocol_end("server redirection is not supported"))
                }
                _ => {}
            }
        }
    }

    /// Send what the clipboard backend queued (format list, data, paste request).
    async fn clipboard_out(&mut self) -> Flow {
        let Some(queue) = self.clip.clone() else { return Flow::Continue };
        for m in queue.take() {
            let Some(c) = self.stage.get_svc_processor_mut::<CliprdrClient>() else { break };
            let msgs = match m {
                ClipboardMessage::SendInitiateCopy(formats) => c.initiate_copy(&formats),
                ClipboardMessage::SendFormatData(data) => c.submit_format_data(data),
                ClipboardMessage::SendInitiatePaste(format) => c.initiate_paste(format),
                _ => continue,
            };
            let msgs = match msgs {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(error = %e, "clipboard: message refused by the CLIPRDR channel");
                    continue;
                }
            };
            let frame = match self.stage.process_svc_processor_messages(msgs) {
                Ok(f) => f,
                Err(e) => return Flow::End(protocol_end(e)),
            };
            if !frame.is_empty() {
                if let Flow::End(e) = self.write(&frame).await {
                    return Flow::End(e);
                }
            }
        }
        Flow::Continue
    }

    fn pointer(&mut self, visible: bool) -> Flow {
        self.pointer.visible = visible;
        self.tell_pointer()
    }

    fn tell_pointer(&mut self) -> Flow {
        if let Some(visible) = self.pointer.due(Instant::now()) {
            (self.events)(RdpEvent::Pointer { visible });
        }
        Flow::Continue
    }

    async fn command(&mut self, cmd: Cmd) -> Flow {
        match cmd {
            Cmd::Input(ev) => self.input(ev).await,
            Cmd::Ack(bytes) => {
                let w = self.image.width();
                let frames = &mut self.frames;
                if let Some((width, height)) = self.sink.ack(bytes, self.image.data(), w, frames) {
                    (self.events)(RdpEvent::Resized { width, height });
                }
                Flow::Continue
            }
            Cmd::Resize { width, height, scale } => self.resize(width, height, scale).await,
            Cmd::ClipboardOffer(text, next_poll) => {
                if let Some(b) =
                    self.stage.get_svc_processor_mut::<CliprdrClient>().and_then(|c| c.downcast_backend_mut::<ClipBridge>())
                {
                    b.offer(text, next_poll);
                }
                Flow::Continue
            }
            Cmd::Close => unreachable!("handled by the loop"),
        }
    }

    async fn input(&mut self, ev: RdpInput) -> Flow {
        let events = match &ev {
            RdpInput::ReleaseAll => self.db.release_all(),
            other => match to_operations(other) {
                Some(ops) => self.db.apply(ops),
                None => return Flow::Continue,
            },
        };
        let outputs = match self.stage.process_fastpath_input(&mut self.image, &events) {
            Ok(o) => o,
            Err(e) => return Flow::End(protocol_end(e)),
        };
        self.outputs(outputs).await
    }

    /// Tell the server we are leaving (the Windows session stays, like closing mstsc).
    async fn shutdown(&mut self) {
        if let Ok(outputs) = self.stage.graceful_shutdown() {
            for out in outputs {
                if let ActiveStageOutput::ResponseFrame(f) = out {
                    let _ = self.framed.write_all(&f).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_initiated_terminate_is_closed() {
        assert_eq!(terminate_event(&GracefulDisconnectReason::UserInitiated), RdpEvent::Closed);
    }

    #[test]
    fn other_terminate_is_disconnected_error() {
        for r in [GracefulDisconnectReason::ServerInitiated, GracefulDisconnectReason::Other("logon elsewhere".into())] {
            assert_eq!(terminate_event(&r), RdpEvent::Error { code: "rdp.disconnected".into() });
        }
    }

    #[test]
    fn event_json_shape() {
        let j = serde_json::to_value(RdpEvent::Credentials { prompt_id: 3, username: "alice".into(), failed: 1 }).unwrap();
        assert_eq!(j["type"], "credentials");
        assert_eq!(j["promptId"], 3);
        let address = AddressDto::new("dc", 3389, Some("alice"));
        let j = serde_json::to_value(RdpEvent::Connected { width: 1, height: 2, cert: CertState::Pinned, address }).unwrap();
        assert_eq!(j["cert"], "pinned");
        assert_eq!(j["address"], serde_json::json!({ "host": "dc", "port": 3389, "username": "alice" }));
        let connecting = |vm: Option<&str>| {
            let address = AddressDto::new("hv", 2179, None);
            serde_json::to_value(RdpEvent::Connecting { address, vm: vm.map(String::from) }).unwrap()
        };
        let address = serde_json::json!({ "host": "hv", "port": 2179 });
        assert_eq!(connecting(Some("Win11")), serde_json::json!({ "type": "connecting", "address": address, "vm": "Win11" }));
        assert_eq!(connecting(None), serde_json::json!({ "type": "connecting", "address": address }));
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::*;

    #[test]
    fn pointer_flicker_is_told_at_most_every_50_ms_and_ends_with_the_last_state() {
        let start = Instant::now();
        let mut p = Pointer::new(start);
        let mut told = Vec::new();
        for i in 0..100_000u32 {
            p.visible = i % 2 == 1; // hidden, visible, hidden, ...
            told.extend(p.due(start + Duration::from_micros(u64::from(i))));
        }
        assert_eq!(told, vec![false, true], "100 ms of flicker");
        p.visible = false;
        assert!(p.pending());
        assert_eq!(p.due(start + Duration::from_secs(1)), Some(false));
        assert!(!p.pending());
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    #[test]
    fn pending_move_goes_out_before_a_button() {
        let (conn, mut rx) = RdpConn::with_receiver();
        conn.input(RdpInput::Move { x: 5, y: 6 });
        conn.input(RdpInput::Button { button: 0, down: true });
        assert!(matches!(rx.try_recv(), Ok(Cmd::Input(RdpInput::Move { x: 5, y: 6 }))));
        assert!(matches!(rx.try_recv(), Ok(Cmd::Input(RdpInput::Button { button: 0, down: true }))));
        assert!(conn.mouse.lock().unwrap().is_none(), "move consumed");
        conn.input(RdpInput::Key { scancode: 0x1e, down: true });
        assert!(matches!(rx.try_recv(), Ok(Cmd::Input(RdpInput::Key { .. }))), "no stale move repeated");
    }
}
