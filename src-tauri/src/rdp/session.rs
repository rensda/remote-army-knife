//! The active RDP session: one task owns the connection, the IronRDP state and the image.
//! Server frames → image → changed rectangles to the UI; UI input → fast-path input.
//! Mouse moves are coalesced (only the latest position counts), so a flood of moves can
//! never queue up; keys and buttons are never dropped.

use std::sync::{Arc, Mutex};

use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::Database;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason};
use ironrdp_tokio::FramedWrite as _;
use serde::Serialize;
use tokio::sync::{mpsc, Notify};

use super::cert::CertState;
use super::connect::{Connected, RdpError};
use super::frames::{FrameSink, Rect};
use super::input::{to_operations, RdpInput};
use crate::ssh::manager::Closeable;

/// Events for the UI (camelCase, tag `type`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RdpEvent {
    Connecting,
    CertQuestion { prompt_id: u64, host: String, port: u16, fingerprint: String, old_fingerprint: Option<String> },
    Credentials { prompt_id: u64, username: String, failed: u32 },
    Connected { width: u16, height: u16, cert: CertState },
    /// The server can follow the tab size (DisplayControl channel is ready).
    Resizable,
    Resized { width: u16, height: u16 },
    Pointer { visible: bool },
    Error { code: String },
    Closed,
}

pub type FrameOut = Box<dyn FnMut(Vec<u8>) + Send>;
pub type EventOut = Arc<dyn Fn(RdpEvent) + Send + Sync>;

pub(crate) enum Cmd {
    Input(RdpInput),
    Ack(usize),
    Resize { width: u16, height: u16, scale: u32 },
    ClipboardPoll,
    Close,
}

/// Handle to a running session. Dropping it does not end the session; [`Closeable::close`] does.
pub struct RdpConn {
    cmd: mpsc::UnboundedSender<Cmd>,
    mouse: Arc<Mutex<Option<(u16, u16)>>>,
    mouse_moved: Arc<Notify>,
}

impl RdpConn {
    pub fn input(&self, ev: RdpInput) {
        if let RdpInput::Move { x, y } = ev {
            *self.mouse.lock().unwrap_or_else(|e| e.into_inner()) = Some((x, y));
            self.mouse_moved.notify_one();
        } else {
            let _ = self.cmd.send(Cmd::Input(ev));
        }
    }

    pub fn ack(&self, bytes: usize) {
        let _ = self.cmd.send(Cmd::Ack(bytes));
    }

    /// Ask the server for a new desktop size (only if it supports DisplayControl).
    pub fn resize(&self, width: u16, height: u16, scale: u32) {
        let _ = self.cmd.send(Cmd::Resize { width, height, scale });
    }

    /// Check the local clipboard for new text to offer to the server.
    pub fn clipboard_poll(&self) {
        let _ = self.cmd.send(Cmd::ClipboardPoll);
    }
}

impl Closeable for RdpConn {
    fn close(&self) {
        let _ = self.cmd.send(Cmd::Close);
    }
}

/// How a session ended, as an event for the UI.
pub fn terminate_event(reason: &GracefulDisconnectReason) -> RdpEvent {
    match reason {
        GracefulDisconnectReason::UserInitiated => RdpEvent::Closed,
        _ => RdpEvent::Error { code: RdpError::Disconnected.code().to_string() },
    }
}

/// Start the session task for an established connection.
pub fn run(c: Connected, frames: FrameOut, events: EventOut) -> RdpConn {
    let (tx, rx) = mpsc::unbounded_channel();
    let mouse = Arc::new(Mutex::new(None));
    let mouse_moved = Arc::new(Notify::new());
    let conn = RdpConn { cmd: tx, mouse: mouse.clone(), mouse_moved: mouse_moved.clone() };
    tokio::spawn(async move {
        let end = Session::new(c, frames, events.clone()).run(rx, mouse, mouse_moved).await;
        events(end);
    });
    conn
}

struct Session {
    framed: super::connect::UpgradedFramed,
    stage: ActiveStage,
    image: DecodedImage,
    db: Database,
    sink: FrameSink,
    frames: FrameOut,
    events: EventOut,
    pointer_visible: bool,
    resizable_sent: bool,
}

enum Flow {
    Continue,
    End(RdpEvent),
}

fn io_end(_: impl std::fmt::Display) -> RdpEvent {
    RdpEvent::Error { code: RdpError::Disconnected.code().to_string() }
}

fn protocol_end(_: impl std::fmt::Display) -> RdpEvent {
    RdpEvent::Error { code: RdpError::Protocol(String::new()).code().to_string() }
}

impl Session {
    fn new(c: Connected, frames: FrameOut, events: EventOut) -> Self {
        let r = c.result;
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
            db: Database::new(),
            sink: FrameSink::default(),
            frames,
            events,
            pointer_visible: true,
            resizable_sent: false,
        }
    }

    async fn run(
        mut self,
        mut rx: mpsc::UnboundedReceiver<Cmd>,
        mouse: Arc<Mutex<Option<(u16, u16)>>>,
        mouse_moved: Arc<Notify>,
    ) -> RdpEvent {
        loop {
            let flow = tokio::select! {
                pdu = self.framed.read_pdu() => match pdu {
                    Ok((action, payload)) => self.server_frame(action, &payload).await,
                    Err(e) => Flow::End(io_end(e)),
                },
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
        let outputs = match self.stage.process(&mut self.image, action, payload, self.framed.last_read_at()) {
            Ok(o) => o,
            Err(e) => return Flow::End(protocol_end(e)),
        };
        let flow = self.outputs(outputs).await;
        if !self.resizable_sent && self.stage.display_control_ready() == Some(true) {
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
                        self.sink.update(self.image.data(), w, rect, |p| frames(p));
                    }
                    Flow::Continue
                }
                ActiveStageOutput::PointerHidden => self.pointer(false),
                ActiveStageOutput::PointerDefault | ActiveStageOutput::PointerBitmap(_) => self.pointer(true),
                ActiveStageOutput::Terminate(reason) => Flow::End(terminate_event(&reason)),
                ActiveStageOutput::DeactivateAll => {
                    // Desktop size change; handled with DisplayControl (plan 6, task 5).
                    Flow::End(protocol_end("deactivation is not handled yet"))
                }
                _ => Flow::Continue,
            };
            if let Flow::End(_) = flow {
                return flow;
            }
        }
        Flow::Continue
    }

    fn pointer(&mut self, visible: bool) -> Flow {
        if self.pointer_visible != visible {
            self.pointer_visible = visible;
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
                self.sink.ack(bytes, self.image.data(), w, |p| frames(p));
                Flow::Continue
            }
            Cmd::Resize { .. } | Cmd::ClipboardPoll => Flow::Continue,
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
        let j = serde_json::to_value(RdpEvent::CertQuestion {
            prompt_id: 3,
            host: "dc".into(),
            port: 3389,
            fingerprint: "SHA256:AA".into(),
            old_fingerprint: None,
        })
        .unwrap();
        assert_eq!(j["type"], "certQuestion");
        assert_eq!(j["promptId"], 3);
        assert_eq!(j["oldFingerprint"], serde_json::Value::Null);
        let j = serde_json::to_value(RdpEvent::Connected { width: 1, height: 2, cert: CertState::Pinned }).unwrap();
        assert_eq!(j["cert"], "pinned");
    }
}
