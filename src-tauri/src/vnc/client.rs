//! The VNC connection: handshake (security None / VNC authentication, up to three password
//! attempts, each on a fresh stream), then two tasks:
//! - the reader decodes server messages into the framebuffer and sends changed areas,
//! - the control task sends input, clipboard text and update requests. The next update is
//!   only requested once the UI has caught up (flow control).
//!
//! A write waits for as long as the server does not read. So nothing the server sends may
//! queue for the control task ([`Updates`]), and the end of the session does not wait for a
//! write ([`Control::run`]), nor for the reader to run out of data ([`ReaderTask::pause`]).
//!
//! The stream is anything `AsyncRead + AsyncWrite` (TCP, SSH channel); a [`KeepAlive`]
//! (e.g. the tunnel's SSH connection) lives as long as the session.

use std::any::Any;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::ard::{ard_response, parse_params as parse_ard_params, SysRng};
use super::auth::vnc_response;
use super::decode::{copy_rect, Decoder, Framebuffer};
use super::proto::*;
use super::{tunnel, VncParams};
use crate::desktop::clipboard::{ClipboardThread, LocalClipboard};
use crate::desktop::frames::{FrameSink, Rect, Turn};
use crate::dto::AddressDto;
use crate::ssh::client::SshError;
use crate::ssh::manager::Closeable;
use crate::tcp::{End, Tcp, END_GRACE};

pub const TCP_TIMEOUT: Duration = Duration::from_secs(15);
/// Version, security and ServerInit, without the time the user needs for a password.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_AUTH_FAILURES: u32 = 3;
/// Largest compressed ZRLE rectangle.
pub const MAX_ZRLE: usize = 64 << 20;
/// The read buffer keeps at most this much room between messages.
const KEPT_BUFFER: usize = 1 << 20;

/// Whatever must stay alive while the session runs (e.g. the SSH tunnel).
pub type KeepAlive = Option<Box<dyn Any + Send>>;
pub type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VncError {
    Unreachable,
    Timeout,
    UnsupportedSecurity,
    AuthFailed,
    NoPassword,
    /// The server refused with this reason.
    Refused(String),
    /// Internal detail; only the code reaches the UI.
    Protocol(String),
    Disconnected,
    TunnelSessionMissing,
    /// Tunnel setup failed; carries the error code (`vnc.tunnel_failed`).
    Tunnel(&'static str),
    /// The tunnel's SSH login failed, its host key check included, or such a check later on.
    TunnelLogin(SshError),
    NotConnected,
}

impl VncError {
    pub fn code(&self) -> &'static str {
        match self {
            VncError::Unreachable => "vnc.unreachable",
            VncError::Timeout => "vnc.timeout",
            VncError::UnsupportedSecurity => "vnc.unsupported_security",
            VncError::AuthFailed => "vnc.auth_failed",
            VncError::NoPassword => "vnc.no_password",
            VncError::Refused(_) => "vnc.refused",
            VncError::Protocol(_) => "vnc.protocol",
            VncError::Disconnected => "vnc.disconnected",
            VncError::TunnelSessionMissing => "vnc.tunnel_session_missing",
            VncError::Tunnel(code) => code,
            VncError::TunnelLogin(e) => e.code(),
            VncError::NotConnected => "vnc.not_connected",
        }
    }
}

impl From<ProtoError> for VncError {
    fn from(e: ProtoError) -> Self {
        match e {
            ProtoError::Refused(r) => VncError::Refused(r),
            other => VncError::Protocol(other.to_string()),
        }
    }
}

impl From<std::io::Error> for VncError {
    fn from(_: std::io::Error) -> Self {
        VncError::Disconnected
    }
}

/// What the connection needs from the user.
#[async_trait]
pub trait VncUi: Send + Sync {
    /// The VNC password; `failed` = attempts that failed so far. `user`: the Mac sign-in
    /// (security type 30) needs a user name too; `Some` = ask for it, pre-filled with this
    /// (the session's user, possibly empty). `None` = cancelled.
    async fn ask_password(&self, failed: u32, user: Option<&str>) -> Option<PasswordAnswer>;
}

/// What the user answered. `user` is only set when it was asked for; it is used for this
/// connection only.
pub struct PasswordAnswer {
    pub user: Option<String>,
    pub password: Zeroizing<String>,
    /// Save the password with the session.
    pub save: bool,
}

/// The password that worked. `Debug` hides it.
pub struct Login {
    pub password: Option<Zeroizing<String>>,
    /// The user typed it and ticked "save".
    pub save: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("password", &self.password.as_ref().map(|_| "***")).field("save", &self.save).finish()
    }
}

/// Buffered, bounded reading of RFB data.
struct Reader<R> {
    r: R,
    buf: Vec<u8>,
    /// The bytes of `buf` before this position are used up.
    pos: usize,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    fn new(r: R) -> Self {
        Reader { r, buf: Vec::new(), pos: 0 }
    }

    /// What was received and not used yet.
    fn rest(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Receives more; called when the rest is only the beginning of a message. That beginning
    /// moves to the front here, so a byte moves at most once however many messages were in
    /// the buffer. Room that one large message needed is given back.
    async fn fill(&mut self) -> Result<(), VncError> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
            self.buf.shrink_to(KEPT_BUFFER);
        }
        self.buf.reserve(64 << 10);
        if self.r.read_buf(&mut self.buf).await? == 0 {
            return Err(VncError::Disconnected);
        }
        Ok(())
    }

    async fn parse<T>(&mut self, f: impl Fn(&[u8]) -> Result<Option<(T, usize)>, ProtoError>) -> Result<T, VncError> {
        loop {
            if let Some((t, n)) = f(self.rest())? {
                self.pos += n;
                return Ok(t);
            }
            self.fill().await?;
        }
    }

    async fn exact(&mut self, n: usize) -> Result<Vec<u8>, VncError> {
        while self.rest().len() < n {
            self.fill().await?;
        }
        let data = self.rest()[..n].to_vec();
        self.pos += n;
        Ok(data)
    }

    /// Reads and drops whatever comes until the stream ends.
    async fn drain(&mut self) {
        loop {
            self.buf.clear();
            self.pos = 0;
            if self.fill().await.is_err() {
                return;
            }
        }
    }

    async fn skip(&mut self, mut n: usize) -> Result<(), VncError> {
        loop {
            let k = n.min(self.rest().len());
            self.pos += k;
            n -= k;
            if n == 0 {
                return Ok(());
            }
            self.fill().await?;
        }
    }
}

/// A connection after ServerInit, ready for [`run`].
pub struct Handshaked<S> {
    reader: Reader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    pub init: ServerInit,
    pf: PixelFormat,
    keep: KeepAlive,
}

enum Attempt<S> {
    Done(Handshaked<S>),
    /// `ard`: the Mac sign-in (type 30) is in play, so the prompt also asks for the user.
    NeedPassword {
        ard: bool,
    },
    AuthFailed {
        ard: bool,
    },
}

async fn handshake<S: AsyncRead + AsyncWrite + Send>(
    stream: S,
    keep: &mut KeepAlive,
    username: Option<&str>,
    password: Option<&str>,
    pf: PixelFormat,
) -> Result<Attempt<S>, VncError> {
    let (r, mut w) = tokio::io::split(stream);
    let mut rd = Reader::new(r);
    let ver: [u8; 12] = rd.exact(12).await?.try_into().expect("exact(12) returns 12 bytes");
    let version = parse_version(&ver)?;
    w.write_all(version.reply()).await?;
    #[derive(PartialEq)]
    enum Auth {
        None,
        Vnc,
        /// Apple Remote Desktop (type 30) with this user name.
        Ard(String),
    }
    let auth = if version == Version::V3_3 {
        match rd.parse(parse_security_v33).await? {
            1 => Auth::None,
            2 => Auth::Vnc,
            _ => return Err(VncError::UnsupportedSecurity),
        }
    } else {
        let types = rd.parse(parse_security_types).await?;
        let user = username.filter(|u| !u.is_empty());
        if types.contains(&1) {
            w.write_all(&[1]).await?;
            Auth::None
        } else if let (Some(user), true) = (user, types.contains(&30)) {
            if password.is_none() {
                return Ok(Attempt::NeedPassword { ard: true });
            }
            w.write_all(&[30]).await?;
            Auth::Ard(user.to_string())
        } else if types.contains(&2) {
            if password.is_none() {
                return Ok(Attempt::NeedPassword { ard: false });
            }
            w.write_all(&[2]).await?;
            Auth::Vnc
        } else if types.contains(&30) {
            // Only the Mac sign-in is offered and the session has no user: ask for it.
            return Ok(Attempt::NeedPassword { ard: true });
        } else {
            return Err(VncError::UnsupportedSecurity);
        }
    };
    let use_auth = auth != Auth::None;
    match &auth {
        Auth::None => {}
        Auth::Vnc => {
            let Some(pw) = password else { return Ok(Attempt::NeedPassword { ard: false }) };
            let challenge: [u8; 16] = rd.exact(16).await?.try_into().expect("exact(16) returns 16 bytes");
            w.write_all(&vnc_response(pw, &challenge)).await?;
        }
        Auth::Ard(user) => {
            let Some(pw) = password else { return Ok(Attempt::NeedPassword { ard: true }) };
            let p = rd.parse(parse_ard_params).await?;
            let (cipher, client_pub) = ard_response(&p.generator, &p.prime, &p.server_pub, user, pw, &mut SysRng)
                .map_err(|e| VncError::Protocol(format!("ard: {e:?}")))?;
            let cipher = Zeroizing::new(cipher);
            w.write_all(&cipher).await?;
            w.write_all(&client_pub).await?;
        }
    }
    if use_auth || version == Version::V3_8 {
        let result = match rd.parse(|b| parse_security_result(b, version)).await {
            Ok(r) => r,
            // Some 3.8 servers send "failed" and close without the reason string.
            Err(VncError::Disconnected) if rd.rest().len() >= 4 && rd.rest()[..4] != [0; 4] => Err(String::new()),
            Err(e) => return Err(e),
        };
        if let Err(reason) = result {
            return if use_auth {
                Ok(Attempt::AuthFailed { ard: matches!(auth, Auth::Ard(_)) })
            } else {
                Err(VncError::Refused(reason))
            };
        }
    }
    w.write_all(&[1]).await?; // shared session: do not disconnect other viewers
    let init = rd.parse(parse_server_init).await?;
    Ok(Attempt::Done(Handshaked { reader: rd, writer: w, init, pf, keep: keep.take() }))
}

/// Handshake with up to [`MAX_AUTH_FAILURES`] password attempts, each on a new stream from
/// `factory`.
pub async fn connect<S, F>(mut factory: F, p: &VncParams, ui: &dyn VncUi) -> Result<(Handshaked<S>, Login), VncError>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
    F: FnMut() -> BoxFut<Result<(S, KeepAlive), VncError>>,
{
    let pf = match p.quality {
        rm_vault::VncQuality::High => PixelFormat::high(),
        rm_vault::VncQuality::Low => PixelFormat::low(),
    };
    let mut password = p.password.clone();
    let mut username = p.username.clone();
    let mut save = false;
    let mut failed = 0;
    loop {
        let (stream, mut keep) = factory().await?;
        let pw = password.as_ref().map(|z| z.as_str());
        let attempt = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, &mut keep, username.as_deref(), pw, pf))
            .await
            .unwrap_or(Err(VncError::Timeout))
            .map_err(|e| tunnel::changed_key(&keep, false).unwrap_or(e))?;
        drop(keep);
        let ard = match attempt {
            Attempt::Done(h) => return Ok((h, Login { password, save })),
            Attempt::NeedPassword { ard } => ard,
            Attempt::AuthFailed { ard } => {
                failed += 1;
                if failed >= MAX_AUTH_FAILURES {
                    return Err(VncError::AuthFailed);
                }
                ard
            }
        };
        let prefill = ard.then(|| username.clone().unwrap_or_default());
        let Some(answer) = ui.ask_password(failed, prefill.as_deref()).await else {
            return Err(VncError::NoPassword);
        };
        if ard {
            // The typed user counts for this connection only (not stored anywhere).
            match answer.user.filter(|u| !u.is_empty()) {
                Some(u) => username = Some(u),
                None => return Err(VncError::NoPassword),
            }
        }
        password = Some(answer.password);
        save = answer.save;
    }
}

/// Lets go of a TCP connection when dropped.
struct EndSoon(End);

impl Drop for EndSoon {
    fn drop(&mut self) {
        self.0.soon();
    }
}

/// Plain TCP streams for [`connect`].
pub fn tcp_factory(host: String, port: u16) -> impl FnMut() -> BoxFut<Result<(Tcp, KeepAlive), VncError>> {
    move || {
        let host = host.clone();
        Box::pin(async move {
            match tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
                Err(_) => Err(VncError::Timeout),
                Ok(Err(_)) => Err(VncError::Unreachable),
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    let s = Tcp::new(s);
                    let keep = EndSoon(s.end());
                    Ok((s, Some(Box::new(keep) as Box<dyn Any + Send>)))
                }
            }
        })
    }
}

// ----- session ------------------------------------------------------------------------------

/// Input from the UI (camelCase, tag `type`). Coordinates in remote pixels.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum VncInput {
    Move {
        x: u16,
        y: u16,
    },
    /// 0 left, 1 middle, 2 right.
    Button {
        button: u8,
        down: bool,
    },
    /// 120 per notch; positive = up / right.
    Wheel {
        delta: i16,
        horizontal: bool,
    },
    /// X11 keysym plus the physical scan code (set 1, `0xE0xx` = extended); QEMU servers get
    /// it converted by [`qemu_keycode`].
    Key {
        keysym: u32,
        scancode: u16,
        down: bool,
    },
    ReleaseAll,
    CtrlAltDel,
}

/// Events for the UI (camelCase, tag `type`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum VncEvent {
    /// The first event of every attempt: `address` is where this one goes, through a tunnel as
    /// seen from its end; `tunnel` is where the tunnel's SSH session logs in.
    Connecting {
        address: AddressDto,
        #[serde(skip_serializing_if = "Option::is_none")]
        tunnel: Option<AddressDto>,
    },
    /// `username`: `Some` = the prompt also asks for the user (Mac sign-in), pre-filled with it.
    Credentials {
        prompt_id: u64,
        failed: u32,
        username: Option<String>,
    },
    /// `tunnel`: name of the SSH session used as tunnel, if any.
    Connected {
        width: u16,
        height: u16,
        name: String,
        encrypted: bool,
        tunnel: Option<String>,
    },
    /// `physical`: the server takes scan codes (QEMU); otherwise keysyms.
    Keyboard {
        physical: bool,
    },
    Resized {
        width: u16,
        height: u16,
    },
    Error {
        code: String,
    },
    Closed,
}

pub type FrameOut = Box<dyn FnMut(Vec<u8>) + Send>;
pub type EventOut = Arc<dyn Fn(VncEvent) + Send + Sync>;

pub struct VncOpts {
    pub view_only: bool,
    /// The local clipboard when the session shares it; `None` = no clipboard.
    pub clipboard: Option<Box<dyn LocalClipboard>>,
    pub frame_high_water: usize,
}

/// What the control task does, in this order. The queue has no limit, so only the user may
/// fill it, never the server: acknowledgements are limited by the frames on their way.
enum Cmd {
    Input(VncInput),
    Ack(usize),
    /// Local clipboard text (Latin-1); at most one waits ([`Clip::waiting`]).
    CutText(Vec<u8>),
    Close,
}

/// Handle to a running session.
#[derive(Clone)]
pub struct VncConn {
    cmd: mpsc::UnboundedSender<Cmd>,
    mouse: Arc<Mutex<Option<(u16, u16)>>>,
    moved: Arc<Notify>,
    /// `None`: view only, the local clipboard is never sent.
    clip: Option<Arc<Mutex<Clip>>>,
    closing: watch::Sender<bool>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl VncConn {
    pub fn input(&self, ev: VncInput) {
        if let VncInput::Move { x, y } = ev {
            *lock(&self.mouse) = Some((x, y));
            self.moved.notify_one();
        } else {
            // Clicks and keys apply at the latest pointer position: send it first.
            if let Some((x, y)) = lock(&self.mouse).take() {
                let _ = self.cmd.send(Cmd::Input(VncInput::Move { x, y }));
            }
            let _ = self.cmd.send(Cmd::Input(ev));
        }
    }

    pub fn ack(&self, bytes: usize) {
        let _ = self.cmd.send(Cmd::Ack(bytes));
    }

    /// Offer the local clipboard text to the server if it changed and `may_share` says that it
    /// may be shared now. The text is read here and not when its turn to be sent comes: the
    /// server decides how long a write waits. Skipped while the clipboard is in use or an
    /// earlier text waits; the next poll comes a second later.
    ///
    /// Another program decides how long the read takes, so never call this on a thread of the
    /// runtime. `may_share` has to hold after each read as well: a slow one may have got a text
    /// copied since.
    pub fn clipboard_poll(&self, may_share: impl Fn() -> bool) {
        let Some(clip) = &self.clip else { return };
        let (local, last) = {
            let c = lock(clip);
            match &c.local {
                Some(local) if !c.waiting => (local.clone(), c.last),
                _ => return,
            }
        };
        local.run_here(|local| {
            if !may_share() {
                return;
            }
            let text = crate::clipboard::read_other_than_secret(|| local.get_text()).filter(|_| may_share());
            // New text has to be there still: a slow read may return what was on the clipboard only
            // while another program had the focus, although RAK has it back by now. This read can be
            // slow as well.
            let text = text.filter(|t| last == Some(digest(t)) || (local.get_text().as_ref() == Some(t) && may_share()));
            let mut c = lock(clip);
            // Not if the server has sent a text meanwhile.
            if c.last != last {
                return;
            }
            if let Some(latin1) = outgoing_clipboard(text, &mut c.last, crate::clipboard::is_pending_secret) {
                c.waiting = true;
                let _ = self.cmd.send(Cmd::CutText(latin1));
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn detached() -> VncConn {
        let (cmd, _) = mpsc::unbounded_channel();
        VncConn { cmd, mouse: Arc::default(), moved: Arc::default(), clip: None, closing: watch::Sender::new(false) }
    }
}

impl Closeable for VncConn {
    fn close(&self) {
        // Seen at once, also while a write waits for the server; the command only marks the
        // end of what is still to be sent.
        self.closing.send_replace(true);
        let _ = self.cmd.send(Cmd::Close);
    }
}

struct Picture {
    fb: Framebuffer,
    sink: FrameSink,
    frames: FrameOut,
    events: EventOut,
    /// The UI was told the end of the session; it gets nothing after that.
    ended: bool,
}

impl Picture {
    /// The end event. The reader may still be busy with a rectangle on another thread, and
    /// acknowledgements may still wait for the control task.
    fn end(&mut self, e: VncEvent) {
        self.ended = true;
        (self.events)(e);
    }

    /// New desktop size: clear the image, tell the UI (in order with the pixels) and forget
    /// areas remembered in the old coordinates; the whole new picture goes out when acked.
    fn resize(&mut self, w: u16, h: u16) {
        if self.ended {
            return;
        }
        self.fb.resize(w, h);
        let Picture { sink, frames, events, .. } = self;
        if sink.resize_marker(w, h, frames) {
            events(VncEvent::Resized { width: w, height: h });
        }
        sink.reset(w, h);
    }

    /// The UI drew `bytes`; a size it could not be told before goes out now.
    fn ack(&mut self, bytes: usize) {
        if self.ended {
            return;
        }
        let Picture { fb, sink, frames, events, .. } = self;
        if let Some((width, height)) = sink.ack(bytes, &fb.rgba, fb.width, frames) {
            events(VncEvent::Resized { width, height });
        }
    }

    fn changed(&mut self, r: &RectHeader) {
        if self.ended || r.w == 0 || r.h == 0 {
            return;
        }
        let Picture { fb, sink, frames, .. } = self;
        sink.update(&fb.rgba, fb.width, Rect { x: r.x, y: r.y, w: r.w, h: r.h }, frames);
    }

    /// The server takes scan codes.
    fn physical_keys(&self) {
        if !self.ended {
            (self.events)(VncEvent::Keyboard { physical: true });
        }
    }
}

/// Locked only for a moment, never while the clipboard is used.
struct Clip {
    local: Option<ClipboardThread>,
    /// Hash of the text last sent to or received from the server (no echo, no repeats).
    last: Option<[u8; 32]>,
    /// A local text is queued and not sent yet.
    waiting: bool,
}

/// The updates the reader has finished since the control task last looked. A flag and not a
/// queue: an update can be as small as 4 bytes, and a server can send any number of them.
#[derive(Default)]
struct Updates {
    /// `Some`: at least one; `true`: the desktop size changed (a full update is needed).
    done: Mutex<Option<bool>>,
    changed: Notify,
}

impl Updates {
    fn add(&self, full: bool) {
        let mut done = lock(&self.done);
        *done = Some(full || *done == Some(true));
        self.changed.notify_one();
    }
}

fn digest(t: &str) -> [u8; 32] {
    Sha256::digest(t.as_bytes()).into()
}

/// The local text to send, as Latin-1 (other characters become `?`), or `None`: nothing,
/// unchanged since last time, or a vault secret that must not leave the machine.
pub fn outgoing_clipboard(text: Option<String>, last: &mut Option<[u8; 32]>, is_secret: impl Fn(&str) -> bool) -> Option<Vec<u8>> {
    let t = text.filter(|t| !t.is_empty())?;
    if is_secret(&t) {
        return None;
    }
    let d = digest(&t);
    if *last == Some(d) {
        return None;
    }
    *last = Some(d);
    // RFB cut text ends lines with LF only.
    Some(t.replace("\r\n", "\n").chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).collect())
}

/// The message for one key: QEMU Extended Key Event in physical mode (the guest's layout
/// decides), else a plain key event. A key without a scan code (0) has no QEMU keycode
/// and goes out as a plain key event even in physical mode.
pub fn key_message(physical: bool, keysym: u32, scancode: u16, down: bool) -> Option<Vec<u8>> {
    if physical && scancode != 0 {
        Some(qemu_key_event(down, keysym, qemu_keycode(scancode)))
    } else if keysym != 0 {
        Some(key_event(down, keysym))
    } else {
        None
    }
}

/// Remember pressed keys; returns the keysym to send. A release uses the keysym the key
/// was pressed with (same scan code), even if Shift/AltGr changed in between, so the
/// server never keeps a key down.
pub fn track_key(pressed: &mut BTreeSet<(u32, u16)>, keysym: u32, scancode: u16, down: bool) -> u32 {
    if down {
        pressed.insert((keysym, scancode));
        return keysym;
    }
    let held = if scancode != 0 { pressed.iter().find(|(_, s)| *s == scancode).copied() } else { None };
    match held {
        Some(entry) => {
            pressed.remove(&entry);
            entry.0
        }
        None => {
            pressed.remove(&(keysym, scancode));
            keysym
        }
    }
}

/// Server cut text (Latin-1, LF line ends) → local text with Windows line ends.
pub fn incoming_clipboard(latin1: &[u8]) -> String {
    let mut text = String::with_capacity(latin1.len() + latin1.len() / 16);
    let mut prev = 0u8;
    for &b in latin1 {
        if b == b'\n' && prev != b'\r' {
            text.push('\r');
        }
        text.push(char::from(b));
        prev = b;
    }
    text
}

/// Start the session tasks.
pub fn run<S: AsyncRead + AsyncWrite + Send + 'static>(
    h: Handshaked<S>,
    frames: FrameOut,
    events: EventOut,
    opts: VncOpts,
) -> VncConn {
    let Handshaked { reader, writer, init, pf, keep } = h;
    let (w, hgt) = (init.width, init.height);
    let picture = Arc::new(Mutex::new(Picture {
        fb: Framebuffer::new(w, hgt),
        sink: FrameSink::with_high_water(opts.frame_high_water),
        frames,
        events,
        ended: false,
    }));
    {
        let mut p = lock(&picture);
        let Picture { sink, frames, .. } = &mut *p;
        sink.resize_marker(w, hgt, frames);
    }
    let physical = Arc::new(AtomicBool::new(false));
    let clip = Arc::new(Mutex::new(Clip { local: opts.clipboard.map(ClipboardThread::new), last: None, waiting: false }));
    let updates = Arc::new(Updates::default());
    let (tx, rx) = mpsc::unbounded_channel();
    let (closing_tx, closing) = watch::channel(false);
    let mouse = Arc::new(Mutex::new(None));
    let moved = Arc::new(Notify::new());
    let conn = VncConn {
        cmd: tx,
        mouse: mouse.clone(),
        moved: moved.clone(),
        clip: (!opts.view_only).then(|| clip.clone()),
        closing: closing_tx,
    };

    let reader_task = ReaderTask {
        rd: reader,
        dec: Decoder::new(pf),
        picture: picture.clone(),
        physical: physical.clone(),
        clip: clip.clone(),
        updates: updates.clone(),
        closing: closing.clone(),
        turn: Turn::default(),
    };
    let reader = tokio::spawn(reader_task.run());

    let control = Control {
        w: writer,
        pf,
        picture,
        physical,
        clip,
        updates,
        view_only: opts.view_only,
        mask: 0,
        pos: (0, 0),
        pressed: BTreeSet::new(),
        outstanding: true,
        want: false,
        want_full: false,
    };
    let end = SessionEnd { closing, reader };
    tokio::spawn(control.run(rx, mouse, moved, end, keep));
    conn
}

struct ReaderTask<R> {
    rd: Reader<R>,
    dec: Decoder,
    picture: Arc<Mutex<Picture>>,
    physical: Arc<AtomicBool>,
    clip: Arc<Mutex<Clip>>,
    updates: Arc<Updates>,
    closing: watch::Receiver<bool>,
    turn: Turn,
}

impl<R: AsyncRead + Unpin> ReaderTask<R> {
    async fn run(mut self) -> VncError {
        loop {
            if let Err(e) = self.message().await {
                return e;
            }
        }
    }

    /// Before each message and each rectangle. What has been received is handled without
    /// waiting, and a server can keep it coming. So let other tasks run now and then: the
    /// control task may depend on this very thread, and only a task that waits can be aborted.
    /// Over a hundred steps can lie between two such waits, and a step can be a copy of the
    /// whole picture; once the tab is closed, the next step therefore only takes what comes,
    /// until it is aborted: a server that is still sending reads the last input only after that.
    async fn pause(&mut self) {
        tokio::task::coop::consume_budget().await;
        if *self.closing.borrow() {
            self.rd.drain().await;
            std::future::pending::<()>().await;
        }
    }

    async fn message(&mut self) -> Result<(), VncError> {
        self.pause().await;
        match self.rd.parse(parse_server_msg).await? {
            ServerMsg::Update { rects } => {
                let mut full = false;
                for _ in 0..rects {
                    full |= self.rect().await?;
                }
                self.updates.add(full);
            }
            ServerMsg::ColourMap => {}
            // RAK has no bell. An event per bell would let a server queue one UI message per byte.
            ServerMsg::Bell => {}
            ServerMsg::CutText(latin1) => {
                let text = incoming_clipboard(&latin1);
                let mut c = lock(&self.clip);
                // Texts already received when the tab was closed are dropped.
                if let Some(local) = c.local.clone().filter(|_| !*self.closing.borrow()) {
                    c.last = Some(digest(&text));
                    let closing = self.closing.clone();
                    local.set_text(text, move || !*closing.borrow());
                }
            }
            ServerMsg::CutTextTooLarge(n) => self.rd.skip(n as usize).await?,
        }
        Ok(())
    }

    /// One rectangle; `true` if the desktop size changed (a full update is needed).
    async fn rect(&mut self) -> Result<bool, VncError> {
        self.pause().await;
        let hdr: [u8; 12] = self.rd.exact(12).await?.try_into().expect("exact(12) returns 12 bytes");
        let r = parse_rect_header(&hdr);
        self.turn.draw(u64::from(r.w) * u64::from(r.h)).await;
        let (fw, fh) = {
            let p = lock(&self.picture);
            (p.fb.width, p.fb.height)
        };
        match r.encoding {
            ENC_RAW => {
                check_rect(&r, fw, fh)?;
                let n = usize::from(r.w) * usize::from(r.h) * self.dec_bpp();
                let data = self.rd.exact(n).await?;
                let mut p = lock(&self.picture);
                self.dec.raw(&mut p.fb, &r, &data)?;
                p.changed(&r);
            }
            ENC_COPY_RECT => {
                let src = self.rd.exact(4).await?;
                let (sx, sy) = (u16::from_be_bytes([src[0], src[1]]), u16::from_be_bytes([src[2], src[3]]));
                let mut p = lock(&self.picture);
                copy_rect(&mut p.fb, &r, sx, sy)?;
                p.changed(&r);
            }
            ENC_ZRLE => {
                check_rect(&r, fw, fh)?;
                let len = self.rd.exact(4).await?;
                let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
                if len > MAX_ZRLE {
                    return Err(ProtoError::TooLarge("ZRLE rectangle").into());
                }
                let data = self.rd.exact(len).await?;
                let mut p = lock(&self.picture);
                self.dec.zrle(&mut p.fb, &r, &data)?;
                p.changed(&r);
            }
            ENC_DESKTOP_SIZE => {
                check_size(r.w, r.h)?;
                let mut p = lock(&self.picture);
                p.resize(r.w, r.h);
                return Ok(true);
            }
            ENC_QEMU_EXTENDED_KEY => {
                if !self.physical.swap(true, Ordering::SeqCst) {
                    lock(&self.picture).physical_keys();
                }
            }
            _ => return Err(ProtoError::Unsupported("encoding").into()),
        }
        Ok(false)
    }

    fn dec_bpp(&self) -> usize {
        self.dec_pf().bytes_per_pixel()
    }

    fn dec_pf(&self) -> PixelFormat {
        self.dec.pixel_format()
    }
}

/// What ends a session: the closed tab, or the reader with its reason.
struct SessionEnd {
    closing: watch::Receiver<bool>,
    reader: JoinHandle<VncError>,
}

struct Control<W> {
    w: W,
    pf: PixelFormat,
    picture: Arc<Mutex<Picture>>,
    physical: Arc<AtomicBool>,
    clip: Arc<Mutex<Clip>>,
    updates: Arc<Updates>,
    view_only: bool,
    mask: u8,
    pos: (u16, u16),
    pressed: BTreeSet<(u32, u16)>,
    /// An update request is pending at the server.
    outstanding: bool,
    /// An update finished; request the next one when the UI has caught up.
    want: bool,
    want_full: bool,
}

impl<W: AsyncWrite + Unpin> Control<W> {
    /// Runs the session to its end and sends the one end event. Sending is given up in the
    /// middle of a message only here, when nothing follows it any more.
    async fn run(
        mut self,
        rx: mpsc::UnboundedReceiver<Cmd>,
        mouse: Arc<Mutex<Option<(u16, u16)>>>,
        moved: Arc<Notify>,
        end: SessionEnd,
        keep: KeepAlive,
    ) {
        let SessionEnd { mut closing, mut reader } = end;
        let picture = self.picture.clone();
        let sending = async {
            match self.send_all(rx, mouse, moved).await {
                Ok(()) => None,
                Err(_) => {
                    // The reader usually notices as well, soon after, and knows the reason.
                    tokio::time::sleep(END_GRACE).await;
                    Some(VncError::Disconnected)
                }
            }
        };
        tokio::pin!(sending);
        // The error, `None` if the user closed the tab, and whether it may still send.
        let (error, unsent) = tokio::select! {
            biased;
            _ = closing.changed() => (None, true),
            e = &mut reader => (Some(e.unwrap_or(VncError::Disconnected)), false),
            e = &mut sending => (e, false),
        };
        let error = error.map(|e| tunnel::changed_key(&keep, true).unwrap_or(e));
        // The connection stays usable for END_GRACE and is cut then: the same second as below.
        drop(keep);
        // The clipboard and the picture on the screen are out of reach for a closed session: the
        // reader finishes its step at most and drops the rest, see `pause`. It does so only after
        // `close()`, not when all handles are gone without it.
        if !unsent || !*closing.borrow() {
            reader.abort();
        }
        lock(&picture).end(error.map_or(VncEvent::Closed, |e| VncEvent::Error { code: e.code().to_string() }));
        if unsent {
            let _ = tokio::time::timeout(END_GRACE, sending).await;
            reader.abort();
        }
    }

    /// Sends commands, mouse moves and update requests until the tab is closed or a write fails.
    async fn send_all(
        &mut self,
        mut rx: mpsc::UnboundedReceiver<Cmd>,
        mouse: Arc<Mutex<Option<(u16, u16)>>>,
        moved: Arc<Notify>,
    ) -> std::io::Result<()> {
        self.start().await?;
        loop {
            // biased: commands (close, keys) before mouse moves, in the order they came; the
            // server's updates last
            tokio::select! {
                biased;
                cmd = rx.recv() => match cmd {
                    None | Some(Cmd::Close) => return self.w.shutdown().await,
                    Some(cmd) => self.command(cmd).await?,
                },
                _ = moved.notified() => {
                    let pos = lock(&mouse).take();
                    if let Some((x, y)) = pos {
                        self.input(VncInput::Move { x, y }).await?;
                    }
                }
                _ = self.updates.changed.notified() => {
                    let done = lock(&self.updates.done).take();
                    if let Some(full) = done {
                        self.outstanding = false;
                        self.want = true;
                        self.want_full |= full;
                        self.maybe_request().await?;
                    }
                }
            }
        }
    }

    async fn start(&mut self) -> std::io::Result<()> {
        let (w, h) = self.size();
        self.w.write_all(&set_pixel_format(&self.pf)).await?;
        self.w.write_all(&set_encodings(&[ENC_ZRLE, ENC_COPY_RECT, ENC_RAW, ENC_DESKTOP_SIZE, ENC_QEMU_EXTENDED_KEY])).await?;
        self.w.write_all(&update_request(false, 0, 0, w, h)).await
    }

    fn size(&self) -> (u16, u16) {
        let p = lock(&self.picture);
        (p.fb.width, p.fb.height)
    }

    async fn command(&mut self, cmd: Cmd) -> std::io::Result<()> {
        match cmd {
            Cmd::Input(ev) => self.input(ev).await,
            Cmd::Ack(n) => {
                lock(&self.picture).ack(n);
                self.maybe_request().await
            }
            Cmd::CutText(latin1) => {
                lock(&self.clip).waiting = false;
                self.w.write_all(&client_cut_text(&latin1)).await
            }
            Cmd::Close => unreachable!("handled by the loop"),
        }
    }

    async fn maybe_request(&mut self) -> std::io::Result<()> {
        let ready = {
            let p = lock(&self.picture);
            !p.ended && !p.sink.behind()
        };
        if self.outstanding || !self.want || !ready {
            return Ok(());
        }
        let (w, h) = self.size();
        let incremental = !self.want_full;
        self.outstanding = true;
        self.want = false;
        self.want_full = false;
        self.w.write_all(&update_request(incremental, 0, 0, w, h)).await
    }

    async fn pointer(&mut self) -> std::io::Result<()> {
        self.w.write_all(&pointer_event(self.mask, self.pos.0, self.pos.1)).await
    }

    async fn key(&mut self, keysym: u32, scancode: u16, down: bool) -> std::io::Result<()> {
        match key_message(self.physical.load(Ordering::SeqCst), keysym, scancode, down) {
            Some(m) => self.w.write_all(&m).await,
            None => Ok(()),
        }
    }

    async fn input(&mut self, ev: VncInput) -> std::io::Result<()> {
        if self.view_only {
            return Ok(());
        }
        match ev {
            VncInput::Move { x, y } => {
                self.pos = (x, y);
                self.pointer().await
            }
            VncInput::Button { button, down } => {
                let bit = match button {
                    0 => 1,
                    1 => 2,
                    2 => 4,
                    _ => return Ok(()),
                };
                if down {
                    self.mask |= bit;
                } else {
                    self.mask &= !bit;
                }
                self.pointer().await
            }
            VncInput::Wheel { delta, horizontal } => {
                let bit = match (horizontal, delta > 0) {
                    (false, true) => 8,
                    (false, false) => 16,
                    (true, false) => 32,
                    (true, true) => 64,
                };
                for _ in 0..(delta.unsigned_abs() / 120).max(1) {
                    self.w.write_all(&pointer_event(self.mask | bit, self.pos.0, self.pos.1)).await?;
                    self.pointer().await?;
                }
                Ok(())
            }
            VncInput::Key { keysym, scancode, down } => {
                let keysym = track_key(&mut self.pressed, keysym, scancode, down);
                self.key(keysym, scancode, down).await
            }
            VncInput::ReleaseAll => {
                for (k, s) in std::mem::take(&mut self.pressed) {
                    self.key(k, s, false).await?;
                }
                if self.mask != 0 {
                    self.mask = 0;
                    self.pointer().await?;
                }
                Ok(())
            }
            VncInput::CtrlAltDel => {
                const SEQ: [(u32, u16); 3] = [(0xffe3, 0x1d), (0xffe9, 0x38), (0xffff, 0xe053)];
                for (k, s) in SEQ {
                    self.key(k, s, true).await?;
                }
                for (k, s) in SEQ.iter().rev() {
                    self.key(*k, *s, false).await?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_secret_on_clipboard_is_not_sent() {
        crate::clipboard::with_secret_for_test("Tresor-Geheimnis", || {
            let mut last = None;
            let out = outgoing_clipboard(Some("Tresor-Geheimnis".into()), &mut last, crate::clipboard::is_pending_secret);
            assert_eq!(out, None);
            assert_eq!(last, None, "not remembered either");
        });
    }

    fn update(rects: u16) -> Option<ServerMsg> {
        Some(ServerMsg::Update { rects })
    }

    /// The same messages, however the network cuts them into pieces.
    #[tokio::test]
    async fn the_reader_finds_every_message_at_any_cut() {
        let sent = [
            &[0, 0, 0, 1][..],                  // update with one rectangle,
            &[7; 12],                           // its header,
            &[2, 3, 0, 0, 0, 0, 0, 0, 2],       // bell, text
            b"hi",                              //
            &[3, 0, 0, 0, 0xff, 0, 0, 0, 0, 0], // text that is too large, the first bytes of it
            &[0, 0, 0, 2],                      // update
        ]
        .concat();
        for piece in 1..=sent.len() {
            let (client, mut server) = tokio::io::duplex(piece);
            let sent = sent.clone();
            tokio::spawn(async move { server.write_all(&sent).await });
            let mut rd = Reader::new(client);
            assert_eq!(rd.parse(parse_server_msg).await.ok(), update(1), "pieces of {piece}");
            assert_eq!(rd.exact(12).await.unwrap(), [7; 12]);
            assert_eq!(rd.parse(parse_server_msg).await.ok(), Some(ServerMsg::Bell));
            assert_eq!(rd.parse(parse_server_msg).await.ok(), Some(ServerMsg::CutText(b"hi".to_vec())));
            assert_eq!(rd.parse(parse_server_msg).await.ok(), Some(ServerMsg::CutTextTooLarge(0xff00_0000)));
            rd.skip(2).await.unwrap();
            assert_eq!(rd.parse(parse_server_msg).await.ok(), update(2));
            assert!(rd.rest().is_empty());
            assert_eq!(rd.parse(parse_server_msg).await.err(), Some(VncError::Disconnected));
        }
    }

    #[tokio::test]
    async fn the_read_buffer_gives_back_the_room_of_a_large_message() {
        let (client, mut server) = tokio::io::duplex(8 << 20);
        let mut rd = Reader::new(client);
        for _ in 0..2 {
            server.write_all(&vec![1; 6 << 20]).await.unwrap();
            assert_eq!(rd.exact(6 << 20).await.unwrap().len(), 6 << 20);
            assert!(rd.buf.capacity() >= 6 << 20);
            server.write_all(&[0; 4]).await.unwrap();
            assert_eq!(rd.parse(parse_server_msg).await.ok(), update(0));
            assert!(rd.buf.capacity() <= KEPT_BUFFER, "{} bytes kept", rd.buf.capacity());
        }
    }

    /// RFB 3.8 server with VNC auth that answers "failed" and closes without a reason.
    async fn server_failing_without_reason(mut s: tokio::io::DuplexStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 16];
        s.write_all(b"RFB 003.008\n").await.unwrap();
        s.read_exact(&mut buf[..12]).await.unwrap();
        s.write_all(&[1, 2]).await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        s.write_all(&[7; 16]).await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&[0, 0, 0, 1]).await.unwrap();
        // closes here: no reason string
    }

    #[tokio::test]
    async fn v38_failure_without_reason_is_a_wrong_password() {
        let (client, server) = tokio::io::duplex(1024);
        tokio::spawn(server_failing_without_reason(server));
        let r = handshake(client, &mut None, None, Some("wrong"), PixelFormat::high()).await;
        assert!(matches!(r, Ok(Attempt::AuthFailed { .. })), "{:?}", r.err());
    }

    /// RFB 3.8 server offering `types`; returns the type the client chose, then closes.
    async fn chosen_type(
        types: &[u8],
        user: Option<&str>,
        password: Option<&str>,
    ) -> (Option<u8>, Result<Attempt<tokio::io::DuplexStream>, VncError>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(4096);
        let types = types.to_vec();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 12];
            server.write_all(b"RFB 003.008\n").await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
            let mut offer = vec![types.len() as u8];
            offer.extend(&types);
            server.write_all(&offer).await.unwrap();
            let mut t = [0u8; 1];
            server.read_exact(&mut t).await.ok().map(|_| t[0])
        });
        let r = handshake(client, &mut None, user, password, PixelFormat::high()).await;
        (srv.await.unwrap(), r)
    }

    #[tokio::test]
    async fn picks_type_30_with_username() {
        // Server stalls after the choice, so the handshake times out of its own accord: cut it.
        let (t, _) = tokio::time::timeout(Duration::from_millis(300), chosen_type(&[2, 30], Some("rene"), Some("pw")))
            .await
            .unwrap_or((None, Err(VncError::Timeout)));
        assert_eq!(t, Some(30));
    }

    #[tokio::test]
    async fn picks_type_2_without_username() {
        let (t, _) = tokio::time::timeout(Duration::from_millis(300), chosen_type(&[2, 30], None, Some("pw")))
            .await
            .unwrap_or((None, Err(VncError::Timeout)));
        assert_eq!(t, Some(2));
    }

    #[tokio::test]
    async fn only_type_2_with_username_uses_2() {
        let (t, _) = tokio::time::timeout(Duration::from_millis(300), chosen_type(&[2], Some("rene"), Some("pw")))
            .await
            .unwrap_or((None, Err(VncError::Timeout)));
        assert_eq!(t, Some(2));
    }

    #[tokio::test]
    async fn type_30_without_password_asks_for_it() {
        let (t, r) = chosen_type(&[30], Some("rene"), None).await;
        assert_eq!(t, None, "nothing chosen yet");
        assert!(matches!(r, Ok(Attempt::NeedPassword { ard: true })));
    }

    #[tokio::test]
    async fn only_type_30_without_username_prompts_with_user_field() {
        let (t, r) = chosen_type(&[30], None, Some("pw")).await;
        assert_eq!(t, None);
        assert!(matches!(r, Ok(Attempt::NeedPassword { ard: true })));
    }

    /// RFB 3.8 server offering `types`: expects type 30, runs the Diffie-Hellman exchange,
    /// decrypts what the client sent and answers "failed". Returns (user, password).
    async fn ard_server(mut server: tokio::io::DuplexStream, types: Vec<u8>) -> Option<(String, String)> {
        use aes::cipher::{BlockCipherDecrypt, KeyInit};
        use md5::{Digest, Md5};
        use num_bigint::BigUint;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 12];
        server.write_all(b"RFB 003.008\n").await.ok()?;
        server.read_exact(&mut buf).await.ok()?;
        let mut offer = vec![types.len() as u8];
        offer.extend(&types);
        server.write_all(&offer).await.ok()?;
        let mut t = [0u8; 1];
        server.read_exact(&mut t).await.ok()?;
        if t[0] != 30 {
            return None;
        }
        let mut p = vec![0xFFu8; 16];
        p[0] = 0x7F;
        let pn = BigUint::from_bytes_be(&p);
        let sp = BigUint::from(0xabcdef12345u64);
        let pad = |n: BigUint| {
            let b = n.to_bytes_be();
            let mut v = vec![0u8; 16 - b.len()];
            v.extend(&b);
            v
        };
        let mut msg = vec![0, 2, 0, 16];
        msg.extend(&p);
        msg.extend(pad(BigUint::from(2u8).modpow(&sp, &pn)));
        server.write_all(&msg).await.ok()?;
        let mut cipher = [0u8; 128];
        server.read_exact(&mut cipher).await.ok()?;
        let mut cpub = [0u8; 16];
        server.read_exact(&mut cpub).await.ok()?;
        let key = Md5::digest(pad(BigUint::from_bytes_be(&cpub).modpow(&sp, &pn)));
        let aes = aes::Aes128::new_from_slice(&key[..]).unwrap();
        for b in cipher.as_chunks_mut::<16>().0.iter_mut() {
            aes.decrypt_block(b.into());
        }
        let nul = |s: &[u8]| String::from_utf8(s[..s.iter().position(|b| *b == 0).unwrap()].to_vec()).unwrap();
        let got = (nul(&cipher[..64]), nul(&cipher[64..]));
        server.write_all(&[0, 0, 0, 1, 0, 0, 0, 4, b'n', b'o', b'p', b'e']).await.ok();
        Some(got)
    }

    /// Whole type 30 exchange on the wire: the server decrypts what the client sent.
    #[tokio::test]
    async fn type_30_exchange_delivers_user_and_password_to_the_server() {
        let (client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(ard_server(server, vec![2, 30]));
        let r = handshake(client, &mut None, Some("rene"), Some("Geheim-ä1"), PixelFormat::high()).await;
        assert!(matches!(r, Ok(Attempt::AuthFailed { ard: true })), "server answers 'failed' here");
        assert_eq!(srv.await.unwrap(), Some(("rene".to_string(), "Geheim-ä1".to_string())));
    }

    type Script = Vec<Option<(Option<&'static str>, &'static str)>>;

    /// Records what the prompt was asked and answers from a list.
    struct ScriptUi {
        asked: std::sync::Mutex<Vec<(u32, Option<String>)>>,
        answers: std::sync::Mutex<Script>,
    }

    impl ScriptUi {
        fn new(answers: Script) -> Self {
            ScriptUi { asked: Default::default(), answers: std::sync::Mutex::new(answers) }
        }
    }

    #[async_trait]
    impl VncUi for ScriptUi {
        async fn ask_password(&self, failed: u32, user: Option<&str>) -> Option<PasswordAnswer> {
            self.asked.lock().unwrap().push((failed, user.map(str::to_string)));
            let a = self.answers.lock().unwrap().remove(0)?;
            Some(PasswordAnswer { user: a.0.map(str::to_string), password: Zeroizing::new(a.1.to_string()), save: false })
        }
    }

    fn params(user: Option<&str>) -> VncParams {
        VncParams {
            host: "h".into(),
            port: 5900,
            username: user.map(str::to_string),
            password: None,
            quality: rm_vault::VncQuality::High,
            view_only: false,
            clipboard: false,
            tunnel: None,
            tunnel_name: None,
            tunnel_session_id: None,
            session_id: None,
        }
    }

    /// `connect` against `n` successive scripted servers; returns what each decrypted.
    async fn connect_ard(types: Vec<u8>, p: &VncParams, ui: &ScriptUi) -> (Result<(), VncError>, Vec<Option<(String, String)>>) {
        let handles = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let h = handles.clone();
        let factory = move || -> BoxFut<Result<(tokio::io::DuplexStream, KeepAlive), VncError>> {
            let (client, server) = tokio::io::duplex(4096);
            h.lock().unwrap().push(tokio::spawn(ard_server(server, types.clone())));
            Box::pin(async move { Ok((client, None)) })
        };
        let r = connect(factory, p, ui).await.map(|_| ());
        let mut got = Vec::new();
        let hs: Vec<_> = handles.lock().unwrap().drain(..).collect();
        for h in hs {
            got.push(h.await.unwrap());
        }
        (r, got)
    }

    #[tokio::test]
    async fn prompt_has_user_field_prefilled_for_type_30() {
        let ui = ScriptUi::new(vec![None]);
        let (r, _) = connect_ard(vec![2, 30], &params(Some("rene")), &ui).await;
        assert_eq!(r.err(), Some(VncError::NoPassword));
        assert_eq!(*ui.asked.lock().unwrap(), vec![(0, Some("rene".to_string()))]);
    }

    #[tokio::test]
    async fn prompt_has_no_user_field_for_type_2() {
        let ui = ScriptUi::new(vec![None]);
        let (r, _) = connect_ard(vec![2], &params(Some("rene")), &ui).await;
        assert_eq!(r.err(), Some(VncError::NoPassword));
        assert_eq!(*ui.asked.lock().unwrap(), vec![(0, None)]);
    }

    /// Type 30 only, session without user: the prompt asks for it (empty), and what the user
    /// typed reaches the server.
    #[tokio::test]
    async fn type_30_only_without_session_user_prompts_and_typed_user_reaches_server() {
        let ui = ScriptUi::new(vec![Some((Some("anna"), "Geheim-ä1")), None]);
        let (r, got) = connect_ard(vec![30], &params(None), &ui).await;
        assert_eq!(r.err(), Some(VncError::NoPassword), "the scripted server answers 'failed', second prompt cancelled");
        assert_eq!(ui.asked.lock().unwrap()[0], (0, Some(String::new())));
        // After the failure the prompt comes again with the typed user pre-filled.
        assert_eq!(ui.asked.lock().unwrap()[1], (1, Some("anna".to_string())));
        assert_eq!(got.last().unwrap(), &Some(("anna".to_string(), "Geheim-ä1".to_string())));
    }

    #[tokio::test]
    async fn empty_user_in_type_30_prompt_ends_the_connection() {
        let ui = ScriptUi::new(vec![Some((Some(""), "pw"))]);
        let (r, _) = connect_ard(vec![30], &params(None), &ui).await;
        assert_eq!(r.err(), Some(VncError::NoPassword));
        assert_eq!(ui.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn physical_mode_without_scancode_sends_a_normal_key_event() {
        assert_eq!(key_message(true, 0x61, 0x1e, true), Some(qemu_key_event(true, 0x61, 0x1e)));
        assert_eq!(key_message(true, 0x20ac, 0, true), Some(key_event(true, 0x20ac)));
        assert_eq!(key_message(false, 0x61, 0x1e, false), Some(key_event(false, 0x61)));
        assert_eq!(key_message(false, 0, 0x1e, true), None);
        assert_eq!(key_message(true, 0, 0, true), None);
    }

    #[test]
    fn release_uses_the_keysym_of_the_press() {
        let mut pressed = BTreeSet::new();
        assert_eq!(track_key(&mut pressed, 0x41, 0x1e, true), 0x41); // "A" with Shift
        assert_eq!(track_key(&mut pressed, 0x61, 0x1e, false), 0x41, "Shift was released first");
        assert!(pressed.is_empty());
        // keys without a scan code are matched by keysym
        assert_eq!(track_key(&mut pressed, 0x20ac, 0, true), 0x20ac);
        assert_eq!(track_key(&mut pressed, 0x20ac, 0, false), 0x20ac);
        assert!(pressed.is_empty());
    }

    #[test]
    fn line_ends_are_lf_on_the_wire_and_crlf_locally() {
        let mut last = None;
        assert_eq!(outgoing_clipboard(Some("a\r\nb\r\n".into()), &mut last, |_| false), Some(b"a\nb\n".to_vec()));
        assert_eq!(incoming_clipboard(b"a\nb\r\nc"), "a\r\nb\r\nc");
        assert_eq!(incoming_clipboard(b"\xfc\n"), "\u{fc}\r\n");
    }

    #[test]
    fn changed_text_is_sent_once_as_latin1() {
        let mut last = None;
        assert_eq!(outgoing_clipboard(Some("Grüße€".into()), &mut last, |_| false), Some(b"Gr\xfc\xdfe?".to_vec()));
        assert_eq!(outgoing_clipboard(Some("Grüße€".into()), &mut last, |_| false), None);
        assert_eq!(outgoing_clipboard(Some(String::new()), &mut last, |_| false), None);
        assert_eq!(outgoing_clipboard(None, &mut last, |_| false), None);
    }

    #[test]
    fn error_codes() {
        assert_eq!(VncError::Refused("x".into()).code(), "vnc.refused");
        assert_eq!(VncError::TunnelLogin(SshError::AuthFailed).code(), "ssh.auth_failed");
        assert_eq!(VncError::from(ProtoError::OutOfBounds).code(), "vnc.protocol");
    }
}

/// Scan code set 1 as we keep it (`0xE0xx` = extended) → the QEMU Extended Key Event
/// keycode ("qnum"): extended keys are `0x80 | code` (Delete `0xE053` → `0xD3`).
pub fn qemu_keycode(scancode: u16) -> u32 {
    if scancode & 0xff00 == 0xe000 {
        0x80 | u32::from(scancode & 0x7f)
    } else {
        u32::from(scancode)
    }
}

#[cfg(test)]
mod resize_tests {
    use super::*;

    #[test]
    fn shrinking_while_ui_is_behind_does_not_panic() {
        let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let s = sent.clone();
        let mut p = Picture {
            fb: Framebuffer::new(64, 48),
            sink: FrameSink::with_high_water(100),
            frames: Box::new(move |pkt| s.lock().unwrap().push(pkt)),
            events: Arc::new(|_| {}),
            ended: false,
        };
        let full = RectHeader { x: 0, y: 0, w: 64, h: 48, encoding: 0 };
        p.changed(&full); // sent, UI now behind
        p.changed(&full); // remembered as dirty (old coordinates)
        p.resize(32, 16);
        p.ack(usize::MAX);
        let last = sent.lock().unwrap().last().cloned().unwrap();
        assert_eq!(u16::from_le_bytes([last[4], last[5]]), 32, "flushed with the new size");
    }
}
