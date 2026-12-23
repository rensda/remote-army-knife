//! A Telnet connection: TCP, protocol engine, character set and the same flow control as
//! the SSH terminal (stop reading while the terminal is behind).

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rm_vault::Charset;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::proto::Telnet;
use crate::flow::Unacked;
use crate::ssh::charset::{self, Decoder};
use crate::ssh::client::{DisconnectReason, FLOW_HIGH_WATER, FLOW_LOW_WATER};
use crate::ssh::manager::Closeable;

/// Time allowed for the TCP connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TERM: &str = "XTERM-256COLOR";
const READ_BUF: usize = 32 * 1024;
/// Unwritten bytes (input + protocol answers) above which we stop reading from the server.
const MAX_QUEUED: usize = 256 * 1024;
/// What one input counts towards [`MAX_QUEUED`] at most. The answers the terminal gives on its
/// own, which a server can cause without end, are far shorter. More is a paste of the user, and
/// that must not stop the reading: a server that echoes takes the rest of it only once RAK has
/// read the echo of the beginning.
const MAX_ANSWER: usize = 4 * 1024;
/// How long a closed session may still send what was typed before, and wait for the server to
/// end the connection as well.
const END_GRACE: Duration = Duration::from_secs(1);
/// Windows: how long nothing may have come from the server before RAK hangs up, see [`hang_up`].
const QUIET: Duration = Duration::from_millis(200);

/// Where a terminal connection sends its output.
pub trait TermUi: Send + Sync + 'static {
    /// The TCP connection is up (always reported before `closed`).
    fn connected(&self) {}
    fn output(&self, utf8: Vec<u8>);
    fn closed(&self, reason: DisconnectReason);
}

#[derive(Debug, Clone)]
pub struct TelnetParams {
    pub host: String,
    pub port: u16,
    pub charset: Charset,
    pub cols: u16,
    pub rows: u16,
    pub connect_timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelnetError {
    Unreachable(String),
    Timeout,
}

impl TelnetError {
    pub fn code(&self) -> &'static str {
        match self {
            TelnetError::Unreachable(_) => "telnet.unreachable",
            TelnetError::Timeout => "telnet.timeout",
        }
    }
}

impl fmt::Display for TelnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TelnetError {}

enum Cmd {
    /// Keyboard input; `echo`: may be shown locally when the server does not echo.
    /// Kept in `Zeroizing`: typed or sent passwords pass through here.
    Input {
        bytes: Zeroizing<Vec<u8>>,
        echo: bool,
    },
    Resize(u16, u16),
    Ack(usize),
    Close,
}

/// What waits for the writer task. Dropping it lets the writer finish.
struct Queue {
    tx: mpsc::UnboundedSender<Unwritten>,
    counted: Arc<AtomicUsize>,
}

struct Unwritten {
    bytes: Zeroizing<Vec<u8>>,
    /// What it counts towards [`MAX_QUEUED`].
    counts: usize,
}

impl Queue {
    /// `false`: a write has failed.
    fn send(&self, bytes: Vec<u8>, counts: usize) -> bool {
        self.counted.fetch_add(counts, Ordering::SeqCst);
        self.tx.send(Unwritten { bytes: Zeroizing::new(bytes), counts }).is_ok()
    }

    /// Protocol bytes: count in full.
    fn reply(&self, bytes: Vec<u8>) {
        let counts = bytes.len();
        self.send(bytes, counts);
    }

    /// Too much waits to read on. Not after a failed write: only reading tells the end then.
    fn full(&self) -> bool {
        !self.tx.is_closed() && self.counted.load(Ordering::SeqCst) >= MAX_QUEUED
    }
}

/// A running Telnet session. Dropping it closes the connection.
pub struct TelnetConnection {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl fmt::Debug for TelnetConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelnetConnection").finish_non_exhaustive()
    }
}

impl TelnetConnection {
    pub fn input(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Cmd::Input { bytes: Zeroizing::new(bytes), echo: true });
    }
    /// Input that must never appear on screen (stored password), even without remote echo.
    pub fn input_secret(&self, bytes: Zeroizing<Vec<u8>>) {
        let _ = self.tx.send(Cmd::Input { bytes, echo: false });
    }
    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(Cmd::Resize(cols, rows));
    }
    /// The terminal has rendered `bytes` of output (flow control).
    pub fn ack(&self, bytes: usize) {
        let _ = self.tx.send(Cmd::Ack(bytes));
    }
    pub fn close(&self) {
        let _ = self.tx.send(Cmd::Close);
    }
}

impl Closeable for TelnetConnection {
    fn close(&self) {
        TelnetConnection::close(self);
    }
}

/// Connect and start the session task.
pub async fn connect(p: TelnetParams, ui: Arc<dyn TermUi>) -> Result<TelnetConnection, TelnetError> {
    let stream = match tokio::time::timeout(p.connect_timeout, TcpStream::connect((p.host.as_str(), p.port))).await {
        Err(_) => return Err(TelnetError::Timeout),
        Ok(Err(e)) => return Err(TelnetError::Unreachable(e.kind().to_string())),
        Ok(Ok(s)) => s,
    };
    let _ = stream.set_nodelay(true);
    let (mut rd, wr) = stream.into_split();
    let mut wr = Sender(Some(wr));

    let mut tn = Telnet::new(TERM);
    tn.resize(p.cols, p.rows);
    let initial = tn.initial();

    // Reported here, before the reader task exists, so "connected" always comes before
    // "closed" (a server may print a banner and hang up at once).
    ui.connected();

    // Writer task: keyboard input and protocol replies, in order; never blocks reading.
    // While the queue is full we stop reading, so a server that sends requests but never reads
    // our answers cannot grow our memory.
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Unwritten>();
    let queue = Queue { tx: wtx, counted: Arc::default() };
    let drained = Arc::new(Notify::new());
    let (counted, d2) = (queue.counted.clone(), drained.clone());
    let writer = tokio::spawn(async move {
        while let Some(Unwritten { bytes, counts }) = wrx.recv().await {
            let ok = wr.write_all(&bytes).await;
            counted.fetch_sub(counts, Ordering::SeqCst);
            if !ok {
                drop(wrx);
                d2.notify_one();
                return None;
            }
            d2.notify_one();
        }
        wr.finish().await
    });
    queue.reply(initial);

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let charset = p.charset;
    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut buf = vec![0u8; READ_BUF];
        let mut unacked = Unacked::default();
        let mut paused = false;
        let reason = loop {
            let backlog = queue.full();
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Input { bytes, echo }) => {
                        // Line-mode servers expect the client to echo (RFC 854 default).
                        if echo && !tn.remote_echo() {
                            let shown = local_echo(&bytes);
                            unacked.sent(shown.len());
                            ui.output(shown);
                        }
                        let encoded = Zeroizing::new(charset::encode(charset, &bytes));
                        let encoded = tn.encode_input(&encoded);
                        let counts = encoded.len().min(MAX_ANSWER);
                        if !queue.send(encoded, counts) {
                            break DisconnectReason::Network("write failed".into());
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        let msg = tn.resize(c, r);
                        if !msg.is_empty() {
                            queue.reply(msg);
                        }
                    }
                    Some(Cmd::Ack(n)) => {
                        unacked.ack(n);
                        if paused && unacked.drained(FLOW_LOW_WATER) {
                            paused = false;
                        }
                    }
                    Some(Cmd::Close) | None => break DisconnectReason::UserClosed,
                },
                // Writer caught up or failed: re-check the backlog.
                _ = drained.notified(), if backlog => {}
                // While paused (terminal behind) or while our answers pile up (server not
                // reading) we stop reading; TCP back-pressure slows the server down.
                n = rd.read(&mut buf), if !paused && !backlog => match n {
                    Ok(0) => break DisconnectReason::ServerClosed { exit_status: None },
                    Ok(n) => {
                        let fed = tn.feed(&buf[..n]);
                        if !fed.reply.is_empty() {
                            queue.reply(fed.reply);
                        }
                        if !fed.data.is_empty() {
                            let out = decoder.decode(&fed.data);
                            unacked.sent(out.len());
                            ui.output(out);
                            if unacked.full(FLOW_HIGH_WATER) {
                                paused = true;
                            }
                        }
                    }
                    Err(e) => break DisconnectReason::Network(e.kind().to_string()),
                },
            }
        };
        drop(queue); // closes the writer's queue: it finishes
        ui.closed(reason);
        hang_up(rd, writer).await;
    });

    Ok(TelnetConnection { tx })
}

/// The sending half. tokio shuts the sending side down when it drops its own, and Windows does not
/// reset a connection after that any more.
struct Sender(Option<OwnedWriteHalf>);

impl Sender {
    async fn write_all(&mut self, bytes: &[u8]) -> bool {
        match &mut self.0 {
            Some(wr) => wr.write_all(bytes).await.is_ok(),
            None => false,
        }
    }

    /// Everything is written: tells the server so, on Windows only when RAK hangs up.
    async fn finish(mut self) -> Option<OwnedWriteHalf> {
        let mut wr = self.0.take()?;
        if !cfg!(windows) {
            let _ = wr.shutdown().await;
        }
        Some(wr)
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        if let Some(wr) = self.0.take() {
            wr.forget();
        }
    }
}

/// Ends the connection of a session that is over. The server can still take what was typed before
/// and then ends its side as well. One that does not read would keep the connection and the input,
/// in the writer or, if it fits there, in the buffers of the system: a reset drops both. The
/// server's output is read until then because the system answers a close with unread output by a
/// reset of its own.
async fn hang_up(mut rd: OwnedReadHalf, mut writer: JoinHandle<Option<OwnedWriteHalf>>) {
    let mut buf = vec![0u8; READ_BUF];
    let mut wr = None;
    let (mut written, mut ended) = (false, false);
    let end = async {
        while !(written && ended) {
            tokio::select! {
                half = &mut writer, if !written => (written, wr) = (true, half.ok().flatten()),
                n = rd.read(&mut buf), if !ended => ended = !matches!(n, Ok(1..)),
                _ = tokio::time::sleep(QUIET), if written && cfg!(windows) => break,
            }
        }
    };
    if tokio::time::timeout(END_GRACE, end).await.is_err() {
        let _ = rd.as_ref().set_zero_linger();
        drop(Sender(wr));
        writer.abort();
        return;
    }
    if let (true, Some(Ok(tcp))) = (cfg!(windows), wr.map(|wr| rd.reunite(wr))) {
        // Windows closes in the order asked for: the input, the end, and after a second a reset.
        // The call waits for that, so not on a runtime worker.
        #[allow(deprecated)] // because it can block the thread, as wanted here
        let _ = tcp.set_linger(Some(END_GRACE));
        if let Ok(tcp) = tcp.into_std() {
            let _ = tcp.set_nonblocking(false);
            let _ = tokio::task::spawn_blocking(move || drop(tcp)).await;
        }
    }
}

/// What the terminal shows for typed input when the server does not echo: the text
/// itself, with Enter as a new line.
fn local_echo(utf8: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(utf8.len() + 2);
    for (i, &b) in utf8.iter().enumerate() {
        out.push(b);
        if b == b'\r' && utf8.get(i + 1) != Some(&b'\n') {
            out.push(b'\n');
        }
    }
    out
}
