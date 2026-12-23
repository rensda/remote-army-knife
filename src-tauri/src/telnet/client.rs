//! A Telnet connection: TCP, protocol engine, character set and the same flow control as
//! the SSH terminal (stop reading while the terminal is behind).

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rm_vault::Charset;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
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
/// How long a closed session may still send what was typed before, and wait for the server to
/// end the connection as well.
const END_GRACE: Duration = Duration::from_secs(1);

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
    let (mut rd, mut wr) = stream.into_split();

    let mut tn = Telnet::new(TERM);
    tn.resize(p.cols, p.rows);
    let initial = tn.initial();

    // Reported here, before the reader task exists, so "connected" always comes before
    // "closed" (a server may print a banner and hang up at once).
    ui.connected();

    // Writer task: keyboard input and protocol replies, in order; never blocks reading.
    // `queued` counts bytes not yet written: while it is high we stop reading, so a server
    // that sends requests but never reads our answers cannot grow our memory.
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Zeroizing<Vec<u8>>>();
    let queued = Arc::new(AtomicUsize::new(0));
    let drained = Arc::new(Notify::new());
    let (q2, d2) = (queued.clone(), drained.clone());
    let mut writer = tokio::spawn(async move {
        while let Some(bytes) = wrx.recv().await {
            let ok = wr.write_all(&bytes).await.is_ok();
            q2.fetch_sub(bytes.len(), Ordering::SeqCst);
            d2.notify_one();
            if !ok {
                return;
            }
        }
        // The session is over: what the server does not take in time is dropped, see `END_GRACE`.
        // Set here because Windows no longer resets a connection for a wish after the shutdown.
        let _ = wr.as_ref().set_zero_linger();
        let _ = wr.shutdown().await;
    });
    let backlog_probe = queued.clone();
    let send = move |bytes: Vec<u8>| {
        queued.fetch_add(bytes.len(), Ordering::SeqCst);
        wtx.send(Zeroizing::new(bytes)).is_ok()
    };
    send(initial);

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let charset = p.charset;
    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut buf = vec![0u8; READ_BUF];
        let mut unacked = Unacked::default();
        let mut paused = false;
        let reason = loop {
            let backlog = backlog_probe.load(Ordering::SeqCst) >= MAX_QUEUED;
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
                        if !send(tn.encode_input(&encoded)) {
                            break DisconnectReason::Network("write failed".into());
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        let msg = tn.resize(c, r);
                        if !msg.is_empty() {
                            send(msg);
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
                // Writer caught up: re-check the backlog.
                _ = drained.notified(), if backlog => {}
                // While paused (terminal behind) or while our answers pile up (server not
                // reading) we stop reading; TCP back-pressure slows the server down.
                n = rd.read(&mut buf), if !paused && !backlog => match n {
                    Ok(0) => break DisconnectReason::ServerClosed { exit_status: None },
                    Ok(n) => {
                        let fed = tn.feed(&buf[..n]);
                        if !fed.reply.is_empty() {
                            send(fed.reply);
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
        drop(send); // closes the writer's queue: it shuts the socket down
        ui.closed(reason);
        // The server can still take what was typed before, and then ends its side as well. One
        // that does not read would keep the connection and the input, in the writer or, if it
        // fits there, in the buffers of the system: a reset drops both. Its output is read until
        // then because the system answers a close with unread output by a reset of its own.
        let end = async { tokio::join!(&mut writer, async { while matches!(rd.read(&mut buf).await, Ok(n) if n > 0) {} }) };
        if tokio::time::timeout(END_GRACE, end).await.is_err() {
            let _ = rd.as_ref().set_zero_linger();
            writer.abort();
        }
    });

    Ok(TelnetConnection { tx })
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
