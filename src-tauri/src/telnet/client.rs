//! A Telnet connection: TCP, protocol engine, character set and the same flow control as
//! the SSH terminal (stop reading while the terminal is behind).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rm_vault::Charset;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::proto::Telnet;
use crate::ssh::charset::{self, Decoder};
use crate::ssh::client::{DisconnectReason, FLOW_HIGH_WATER, FLOW_LOW_WATER};
use crate::ssh::manager::Closeable;

/// Time allowed for the TCP connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TERM: &str = "XTERM-256COLOR";
const READ_BUF: usize = 32 * 1024;

/// Where a terminal connection sends its output.
pub trait TermUi: Send + Sync + 'static {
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
    Input(Vec<u8>),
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
        let _ = self.tx.send(Cmd::Input(bytes));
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

    // Writer task: keyboard input and protocol replies, in order; never blocks reading.
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(bytes) = wrx.recv().await {
            if wr.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = wr.shutdown().await;
    });
    let _ = wtx.send(initial);

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let charset = p.charset;
    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut buf = vec![0u8; READ_BUF];
        let mut unacked: usize = 0;
        let mut paused = false;
        let reason = loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Input(b)) => {
                        let wire = tn.encode_input(&charset::encode(charset, &b));
                        if wtx.send(wire).is_err() {
                            break DisconnectReason::Network("write failed".into());
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        let msg = tn.resize(c, r);
                        if !msg.is_empty() {
                            let _ = wtx.send(msg);
                        }
                    }
                    Some(Cmd::Ack(n)) => {
                        unacked = unacked.saturating_sub(n);
                        if paused && unacked <= FLOW_LOW_WATER {
                            paused = false;
                        }
                    }
                    Some(Cmd::Close) | None => break DisconnectReason::UserClosed,
                },
                // While paused we stop reading; TCP back-pressure slows the server down.
                n = rd.read(&mut buf), if !paused => match n {
                    Ok(0) => break DisconnectReason::ServerClosed { exit_status: None },
                    Ok(n) => {
                        let fed = tn.feed(&buf[..n]);
                        if !fed.reply.is_empty() {
                            let _ = wtx.send(fed.reply);
                        }
                        if !fed.data.is_empty() {
                            let out = decoder.decode(&fed.data);
                            unacked += out.len();
                            ui.output(out);
                            if unacked >= FLOW_HIGH_WATER {
                                paused = true;
                            }
                        }
                    }
                    Err(e) => break DisconnectReason::Network(e.kind().to_string()),
                },
            }
        };
        drop(wtx); // the writer shuts the socket down
        ui.closed(reason);
    });

    Ok(TelnetConnection { tx })
}
