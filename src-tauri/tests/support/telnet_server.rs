//! Minimal Telnet server for the client tests: negotiates TTYPE/NAWS/ECHO/SGA, echoes
//! input and knows two line commands: `big` (10 MB output) and `bye` (close).
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const ECHO: u8 = 1;
const SGA: u8 = 3;
const TTYPE: u8 = 24;
const NAWS: u8 = 31;
/// The flood server stops after this many bytes.
pub const FLOOD_LIMIT: usize = 60 * 1024 * 1024;

#[derive(Clone, Copy, Default)]
pub struct TelnetOpts {
    /// No negotiation at all (a "raw" server).
    pub quiet: bool,
    /// Never echo (a line-mode server that expects local echo).
    pub no_echo: bool,
    /// Flood `SB TTYPE SEND` and never read.
    pub flood_ttype: bool,
    /// Write one line and close at once (vty limit reached).
    pub banner_close: bool,
}

#[derive(Default)]
pub struct TelnetShared {
    pub ttype: Mutex<Option<String>>,
    pub naws: Mutex<Option<(u16, u16)>>,
    /// Payload bytes received (Telnet commands removed, IAC IAC → 0xFF).
    pub data: Mutex<Vec<u8>>,
    /// Raw bytes as they arrived on the wire.
    pub wire: Mutex<Vec<u8>>,
    /// Bytes the flood server managed to write.
    pub written: std::sync::atomic::AtomicUsize,
}

pub async fn start(opts: TelnetOpts) -> (u16, Arc<TelnetShared>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = Arc::new(TelnetShared::default());
    let s2 = shared.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve(sock, opts, s2.clone()));
        }
    });
    (port, shared)
}

/// Deterministic 10 MB payload without 0xFF bytes.
pub fn telnet_big_payload() -> Vec<u8> {
    (0..10 * 1024 * 1024).map(|i| b'a' + (i % 23) as u8).collect()
}

fn escape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        out.push(b);
        if b == IAC {
            out.push(IAC);
        }
    }
    out
}

async fn serve(mut sock: TcpStream, opts: TelnetOpts, shared: Arc<TelnetShared>) {
    if opts.flood_ttype {
        // Ask for TTYPE, then demand it over and over without ever reading the answers.
        let _ = sock.write_all(&[IAC, DO, TTYPE]).await;
        let chunk: Vec<u8> = [IAC, SB, TTYPE, 1, IAC, SE].repeat(10_000);
        while shared.written.load(std::sync::atomic::Ordering::SeqCst) < FLOOD_LIMIT {
            if sock.write_all(&chunk).await.is_err() {
                return;
            }
            shared.written.fetch_add(chunk.len(), std::sync::atomic::Ordering::SeqCst);
        }
        return;
    }
    if opts.banner_close {
        let _ = sock.write_all(b"no free lines\r\n").await;
        let _ = sock.shutdown().await;
        // Graceful close: drain what the client sent (its option offers) until it hangs
        // up, so the OS does not reset the connection and drop the banner.
        let mut sink = [0u8; 1024];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while matches!(sock.read(&mut sink).await, Ok(n) if n > 0) {}
        })
        .await;
        return;
    }
    if !opts.quiet {
        let _ = sock.write_all(&[IAC, DO, TTYPE, IAC, DO, NAWS, IAC, WILL, ECHO, IAC, WILL, SGA]).await;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let mut state = 0u8; // 0 data, 1 iac, 2 verb, 3 sb, 4 sb-iac
    let mut verb = 0u8;
    let mut sb: Vec<u8> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    loop {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        shared.wire.lock().unwrap().extend_from_slice(&buf[..n]);
        let mut out: Vec<u8> = Vec::new();
        let mut command: Option<Vec<u8>> = None;
        for &b in &buf[..n] {
            match state {
                0 if b == IAC => state = 1,
                0 => {
                    shared.data.lock().unwrap().push(b);
                    if !opts.no_echo {
                        out.extend(escape(&[b]));
                    }
                    if b == b'\r' || b == b'\n' {
                        if !line.is_empty() {
                            command = Some(std::mem::take(&mut line));
                        }
                    } else {
                        line.push(b);
                    }
                }
                1 => match b {
                    IAC => {
                        shared.data.lock().unwrap().push(IAC);
                        if !opts.no_echo {
                            out.extend([IAC, IAC]);
                        }
                        line.push(IAC);
                        state = 0;
                    }
                    WILL | WONT | DO | DONT => {
                        verb = b;
                        state = 2;
                    }
                    SB => {
                        sb.clear();
                        state = 3;
                    }
                    _ => state = 0,
                },
                2 => {
                    if verb == WILL && b == TTYPE && !opts.quiet {
                        out.extend([IAC, SB, TTYPE, 1, IAC, SE]);
                    }
                    state = 0;
                }
                3 if b == IAC => state = 4,
                3 => sb.push(b),
                4 if b == SE => {
                    match sb.first() {
                        Some(&TTYPE) if sb.get(1) == Some(&0) => {
                            *shared.ttype.lock().unwrap() = Some(String::from_utf8_lossy(&sb[2..]).into_owned());
                        }
                        Some(&NAWS) if sb.len() == 5 => {
                            let w = u16::from_be_bytes([sb[1], sb[2]]);
                            let h = u16::from_be_bytes([sb[3], sb[4]]);
                            *shared.naws.lock().unwrap() = Some((w, h));
                        }
                        _ => {}
                    }
                    state = 0;
                }
                4 => {
                    sb.push(b); // IAC IAC inside SB
                    state = 3;
                }
                _ => state = 0,
            }
        }
        if !out.is_empty() && sock.write_all(&out).await.is_err() {
            return;
        }
        match command.as_deref() {
            Some(b"big") => {
                for chunk in telnet_big_payload().chunks(32 * 1024) {
                    if sock.write_all(chunk).await.is_err() {
                        return;
                    }
                }
            }
            Some(b"bye") => {
                // Close only our sending side (FIN), then read until the client closes.
                // Dropping the socket with unread client bytes (late negotiation replies)
                // would send an RST, which the client rightly reports as "connection reset".
                let _ = sock.shutdown().await;
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                })
                .await;
                return;
            }
            _ => {}
        }
    }
}
