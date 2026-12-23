//! A serial console connection: a blocking reader/writer thread on the port, the character
//! set and the same flow control as the SSH and Telnet terminals.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use rm_vault::{Charset, FlowControl, LineEnd, Parity, SerialLine};
use serialport::{DataBits, SerialPort, StopBits};
use zeroize::{Zeroize, Zeroizing};

use crate::flow::Unacked;
use crate::ssh::charset::{self, Decoder};
use crate::ssh::client::{DisconnectReason, FLOW_HIGH_WATER, FLOW_LOW_WATER};
use crate::ssh::manager::Closeable;
use crate::telnet::client::TermUi;

const READ_BUF: usize = 16 * 1024;
/// Unwritten input at which we stop reading from the device until all of it is written. The
/// terminal answers the queries of a device on its own, so one that asks but does not take the
/// answers could fill the memory. No paste comes near: 8 MB take 12 minutes at 115200 baud.
const MAX_QUEUED: usize = 8 * 1024 * 1024;
/// Read timeout: also the longest wait before a queued command is looked at.
const POLL: Duration = Duration::from_millis(10);
/// How long a break condition is held.
/// Bytes written per turn of the session loop, so commands and reads stay served.
const WRITE_CHUNK: usize = 256;
const BREAK_HOLD: Duration = Duration::from_millis(300);

#[derive(Debug, Clone)]
pub struct SerialParams {
    pub port: String,
    pub line: SerialLine,
    pub charset: Charset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerialError {
    NotFound(String),
    Busy(String),
    /// Unix: no permission for the device file (Linux: the user is not in `dialout`).
    Denied(String),
    Io(String),
}

impl SerialError {
    pub fn code(&self) -> &'static str {
        match self {
            SerialError::NotFound(_) => "serial.not_found",
            SerialError::Busy(_) => "serial.busy",
            SerialError::Denied(_) => "serial.denied",
            SerialError::Io(_) => "serial.io",
        }
    }
}

impl fmt::Display for SerialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SerialError {}

impl From<serialport::Error> for SerialError {
    fn from(e: serialport::Error) -> Self {
        let detail = e.to_string();
        match e.kind() {
            serialport::ErrorKind::NoDevice => SerialError::NotFound(detail),
            serialport::ErrorKind::Io(k) => classify(k, detail),
            _ => SerialError::Io(detail),
        }
    }
}

fn classify(kind: ErrorKind, detail: String) -> SerialError {
    match kind {
        ErrorKind::NotFound => SerialError::NotFound(detail),
        // Windows reports a port another program has open as "access denied".
        ErrorKind::ResourceBusy => SerialError::Busy(detail),
        #[cfg(windows)]
        ErrorKind::PermissionDenied => SerialError::Busy(detail),
        // Linux and macOS: the device file's group (`dialout`, `uucp`) lacks this user.
        #[cfg(unix)]
        ErrorKind::PermissionDenied => SerialError::Denied(detail),
        _ => SerialError::Io(detail),
    }
}

enum Cmd {
    /// Kept in `Zeroizing`: stored passwords pass through here.
    Input {
        bytes: Zeroizing<Vec<u8>>,
        echo: bool,
    },
    Ack(usize),
    Break,
    Close,
}

/// A running serial session. Dropping it closes the port.
pub struct SerialConnection {
    tx: mpsc::Sender<Cmd>,
    line_end: LineEnd,
}

impl fmt::Debug for SerialConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SerialConnection").finish_non_exhaustive()
    }
}

impl SerialConnection {
    /// Keyboard input, sent as is (no line end added).
    pub fn input(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Cmd::Input { bytes: Zeroizing::new(bytes), echo: true });
    }
    /// A stored password: never shown, and followed by the line end of the session.
    pub fn input_secret(&self, bytes: Zeroizing<Vec<u8>>) {
        let end: &[u8] = match self.line_end {
            LineEnd::Cr => b"\r",
            LineEnd::CrLf => b"\r\n",
        };
        // Room for the line end first: growing the buffer later would leave a copy of the
        // password in freed memory.
        let mut with_end = Zeroizing::new(Vec::with_capacity(bytes.len() + end.len()));
        with_end.extend_from_slice(&bytes);
        with_end.extend_from_slice(end);
        drop(bytes);
        let bytes = with_end;
        let _ = self.tx.send(Cmd::Input { bytes, echo: false });
    }
    /// The terminal has rendered `bytes` of output (flow control).
    pub fn ack(&self, bytes: usize) {
        let _ = self.tx.send(Cmd::Ack(bytes));
    }
    /// Hold a break condition for 300 ms (on the session thread, not on the async runtime).
    pub fn send_break(&self) {
        let _ = self.tx.send(Cmd::Break);
    }
    pub fn close(&self) {
        let _ = self.tx.send(Cmd::Close);
    }
}

#[cfg(test)]
impl SerialConnection {
    /// A connection without a port; what it was asked to send can be read from the receiver.
    pub(crate) fn detached(line_end: LineEnd) -> (Self, impl Fn() -> Option<Vec<u8>>) {
        let (tx, rx) = mpsc::channel::<Cmd>();
        let take = move || match rx.try_recv() {
            Ok(Cmd::Input { bytes, .. }) => Some(bytes.to_vec()),
            _ => None,
        };
        (SerialConnection { tx, line_end }, take)
    }
}

impl Closeable for SerialConnection {
    fn close(&self) {
        SerialConnection::close(self);
    }
}

fn open(p: &SerialParams) -> Result<Box<dyn SerialPort>, SerialError> {
    let l = &p.line;
    let data_bits = match l.data_bits {
        5 => DataBits::Five,
        6 => DataBits::Six,
        7 => DataBits::Seven,
        8 => DataBits::Eight,
        n => return Err(SerialError::Io(format!("data bits {n}"))),
    };
    let stop_bits = match l.stop_bits {
        1 => StopBits::One,
        2 => StopBits::Two,
        n => return Err(SerialError::Io(format!("stop bits {n}"))),
    };
    let parity = match l.parity {
        Parity::None => serialport::Parity::None,
        Parity::Even => serialport::Parity::Even,
        Parity::Odd => serialport::Parity::Odd,
    };
    let flow = match l.flow {
        FlowControl::None => serialport::FlowControl::None,
        FlowControl::RtsCts => serialport::FlowControl::Hardware,
        FlowControl::XonXoff => serialport::FlowControl::Software,
    };
    serialport::new(p.port.as_str(), l.baud)
        .data_bits(data_bits)
        .stop_bits(stop_bits)
        .parity(parity)
        .flow_control(flow)
        .timeout(POLL)
        .open()
        .map_err(SerialError::from)
}

/// Open the port and start the session thread.
pub async fn connect(p: SerialParams, ui: Arc<dyn TermUi>) -> Result<SerialConnection, SerialError> {
    let params = p.clone();
    // Opening can block (a modem port waiting for carrier), so not on a runtime worker.
    let port = tokio::task::spawn_blocking(move || open(&params)).await.map_err(|e| SerialError::Io(e.to_string()))??;
    let (tx, rx) = mpsc::channel::<Cmd>();
    let line_end = p.line.line_end;
    ui.connected();
    std::thread::Builder::new()
        .name("serial-session".into())
        .spawn(move || {
            let reason = run(port, &p, &rx, ui.as_ref());
            ui.closed(reason);
        })
        .map_err(|e| SerialError::Io(e.to_string()))?;
    Ok(SerialConnection { tx, line_end })
}

fn run(mut port: Box<dyn SerialPort>, p: &SerialParams, rx: &mpsc::Receiver<Cmd>, ui: &dyn TermUi) -> DisconnectReason {
    let charset = p.charset;
    let mut decoder = Decoder::new(charset);
    let mut buf = vec![0u8; READ_BUF];
    let mut unacked = Unacked::default();
    let mut paused = false;
    // Encoded input not yet written, and how much of it is. The port's write timeout is
    // the short read timeout, so a full output queue (long paste at a low baud rate) shows
    // up as TimedOut: we keep the rest and retry, serving commands (Close) and reads between.
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut sent = 0usize;
    loop {
        // Commands first; while paused (terminal behind) wait for them instead of reading.
        loop {
            let cmd = if paused {
                match rx.recv_timeout(POLL) {
                    Ok(c) => c,
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return DisconnectReason::UserClosed,
                }
            } else {
                match rx.try_recv() {
                    Ok(c) => c,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return DisconnectReason::UserClosed,
                }
            };
            match cmd {
                Cmd::Input { bytes, echo } => {
                    if echo && p.line.local_echo {
                        let shown = local_echo(&bytes);
                        unacked.sent(shown.len());
                        ui.output(shown);
                    }
                    let encoded = Zeroizing::new(charset::encode(charset, &bytes));
                    out.extend_from_slice(&encoded);
                }
                Cmd::Ack(n) => {
                    unacked.ack(n);
                    if paused && unacked.drained(FLOW_LOW_WATER) {
                        paused = false;
                    }
                }
                Cmd::Break => {
                    if port.set_break().is_ok() {
                        std::thread::sleep(BREAK_HOLD);
                        let _ = port.clear_break();
                    }
                }
                Cmd::Close => return DisconnectReason::UserClosed,
            }
            if paused {
                break;
            }
        }
        if sent < out.len() {
            let end = (sent + WRITE_CHUNK).min(out.len());
            match port.write(&out[sent..end]) {
                Ok(n) => sent += n,
                Err(e) if is_retry(e.kind()) => {}
                Err(e) => return DisconnectReason::Network(e.kind().to_string()),
            }
            if sent == out.len() {
                out.zeroize();
                sent = 0;
            }
        }
        if paused || out.len() >= MAX_QUEUED {
            continue;
        }
        match port.read(&mut buf) {
            // End of file: the other side of a pseudo terminal went away.
            Ok(0) => return DisconnectReason::Network("closed".into()),
            Ok(n) => {
                let out = decoder.decode(&buf[..n]);
                if !out.is_empty() {
                    unacked.sent(out.len());
                    ui.output(out);
                    if unacked.full(FLOW_HIGH_WATER) {
                        paused = true;
                    }
                }
            }
            Err(e) if is_retry(e.kind()) => {}
            // Unplugged adapter: the port is gone.
            Err(e) => return DisconnectReason::Network(e.kind().to_string()),
        }
    }
}

fn is_retry(k: ErrorKind) -> bool {
    matches!(k, ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

/// What the terminal shows for typed input: the text itself, with Enter as a new line.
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ssh::client::DisconnectReason;
    use crate::telnet::client::TermUi;
    use rm_vault::{Charset, LineEnd, SerialLine};
    use serialport::{SerialPort, TTYPort};
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct Rec {
        out: Mutex<Vec<u8>>,
        closed: Mutex<Option<DisconnectReason>>,
    }
    impl TermUi for Rec {
        fn output(&self, utf8: Vec<u8>) {
            self.out.lock().unwrap().extend(utf8);
        }
        fn closed(&self, reason: DisconnectReason) {
            *self.closed.lock().unwrap() = Some(reason);
        }
    }

    async fn until(mut f: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !f() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed out");
    }

    fn params(name: String, line: SerialLine) -> SerialParams {
        // Baud 0: pseudo terminals reject a speed (ENOTTY); the open then skips it.
        SerialParams { port: name, line: SerialLine { baud: 0, ..line }, charset: Charset::Utf8 }
    }

    #[tokio::test]
    async fn bytes_flow_both_ways() {
        let (mut master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Rec::default());
        let conn = connect(params(slave.name().unwrap(), SerialLine::default()), ui.clone()).await.unwrap();
        master.write_all(b"login: ").unwrap();
        until(|| ui.out.lock().unwrap().ends_with(b"login: ")).await;
        conn.input(b"x".to_vec());
        master.set_timeout(Duration::from_secs(2)).unwrap();
        let mut b = [0u8; 1];
        master.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"x");
        conn.close();
        until(|| ui.closed.lock().unwrap().is_some()).await;
    }

    #[tokio::test]
    async fn secret_gets_line_end() {
        let (mut master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Rec::default());
        let line = SerialLine { line_end: LineEnd::CrLf, ..SerialLine::default() };
        let conn = connect(params(slave.name().unwrap(), line), ui).await.unwrap();
        conn.input_secret(zeroize::Zeroizing::new(b"pw".to_vec()));
        master.set_timeout(Duration::from_secs(2)).unwrap();
        let mut b = [0u8; 4];
        master.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"pw\r\n");
    }

    #[tokio::test]
    async fn long_paste_survives_a_slow_peer() {
        let (mut master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Rec::default());
        let conn = connect(params(slave.name().unwrap(), SerialLine::default()), ui.clone()).await.unwrap();
        let data: Vec<u8> = (0..64 * 1024).map(|i| b'a' + (i % 26) as u8).collect();
        conn.input(data.clone());
        // The master does not read: the output queue fills and writes time out.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(ui.closed.lock().unwrap().is_none(), "closed while the peer was slow");
        master.set_timeout(Duration::from_secs(5)).unwrap();
        let got = tokio::task::spawn_blocking(move || {
            let mut got = vec![0u8; data.len()];
            master.read_exact(&mut got).unwrap();
            (got, data, master)
        })
        .await
        .unwrap();
        // The master stays open until the checks are done: dropping it is a closed peer.
        assert!(got.0 == got.1);
        assert!(ui.closed.lock().unwrap().is_none(), "closed: {:?}", ui.closed.lock().unwrap());
        conn.close();
        until(|| ui.closed.lock().unwrap().is_some()).await;
    }

    /// A terminal that answers whatever comes, as xterm answers the queries of a device.
    #[derive(Default)]
    struct Answers {
        conn: std::sync::OnceLock<SerialConnection>,
        shown: Mutex<usize>,
        answered: Mutex<usize>,
    }
    impl Answers {
        const ANSWER: usize = 256 * 1024;
    }
    impl TermUi for Answers {
        fn output(&self, utf8: Vec<u8>) {
            let conn = self.conn.wait();
            conn.ack(utf8.len());
            *self.shown.lock().unwrap() += utf8.len();
            *self.answered.lock().unwrap() += Self::ANSWER;
            conn.input(vec![b'a'; Self::ANSWER]);
        }
        fn closed(&self, _: DisconnectReason) {}
    }

    #[tokio::test]
    async fn answers_a_device_does_not_take_cannot_fill_the_memory() {
        let (mut master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Answers::default());
        let conn = connect(params(slave.name().unwrap(), SerialLine::default()), ui.clone()).await.unwrap();
        ui.conn.set(conn).unwrap();
        // The timeout only covers the wait for room. macOS then has room for less than one write,
        // which would wait inside the system for RAK to read, for ever.
        let fd = std::os::fd::AsRawFd::as_raw_fd(&master);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) }, 0);
        // The device asks on and on and reads nothing, until RAK takes nothing more.
        let (mut master, sent) = tokio::task::spawn_blocking(move || {
            master.set_timeout(Duration::from_millis(500)).unwrap();
            let mut sent = 0;
            while sent < 2 << 20 {
                match master.write(&[b'?'; 100_000]) {
                    Ok(n) => sent += n,
                    Err(e) if is_retry(e.kind()) => break,
                    Err(e) => panic!("{e}"),
                }
            }
            (master, sent)
        })
        .await
        .unwrap();
        let answered = *ui.answered.lock().unwrap();
        assert!(answered <= MAX_QUEUED + Answers::ANSWER, "{answered} bytes of answers wait");
        // Once the device reads again, it gets them all, and RAK reads on as well.
        let ui2 = ui.clone();
        tokio::task::spawn_blocking(move || {
            // Wiping the sent answers alone takes a debug build on a busy machine over 500 ms.
            master.set_timeout(Duration::from_secs(20)).unwrap();
            let (mut got, mut buf) = (0, vec![0; 64 * 1024]);
            while *ui2.shown.lock().unwrap() < sent || got < answered {
                got += master.read(&mut buf).unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn local_echo_shows_input() {
        let (_master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Rec::default());
        let line = SerialLine { local_echo: true, ..SerialLine::default() };
        let conn = connect(params(slave.name().unwrap(), line), ui.clone()).await.unwrap();
        conn.input(b"ab".to_vec());
        until(|| ui.out.lock().unwrap().as_slice() == b"ab").await;
    }

    #[tokio::test]
    async fn closed_peer_reports_lost() {
        let (master, slave) = TTYPort::pair().unwrap();
        let ui = Arc::new(Rec::default());
        let _conn = connect(params(slave.name().unwrap(), SerialLine::default()), ui.clone()).await.unwrap();
        drop(master);
        until(|| ui.closed.lock().unwrap().is_some()).await;
        assert!(matches!(ui.closed.lock().unwrap().as_ref(), Some(DisconnectReason::Network(_))));
    }

    #[tokio::test]
    async fn missing_port_is_not_found() {
        let r = connect(params("/dev/cu.rak-gibt-es-nicht".into(), SerialLine::default()), Arc::new(Rec::default())).await;
        assert!(matches!(r, Err(SerialError::NotFound(_))));
        assert_eq!(SerialError::NotFound(String::new()).code(), "serial.not_found");
    }

    #[cfg(unix)]
    #[test]
    fn permission_denied_is_its_own_error_on_unix() {
        let e = classify(ErrorKind::PermissionDenied, "x".into());
        assert_eq!(e, SerialError::Denied("x".into()));
        assert_eq!(e.code(), "serial.denied");
        assert_eq!(classify(ErrorKind::ResourceBusy, "x".into()).code(), "serial.busy");
    }
}
