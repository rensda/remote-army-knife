//! Telnet client tests against the in-process Telnet server.

mod support;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use remote_manager_lib::ssh::client::DisconnectReason;
use remote_manager_lib::telnet::client::{connect, TelnetConnection, TelnetError, TelnetParams, TermUi};
use rm_vault::Charset;
use support::telnet_server::{start, telnet_big_payload, TelnetOpts};
use zeroize::Zeroizing;

#[derive(Default)]
struct TestUi {
    output: Mutex<Vec<u8>>,
    closed: Mutex<Option<DisconnectReason>>,
    /// "connected" / "closed" in the order they were reported.
    events: Mutex<Vec<&'static str>>,
}

impl TestUi {
    fn out(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }
}

impl TermUi for TestUi {
    fn output(&self, utf8: Vec<u8>) {
        self.output.lock().unwrap().extend_from_slice(&utf8);
    }
    fn connected(&self) {
        self.events.lock().unwrap().push("connected");
    }
    fn closed(&self, reason: DisconnectReason) {
        self.events.lock().unwrap().push("closed");
        *self.closed.lock().unwrap() = Some(reason);
    }
}

fn params(port: u16, charset: Charset) -> TelnetParams {
    TelnetParams { host: "127.0.0.1".into(), port, charset, cols: 80, rows: 24, connect_timeout: Duration::from_secs(15) }
}

async fn until(what: &str, f: impl Fn() -> bool) {
    until_within(Duration::from_secs(20), what, f).await;
}

async fn until_within(limit: Duration, what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "timeout waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

async fn wait_acking(conn: &TelnetConnection, ui: &TestUi, pred: impl Fn(&[u8]) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut acked = 0usize;
    loop {
        let out = ui.out();
        if out.len() > acked {
            conn.ack(out.len() - acked);
            acked = out.len();
        }
        if pred(&out) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timeout; got {} bytes", out.len());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn negotiates_terminal_type_and_size() {
    let (port, srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    until("ttype", || srv.ttype.lock().unwrap().as_deref() == Some("XTERM-256COLOR")).await;
    until("naws 80x24", || *srv.naws.lock().unwrap() == Some((80, 24))).await;
    conn.resize(120, 40);
    until("naws 120x40", || *srv.naws.lock().unwrap() == Some((120, 40))).await;
    conn.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn echo_roundtrip_with_utf8() {
    let (port, _srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input("grüß €".as_bytes().to_vec());
    until("echo", || contains(&ui.out(), "grüß €".as_bytes())).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn latin1_y_umlaut_survives_as_0xff() {
    let (port, srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Latin1), ui.clone()).await.unwrap();
    conn.input("ÿ".as_bytes().to_vec());
    until("echo", || contains(&ui.out(), "ÿ".as_bytes())).await;
    // Before the server has offered to echo, RAK does it, and the server may not have it yet.
    until("input", || !srv.data.lock().unwrap().is_empty()).await;
    assert!(contains(&srv.wire.lock().unwrap(), &[0xFF, 0xFF]), "IAC doubled on the wire");
    assert_eq!(srv.data.lock().unwrap().as_slice(), [0xFF], "server sees one 0xFF byte");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_output_arrives_complete_and_in_order() {
    let (port, srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    // negotiation done, so the server (not the client) echoes
    until("negotiated", || srv.ttype.lock().unwrap().is_some()).await;
    conn.input(b"big\r".to_vec());
    let expected = telnet_big_payload();
    wait_acking(&conn, &ui, |o| o.len() >= expected.len() + 5).await;
    let out = ui.out();
    assert!(out.starts_with(b"big\r\n"), "{:?}", String::from_utf8_lossy(&out[..10]));
    assert!(out[5..] == expected[..], "10 MB payload differs");
}

#[tokio::test(flavor = "multi_thread")]
async fn server_close_reports_disconnect() {
    let (port, _srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input(b"bye\r".to_vec());
    until("closed", || ui.closed.lock().unwrap().is_some()).await;
    assert_eq!(ui.closed.lock().unwrap().clone(), Some(DisconnectReason::ServerClosed { exit_status: None }));
}

#[tokio::test(flavor = "multi_thread")]
async fn user_close_reports_user_closed() {
    let (port, _srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.close();
    until("closed", || ui.closed.lock().unwrap().is_some()).await;
    assert_eq!(ui.closed.lock().unwrap().clone(), Some(DisconnectReason::UserClosed));
}

#[tokio::test(flavor = "multi_thread")]
async fn closed_port_is_unreachable() {
    let port = support::closed_port().await;
    let ui = Arc::new(TestUi::default());
    let err = connect(params(port, Charset::Utf8), ui).await.err().unwrap();
    assert!(matches!(err, TelnetError::Unreachable(_)), "{err:?}");
    assert_eq!(err.code(), "telnet.unreachable");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_times_out() {
    let ui = Arc::new(TestUi::default());
    let mut p = params(23, Charset::Utf8);
    p.host = "10.255.255.1".into(); // not routable: the SYN goes nowhere
    p.connect_timeout = Duration::from_millis(300);
    let start = std::time::Instant::now();
    let err = connect(p, ui).await.err().unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    // Some networks reject at once; both are fine, hanging is not.
    assert!(matches!(err, TelnetError::Timeout | TelnetError::Unreachable(_)), "{err:?}");
    assert_eq!(TelnetError::Timeout.code(), "telnet.timeout");
}

#[tokio::test(flavor = "multi_thread")]
async fn quiet_server_still_works() {
    let (port, srv) = start(TelnetOpts { quiet: true, ..Default::default() }).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input(b"hi\r".to_vec());
    until("echo", || contains(&ui.out(), b"hi\r\n")).await;
    // The echo above can be RAK's local echo (a quiet server never says WILL ECHO), which
    // shows before the server has read anything: wait for the server's side as well.
    until("server got the line", || srv.data.lock().unwrap().len() >= 4).await;
    let got = srv.data.lock().unwrap().clone();
    assert_eq!(got.as_slice(), b"hi\r\n", "Enter arrives as CR LF");
}

// ----- review fixes -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn reply_flood_cannot_grow_memory() {
    // The server demands the terminal type endlessly and never reads our answers. Without
    // back-pressure on replies we would keep reading and queue answers without limit.
    let (port, srv) = start(TelnetOpts { flood_ttype: true, ..Default::default() }).await;
    let ui = Arc::new(TestUi::default());
    let _conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let written = srv.written.load(std::sync::atomic::Ordering::SeqCst);
    assert!(written < 20 * 1024 * 1024, "client kept reading {written} bytes of requests it could not answer");
}

#[tokio::test(flavor = "multi_thread")]
async fn non_echoing_server_gets_local_echo() {
    let (port, srv) = start(TelnetOpts { quiet: true, no_echo: true, ..Default::default() }).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input("EHLO ü\r".as_bytes().to_vec());
    until("local echo", || contains(&ui.out(), "EHLO ü\r\n".as_bytes())).await;
    until("sent", || srv.data.lock().unwrap().as_slice() == "EHLO ü\r\n".as_bytes()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn negotiated_echo_is_not_doubled() {
    let (port, _srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await; // negotiation done
    conn.input(b"abc".to_vec());
    until("echo", || contains(&ui.out(), b"abc")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let out = ui.out();
    assert_eq!(out.windows(3).filter(|w| *w == b"abc").count(), 1, "{:?}", String::from_utf8_lossy(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_input_is_never_echoed_locally() {
    let (port, srv) = start(TelnetOpts { quiet: true, no_echo: true, ..Default::default() }).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input_secret(Zeroizing::new(b"s3cret\r".to_vec()));
    until("sent", || srv.data.lock().unwrap().as_slice() == b"s3cret\r\n").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!contains(&ui.out(), b"s3cret"), "password shown on screen");
}

#[tokio::test(flavor = "multi_thread")]
async fn connected_comes_before_closed() {
    for _ in 0..20 {
        let (port, _srv) = start(TelnetOpts { banner_close: true, ..Default::default() }).await;
        let ui = Arc::new(TestUi::default());
        let _conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
        until("closed", || ui.closed.lock().unwrap().is_some()).await;
        assert_eq!(ui.events.lock().unwrap().as_slice(), ["connected", "closed"]);
        assert!(contains(&ui.out(), b"no free lines"));
    }
}

/// A server that sends one byte per segment must not queue a UI message for each without limit.
#[tokio::test(flavor = "multi_thread")]
async fn one_byte_segments_cannot_flood_the_ui() {
    use std::io::Write;
    #[derive(Default)]
    struct Count(std::sync::atomic::AtomicUsize);
    impl TermUi for Count {
        fn output(&self, _: Vec<u8>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn closed(&self, _: DisconnectReason) {}
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        while s.write_all(b"x").is_ok() {}
    });
    let ui = Arc::new(Count::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let n = ui.0.load(std::sync::atomic::Ordering::SeqCst);
    conn.close();
    assert!(n <= remote_manager_lib::flow::MAX_MESSAGES, "{n} messages without acks");
}

/// A server that accepts and reads nothing until it is told to. It says how much it got then,
/// and whether the connection was reset (`false`: closed as usual).
fn lazy_server() -> (u16, std::sync::mpsc::Sender<()>, std::thread::JoinHandle<(usize, bool)>) {
    use std::io::Read;
    // A small receive buffer: what is in there counts as taken.
    let l = tokio::net::TcpSocket::new_v4().unwrap();
    l.set_recv_buffer_size(64 * 1024).unwrap();
    l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = l.listen(1).unwrap().into_std().unwrap();
    l.set_nonblocking(false).unwrap();
    let port = l.local_addr().unwrap().port();
    let (go, wait) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        wait.recv().unwrap();
        let (mut got, mut buf) = (0, vec![0; 64 * 1024]);
        loop {
            match s.read(&mut buf) {
                Ok(0) => return (got, false),
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return (got, true),
                Err(e) => panic!("the connection is still open after {got} bytes: {e}"),
            }
        }
    });
    (port, go, server)
}

/// The smaller input fits into the send buffer of the system, so no write of RAK waits.
#[tokio::test(flavor = "multi_thread")]
async fn closing_ends_the_connection_to_a_server_that_does_not_read() {
    for typed in [1024 * 1024, 16 * 1024 * 1024] {
        // A session that lets the tab wait for the server is late every time, a busy machine is not.
        let mut told = Vec::new();
        while told.last().is_none_or(|t| *t >= Duration::from_secs(1)) {
            assert!(told.len() < 4, "the tab hears of it at once, not after {told:?}");
            told.push(close_unread(typed).await);
        }
    }
}

/// Closes a connection with `typed` bytes the server has not read. Returns when the tab heard of it.
async fn close_unread(typed: usize) -> Duration {
    let (port, go, server) = lazy_server();
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input(vec![b'x'; typed]);
    // This server has not offered to echo, so RAK does. Its echo of this one says that the
    // input before is queued. That much takes a debug build on a busy machine a while.
    conn.input(vec![b'x']);
    until_within(Duration::from_secs(120), "input queued", || ui.output.lock().unwrap().len() > typed).await;
    let start = std::time::Instant::now();
    conn.close();
    until("closed", || ui.closed.lock().unwrap().is_some()).await;
    let told = start.elapsed();
    // Longer than the grace period for input typed before.
    tokio::time::sleep(Duration::from_secs(3)).await;
    go.send(()).unwrap();
    let (got, _) = tokio::task::spawn_blocking(|| server.join().unwrap()).await.unwrap();
    assert!(got < typed / 2, "{got} of {typed} bytes were still sent after the tab was closed");
    told
}

#[tokio::test(flavor = "multi_thread")]
async fn input_typed_right_before_closing_still_arrives() {
    // More than the server has room for, so most of it still waits when RAK closes.
    const TYPED: usize = 256 * 1024;
    for attempt in 1..=5 {
        let (port, go, server) = lazy_server();
        let ui = Arc::new(TestUi::default());
        let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
        conn.input(vec![b'x'; TYPED]);
        let start = std::time::Instant::now();
        conn.close();
        // Not at once, but within the grace period.
        tokio::time::sleep(Duration::from_millis(300)).await;
        go.send(()).unwrap();
        let (got, reset) = tokio::task::spawn_blocking(|| server.join().unwrap()).await.unwrap();
        if start.elapsed() >= Duration::from_secs(1) && attempt < 5 {
            continue; // The machine is busy: perhaps the server came to read only after that.
        }
        assert!(got > TYPED, "{got} bytes: option offers and the input");
        assert!(!reset, "a server that reads sees an ordinary end");
        return;
    }
}

// ----- input that waits for the server ----------------------------------------------------

/// A terminal that draws at once and answers each piece of output with `answer`.
struct Terminal {
    conn: std::sync::OnceLock<TelnetConnection>,
    answer: &'static [u8],
    shown: AtomicUsize,
    answered: AtomicUsize,
    closed: Mutex<Option<DisconnectReason>>,
}

impl Terminal {
    async fn connect(port: u16, answer: &'static [u8]) -> Arc<Terminal> {
        let ui = Arc::new(Terminal {
            conn: Default::default(),
            answer,
            shown: Default::default(),
            answered: Default::default(),
            closed: Default::default(),
        });
        let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
        ui.conn.set(conn).unwrap();
        ui
    }
}

impl TermUi for Terminal {
    fn output(&self, utf8: Vec<u8>) {
        let conn = self.conn.wait();
        conn.ack(utf8.len());
        self.shown.fetch_add(utf8.len(), SeqCst);
        if !self.answer.is_empty() {
            conn.input(self.answer.to_vec());
            self.answered.fetch_add(self.answer.len(), SeqCst);
        }
    }
    fn closed(&self, reason: DisconnectReason) {
        *self.closed.lock().unwrap() = Some(reason);
    }
}

/// A server on a thread of its own, with small buffers of the system.
fn small_server(serve: impl FnOnce(std::net::TcpStream) + Send + 'static) -> u16 {
    let l = tokio::net::TcpSocket::new_v4().unwrap();
    l.set_recv_buffer_size(64 * 1024).unwrap();
    l.set_send_buffer_size(64 * 1024).unwrap();
    l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let l = l.listen(1).unwrap().into_std().unwrap();
    l.set_nonblocking(false).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        s.set_nonblocking(false).unwrap();
        serve(s);
    });
    port
}

/// The server reads on only once RAK has taken the echo of what it read before.
#[tokio::test(flavor = "multi_thread")]
async fn a_huge_paste_reaches_a_server_that_echoes_it() {
    let port = small_server(|mut s| {
        // IAC WILL ECHO; the x says that RAK has read it, so it does not echo the paste itself.
        s.write_all(&[255, 251, 1, b'x']).unwrap();
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = s.read(&mut buf) {
            let echo: Vec<u8> = buf[..n].iter().copied().filter(|b| *b == b'x').collect();
            if s.write_all(&echo).is_err() {
                return;
            }
        }
    });
    let ui = Terminal::connect(port, b"").await;
    until("negotiated", || ui.shown.load(SeqCst) == 1).await;
    let paste = 32 << 20;
    ui.conn.wait().input(vec![b'x'; paste]);
    // No limit for the whole paste: a slow computer needs seconds before the first echo shows.
    let (mut before, mut since) = (1, std::time::Instant::now());
    while ui.shown.load(SeqCst) < 1 + paste {
        let now = ui.shown.load(SeqCst);
        if now != before {
            (before, since) = (now, std::time::Instant::now());
        }
        let closed = ui.closed.lock().unwrap().clone();
        assert!(since.elapsed() < Duration::from_secs(60), "stalled after {now} of {paste} bytes; closed: {closed:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(ui.shown.load(SeqCst), 1 + paste);
}

/// The terminal answers the queries of a server on its own. One that asks on and on but does
/// not read the answers must not fill the memory.
#[tokio::test(flavor = "multi_thread")]
async fn answers_a_server_does_not_read_cannot_fill_the_memory() {
    let port = small_server(|mut s| {
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&[255, 251, 1]).unwrap(); // IAC WILL ECHO: RAK must not echo the answers
        while s.write_all(&[b'?'; 1024]).is_ok() {}
        std::thread::sleep(Duration::from_secs(60));
    });
    let ui = Terminal::connect(port, &[b'a'; 1024]).await;
    // Nothing more once the buffers of the system are full as well.
    let mut before = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = ui.answered.load(SeqCst);
        assert!(now < 16 << 20, "{now} bytes of answers to a server that reads none");
        if now == before {
            break;
        }
        before = now;
    }
}

/// While too many answers wait, RAK reads nothing, so only the failed write tells that something
/// happened.
#[tokio::test(flavor = "multi_thread")]
async fn a_reset_ends_a_session_whose_answers_wait() {
    let port = small_server(|mut s| {
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&[255, 253, 24]).unwrap(); // IAC DO TTYPE
                                               // IAC SB TTYPE SEND IAC SE
        while s.write_all(&[255, 250, 24, 1, 255, 240].repeat(1000)).is_ok() {}
        // Hanging up with something unread resets the connection.
    });
    let ui = Terminal::connect(port, b"").await;
    until("closed", || ui.closed.lock().unwrap().is_some()).await;
}
