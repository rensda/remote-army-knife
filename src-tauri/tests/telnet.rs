//! Telnet client tests against the in-process Telnet server.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use remote_manager_lib::ssh::client::DisconnectReason;
use remote_manager_lib::telnet::client::{connect, TelnetConnection, TelnetError, TelnetParams, TermUi};
use rm_vault::Charset;
use support::telnet_server::{start, telnet_big_payload, TelnetOpts};

#[derive(Default)]
struct TestUi {
    output: Mutex<Vec<u8>>,
    closed: Mutex<Option<DisconnectReason>>,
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
    fn closed(&self, reason: DisconnectReason) {
        *self.closed.lock().unwrap() = Some(reason);
    }
}

fn params(port: u16, charset: Charset) -> TelnetParams {
    TelnetParams {
        host: "127.0.0.1".into(),
        port,
        charset,
        cols: 80,
        rows: 24,
        connect_timeout: Duration::from_secs(15),
    }
}

async fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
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
    assert!(contains(&srv.wire.lock().unwrap(), &[0xFF, 0xFF]), "IAC doubled on the wire");
    assert_eq!(srv.data.lock().unwrap().as_slice(), [0xFF], "server sees one 0xFF byte");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_output_arrives_complete_and_in_order() {
    let (port, _srv) = start(TelnetOpts::default()).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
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
    let (port, srv) = start(TelnetOpts { quiet: true }).await;
    let ui = Arc::new(TestUi::default());
    let conn = connect(params(port, Charset::Utf8), ui.clone()).await.unwrap();
    conn.input(b"hi\r".to_vec());
    until("echo", || contains(&ui.out(), b"hi\r\n")).await;
    assert_eq!(srv.data.lock().unwrap().as_slice(), b"hi\r\n", "Enter arrives as CR LF");
}
