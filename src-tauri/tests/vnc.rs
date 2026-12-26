//! VNC client tests against the in-process VNC server.

mod support;

use std::io::{Read, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use remote_manager_lib::desktop::clipboard::LocalClipboard;
use remote_manager_lib::vnc::client::{
    connect, run, tcp_factory, BoxFut, Handshaked, KeepAlive, PasswordAnswer, VncConn, VncError, VncEvent, VncInput, VncOpts, VncUi,
};
use remote_manager_lib::vnc::VncParams;
use rm_vault::VncQuality;
use support::vnc_server::{start, Enc, Msg, Opts, Security, Server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use zeroize::Zeroizing;

#[derive(Default)]
struct Ui {
    answers: Mutex<Vec<Option<(&'static str, bool)>>>,
    asked: Mutex<Vec<u32>>,
}

#[async_trait]
impl VncUi for Ui {
    async fn ask_password(&self, failed: u32, _user: Option<&str>) -> Option<PasswordAnswer> {
        self.asked.lock().unwrap().push(failed);
        let next = self.answers.lock().unwrap().remove(0);
        next.map(|(p, s)| PasswordAnswer { user: None, password: Zeroizing::new(p.to_string()), save: s })
    }
}

#[derive(Clone, Default)]
struct FakeClip {
    text: Arc<Mutex<Option<String>>>,
    sets: Arc<Mutex<Vec<String>>>,
    /// How long the system takes to accept a text.
    slow: Duration,
    /// The next read or write waits until the other end is dropped, at most [`HELD`].
    held: Arc<Mutex<Option<Receiver<()>>>>,
}

/// So a session that waits for a held clipboard fails its test instead of hanging it.
const HELD: Duration = Duration::from_secs(8);

impl FakeClip {
    fn hold(&self) -> std::sync::mpsc::Sender<()> {
        let (release, held) = channel();
        *self.held.lock().unwrap() = Some(held);
        release
    }

    fn wait(&self) {
        let held = self.held.lock().unwrap().take();
        if let Some(held) = held {
            let _ = held.recv_timeout(HELD);
        }
    }
}

impl LocalClipboard for FakeClip {
    fn get_text(&mut self) -> Option<String> {
        self.wait();
        self.text.lock().unwrap().clone()
    }
    fn set_text(&mut self, t: &str) {
        self.wait();
        std::thread::sleep(self.slow);
        *self.text.lock().unwrap() = Some(t.to_string());
        self.sets.lock().unwrap().push(t.to_string());
    }
}

fn params(port: u16, password: Option<&str>) -> VncParams {
    VncParams {
        host: "127.0.0.1".into(),
        port,
        username: None,
        password: password.map(|p| Zeroizing::new(p.to_string())),
        quality: VncQuality::High,
        view_only: false,
        clipboard: true,
        tunnel: None,
        tunnel_name: None,
        tunnel_session_id: None,
        session_id: None,
    }
}

struct Session {
    conn: VncConn,
    frames: UnboundedReceiver<Vec<u8>>,
    events: UnboundedReceiver<VncEvent>,
    /// 0 until the end event, then 1 plus what the UI still got after it.
    ended: Arc<AtomicUsize>,
}

impl Session {
    async fn frame(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(3), self.frames.recv()).await.expect("frame in time").unwrap()
    }
    async fn event(&mut self, f: impl Fn(&VncEvent) -> bool) -> VncEvent {
        loop {
            let e = tokio::time::timeout(Duration::from_secs(3), self.events.recv()).await.expect("event in time").unwrap();
            if f(&e) {
                return e;
            }
        }
    }

    fn close(&self) {
        remote_manager_lib::ssh::manager::Closeable::close(&self.conn);
    }

    /// The events until both tasks have ended and let go of the connection ([`attach`]).
    async fn end_events(&mut self) -> Vec<VncEvent> {
        let mut all = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), self.events.recv()).await {
                Ok(Some(e)) => all.push(e),
                Ok(None) => break,
                Err(_) => panic!("the session still holds the connection, last event: {:?}", all.last()),
            }
        }
        assert_eq!(self.ended.load(Ordering::SeqCst), 1, "nothing may follow the one end event");
        all
    }
}

fn header(p: &[u8]) -> (u16, u16, u16, u16) {
    let r = |i: usize| u16::from_le_bytes([p[i], p[i + 1]]);
    (r(0), r(2), r(4), r(6))
}

struct Run {
    view_only: bool,
    clip: Option<FakeClip>,
    high_water: usize,
}

impl Default for Run {
    fn default() -> Self {
        Run { view_only: false, clip: None, high_water: 32 << 20 }
    }
}

fn with_clip(clip: &FakeClip) -> Run {
    Run { clip: Some(clip.clone()), ..Default::default() }
}

async fn open(o: Opts, password: Option<&str>, r: Run) -> (Server, Session) {
    let server = start(o).await;
    let p = params(server.port, password);
    let ui = Ui::default();
    let (h, _) = connect(tcp_factory("127.0.0.1".into(), server.port), &p, &ui).await.expect("connect");
    (server, session(h, r, unbounded_channel()))
}

fn session<S: AsyncRead + AsyncWrite + Send + 'static>(
    h: Handshaked<S>,
    r: Run,
    (etx, events): (UnboundedSender<VncEvent>, UnboundedReceiver<VncEvent>),
) -> Session {
    let (ftx, frames) = unbounded_channel();
    let ended = Arc::new(AtomicUsize::new(0));
    let (frame_ended, event_ended) = (ended.clone(), ended.clone());
    let count = |ended: &AtomicUsize, end: bool| {
        if end || ended.load(Ordering::SeqCst) > 0 {
            ended.fetch_add(1, Ordering::SeqCst);
        }
    };
    let conn = run(
        h,
        Box::new(move |p| {
            count(&frame_ended, false);
            let _ = ftx.send(p);
        }),
        Arc::new(move |e| {
            count(&event_ended, matches!(e, VncEvent::Closed | VncEvent::Error { .. }));
            let _ = etx.send(e);
        }),
        VncOpts {
            view_only: r.view_only,
            clipboard: r.clip.map(|c| Box::new(c) as Box<dyn LocalClipboard>),
            frame_high_water: r.high_water,
        },
    );
    Session { conn, frames, events, ended }
}

/// A session on `stream` whose events end only when it has let go of its [`KeepAlive`], which
/// is the SSH tunnel of a real one.
async fn attach<S: AsyncRead + AsyncWrite + Send + 'static>(stream: S, r: Run) -> Session {
    let (etx, events) = unbounded_channel();
    let mut stream = Some((stream, Some(Box::new(etx.clone()) as Box<dyn std::any::Any + Send>)));
    let factory = move || -> BoxFut<Result<(S, KeepAlive), VncError>> {
        let s = stream.take().expect("one connection");
        Box::pin(async move { Ok(s) })
    };
    let (h, _) = connect(factory, &params(5900, None), &Ui::default()).await.expect("connect");
    session(h, r, (etx, events))
}

#[tokio::test]
async fn none_security_connects_and_first_frame_has_server_colour() {
    let (_s, mut v) = open(Opts::default(), None, Run::default()).await;
    let marker = v.frame().await;
    assert_eq!(header(&marker), (64, 48, 0, 0), "size marker first");
    let f = v.frame().await;
    assert_eq!(header(&f), (0, 0, 64, 48));
    assert_eq!(&f[8..12], &[10, 200, 30, 255]);
}

#[tokio::test]
async fn zrle_server_frame_decodes() {
    let (_s, mut v) = open(Opts { enc: Enc::Zrle, width: 100, height: 70, ..Default::default() }, None, Run::default()).await;
    let _ = v.frame().await;
    let f = v.frame().await;
    assert_eq!(header(&f), (0, 0, 100, 70));
    assert_eq!(&f[f.len() - 4..], &[10, 200, 30, 255]);
}

#[tokio::test]
async fn vnc_auth_with_stored_password_connects() {
    let server = start(Opts { security: Security::Password("Geheim12"), ..Default::default() }).await;
    let ui = Ui::default();
    let r = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, Some("Geheim12")), &ui).await;
    assert!(r.is_ok());
    assert!(ui.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn wrong_password_retries_three_times_then_auth_failed() {
    let server = start(Opts { security: Security::Password("Geheim12"), ..Default::default() }).await;
    let ui = Ui { answers: Mutex::new(vec![Some(("x", false)), Some(("y", false))]), ..Default::default() };
    let r = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, Some("falsch")), &ui).await;
    assert_eq!(r.err().map(|e| e.code()), Some("vnc.auth_failed"));
    assert_eq!(*ui.asked.lock().unwrap(), vec![1, 2]);
    assert_eq!(server.connections.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn missing_password_is_asked_and_returned_for_saving() {
    let server = start(Opts { security: Security::Password("Geheim12"), ..Default::default() }).await;
    let ui = Ui { answers: Mutex::new(vec![Some(("Geheim12", true))]), ..Default::default() };
    let (_, login) = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, None), &ui).await.unwrap();
    assert!(login.save);
    assert_eq!(login.password.as_deref().map(|s| s.as_str()), Some("Geheim12"));
    assert_eq!(*ui.asked.lock().unwrap(), vec![0]);
}

#[tokio::test]
async fn cancelled_password_prompt_is_no_password() {
    let server = start(Opts { security: Security::Password("pw"), ..Default::default() }).await;
    let ui = Ui { answers: Mutex::new(vec![None]), ..Default::default() };
    let r = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, None), &ui).await;
    assert_eq!(r.err().map(|e| e.code()), Some("vnc.no_password"));
}

#[tokio::test]
async fn unsupported_security_is_reported() {
    let server = start(Opts { security: Security::Only(19), ..Default::default() }).await;
    let r = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, None), &Ui::default()).await;
    assert_eq!(r.err().map(|e| e.code()), Some("vnc.unsupported_security"));
}

#[tokio::test]
async fn server_refusal_reason_is_reported_as_refused() {
    let server = start(Opts { security: Security::Refuse("too many clients"), ..Default::default() }).await;
    let r = connect(tcp_factory("127.0.0.1".into(), server.port), &params(server.port, None), &Ui::default()).await;
    assert_eq!(r.err(), Some(VncError::Refused("too many clients".into())));
}

#[tokio::test]
async fn rfb_3_3_server_works() {
    let (_s, mut v) =
        open(Opts { v33: true, security: Security::Password("pw"), ..Default::default() }, Some("pw"), Run::default()).await;
    let _ = v.frame().await;
    assert_eq!(header(&v.frame().await), (0, 0, 64, 48));
}

#[tokio::test]
async fn no_update_request_while_ui_is_behind() {
    let (s, mut v) = open(Opts::default(), None, Run { high_water: 100, ..Default::default() }).await;
    let marker = v.frame().await;
    let f = v.frame().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.update_requests(), 1, "UI has not drawn yet: no further request");
    v.conn.ack(marker.len() + f.len());
    assert!(s.wait_for(|m| m.iter().filter(|x| matches!(x, Msg::Update { .. })).count() >= 2).await);
    assert!(matches!(s.msgs().iter().rfind(|x| matches!(x, Msg::Update { .. })), Some(Msg::Update { incremental: true, .. })));
}

#[tokio::test]
async fn desktop_size_change_sends_marker_and_full_frame() {
    let (s, mut v) = open(Opts { resize_to: Some((32, 16)), ..Default::default() }, None, Run::default()).await;
    let mut saw_marker = false;
    for _ in 0..10 {
        let p = v.frame().await;
        v.conn.ack(p.len());
        if header(&p) == (32, 16, 0, 0) {
            saw_marker = true;
            break;
        }
    }
    assert!(saw_marker);
    assert!(s.wait_for(|m| m.contains(&Msg::Update { incremental: false, w: 32, h: 16 })).await);
    let _ = v.event(|e| matches!(e, VncEvent::Resized { width: 32, height: 16 })).await;
}

#[tokio::test]
async fn qemu_extended_keys_switch_to_physical_keyboard() {
    let (s, mut v) = open(Opts { qemu_keys: true, ..Default::default() }, None, Run::default()).await;
    let _ = v.event(|e| *e == VncEvent::Keyboard { physical: true }).await;
    v.conn.input(VncInput::Key { keysym: 0xf6, scancode: 0x27, down: true });
    assert!(s.wait_for(|m| m.contains(&Msg::QemuKey { down: true, keysym: 0xf6, scancode: 0x27 })).await);
    assert!(s.msgs().iter().any(|m| matches!(m, Msg::Encodings(e) if e.contains(&-258) && e[0] == 16)));
}

#[tokio::test]
async fn keysyms_without_qemu_extension() {
    let (s, mut v) = open(Opts::default(), None, Run::default()).await;
    let _ = v.frame().await;
    v.conn.input(VncInput::Key { keysym: 0xf6, scancode: 0x27, down: true });
    assert!(s.wait_for(|m| m.contains(&Msg::Key { down: true, keysym: 0xf6 })).await);
}

#[tokio::test]
async fn view_only_sends_no_input() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("lokal".into());
    let (s, mut v) = open(Opts::default(), None, Run { view_only: true, clip: Some(clip), ..Default::default() }).await;
    let _ = v.frame().await;
    v.conn.input(VncInput::Move { x: 1, y: 1 });
    v.conn.input(VncInput::Button { button: 0, down: true });
    v.conn.input(VncInput::Key { keysym: 0x61, scancode: 0x1e, down: true });
    v.conn.input(VncInput::CtrlAltDel);
    v.conn.clipboard_poll(|| true);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!s.msgs().iter().any(|m| matches!(m, Msg::Key { .. } | Msg::QemuKey { .. } | Msg::Pointer { .. } | Msg::Cut(_))));
}

#[tokio::test]
async fn release_all_releases_pressed_keys_and_buttons() {
    let (s, mut v) = open(Opts::default(), None, Run::default()).await;
    let _ = v.frame().await;
    v.conn.input(VncInput::Move { x: 3, y: 4 });
    v.conn.input(VncInput::Key { keysym: 0xffe3, scancode: 0x1d, down: true });
    v.conn.input(VncInput::Button { button: 0, down: true });
    v.conn.input(VncInput::ReleaseAll);
    assert!(s.wait_for(|m| m.contains(&Msg::Key { down: false, keysym: 0xffe3 })).await);
    assert!(s.wait_for(|m| pointers(m).last() == Some(&Msg::Pointer { mask: 0, x: 3, y: 4 })).await);
}

#[tokio::test]
async fn ctrl_alt_del_sequence() {
    let (s, mut v) = open(Opts::default(), None, Run::default()).await;
    let _ = v.frame().await;
    v.conn.input(VncInput::CtrlAltDel);
    let want = [(true, 0xffe3), (true, 0xffe9), (true, 0xffff), (false, 0xffff), (false, 0xffe9), (false, 0xffe3)];
    assert!(
        s.wait_for(|m| {
            let keys: Vec<(bool, u32)> =
                m.iter().filter_map(|x| if let Msg::Key { down, keysym } = x { Some((*down, *keysym)) } else { None }).collect();
            keys == want
        })
        .await
    );
}

#[tokio::test]
async fn wheel_up_presses_and_releases_button_4() {
    let (s, mut v) = open(Opts::default(), None, Run::default()).await;
    let _ = v.frame().await;
    v.conn.input(VncInput::Move { x: 5, y: 6 });
    v.conn.input(VncInput::Wheel { delta: 120, horizontal: false });
    assert!(
        s.wait_for(|m| pointers(m).ends_with(&[Msg::Pointer { mask: 8, x: 5, y: 6 }, Msg::Pointer { mask: 0, x: 5, y: 6 }])).await
    );
}

#[tokio::test]
async fn server_clipboard_reaches_local_clipboard_latin1() {
    let clip = FakeClip::default();
    let (_s, mut v) = open(
        Opts { cut_text: Some(b"Gr\xfc\xdfe".to_vec()), ..Default::default() },
        None,
        Run { clip: Some(clip.clone()), ..Default::default() },
    )
    .await;
    let _ = v.frame().await;
    for _ in 0..100 {
        if !clip.sets.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*clip.sets.lock().unwrap(), vec!["Grüße".to_string()]);
}

#[tokio::test]
async fn local_clipboard_change_is_sent_latin1_once() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("Grüße€".into());
    let (s, mut v) = open(Opts::default(), None, Run { clip: Some(clip), ..Default::default() }).await;
    let _ = v.frame().await;
    v.conn.clipboard_poll(|| true);
    assert!(s.wait_for(|m| m.contains(&Msg::Cut(b"Gr\xfc\xdfe?".to_vec()))).await);
    v.conn.clipboard_poll(|| true);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.msgs().iter().filter(|m| matches!(m, Msg::Cut(_))).count(), 1, "unchanged text is not sent again");
}

#[tokio::test]
async fn oversized_server_clipboard_is_skipped_and_session_continues() {
    let clip = FakeClip::default();
    let (s, mut v) = open(
        Opts { oversized_cut: true, cut_text: Some(b"ok".to_vec()), ..Default::default() },
        None,
        Run { clip: Some(clip.clone()), ..Default::default() },
    )
    .await;
    let _ = v.frame().await;
    for _ in 0..300 {
        if !clip.sets.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(*clip.sets.lock().unwrap(), vec!["ok".to_string()]);
    v.conn.input(VncInput::Key { keysym: 0x61, scancode: 0x1e, down: true });
    assert!(s.wait_for(|m| m.contains(&Msg::Key { down: true, keysym: 0x61 })).await);
}

#[tokio::test]
async fn unreachable_port_reports_unreachable() {
    let port = support::closed_port().await;
    let r = connect(tcp_factory("127.0.0.1".into(), port), &params(port, None), &Ui::default()).await;
    assert_eq!(r.err().map(|e| e.code()), Some("vnc.unreachable"));
}

#[tokio::test]
async fn server_close_reports_disconnected() {
    let (_s, mut v) = open(Opts { close_after_first: true, ..Default::default() }, None, Run::default()).await;
    let e = v.event(|e| matches!(e, VncEvent::Error { .. } | VncEvent::Closed)).await;
    assert_eq!(e, VncEvent::Error { code: "vnc.disconnected".into() });
}

fn pointers(m: &[Msg]) -> Vec<Msg> {
    m.iter().filter(|x| matches!(x, Msg::Pointer { .. })).cloned().collect()
}

// ----- SSH tunnel -------------------------------------------------------------------------

mod tunnel {
    use super::*;
    use remote_manager_lib::ssh::client::{
        ConnectParams, CredentialReply, CredentialRequest, DisconnectReason, HostKeyQuestion, SshError, SshUi,
    };
    use remote_manager_lib::vnc::tunnel::tunnel_factory;
    use rm_vault::{Auth, Charset, Secret};

    struct TrustingUi;

    #[async_trait]
    impl SshUi for TrustingUi {
        async fn host_key(&self, _q: HostKeyQuestion) -> Result<(), SshError> {
            Ok(())
        }
        async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
            None
        }
        fn output(&self, _utf8: Vec<u8>) {}
        fn closed(&self, _reason: DisconnectReason) {}
        fn host_key_trusted(&self, _h: &str, _p: u16, _a: &str, _f: &str) -> Result<(), SshError> {
            Ok(())
        }
        fn password_to_save(&self, _p: Zeroizing<String>) {}
    }

    fn ssh(port: u16, pw: &str) -> ConnectParams {
        ConnectParams {
            host: "127.0.0.1".into(),
            port,
            username: support::USER.into(),
            auth: Auth::Password { password: Secret::new(pw.into()) },
            legacy: false,
            charset: Charset::Utf8,
            cols: 80,
            rows: 24,
            can_save: false,
            connect_timeout: Duration::from_secs(15),
            confirmed_key: None,
            ask_again: None,
        }
    }

    fn factory(
        ssh_port: u16,
        pw: &str,
        vnc_port: u16,
    ) -> impl FnMut() -> remote_manager_lib::vnc::client::BoxFut<
        Result<(russh::ChannelStream<russh::client::Msg>, remote_manager_lib::vnc::client::KeepAlive), VncError>,
    > {
        tunnel_factory(
            ssh(ssh_port, pw),
            Arc::new(Vec::new),
            Arc::new(TrustingUi),
            "127.0.0.1".into(),
            vnc_port,
            Duration::from_secs(15),
        )
    }

    #[tokio::test]
    async fn vnc_over_ssh_tunnel_connects_and_gets_frame() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let vnc = start(Opts::default()).await;
        let (h, _) = connect(factory(sshd.port, support::PASSWORD, vnc.port), &params(vnc.port, None), &Ui::default())
            .await
            .expect("connect over tunnel");
        assert_eq!((h.init.width, h.init.height), (64, 48));
    }

    #[tokio::test]
    async fn tunnel_to_closed_port_reports_tunnel_failed() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let closed = support::closed_port().await;
        let r = connect(factory(sshd.port, support::PASSWORD, closed), &params(closed, None), &Ui::default()).await;
        assert_eq!(r.err().map(|e| e.code()), Some("vnc.tunnel_failed"));
    }

    #[tokio::test]
    async fn tunnel_ssh_auth_failure_reports_ssh_code() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let vnc = start(Opts::default()).await;
        let r = connect(factory(sshd.port, "falsch", vnc.port), &params(vnc.port, None), &Ui::default()).await;
        assert!(r.err().map(|e| e.code()).is_some_and(|c| c.starts_with("ssh.")));
    }

    /// The tab asks about it like an SSH tab: with both keys and who changed it in the vault.
    #[tokio::test]
    async fn tunnel_key_a_colleague_changed_in_the_vault_is_reported_with_details() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let vnc = start(Opts::default()).await;
        let known = rm_vault::KnownHost {
            id: rm_vault::Uuid::new_v4(),
            host: "127.0.0.1".into(),
            port: sshd.port,
            kind: rm_vault::TrustKind::SshHostKey,
            algorithm: sshd.host_key.algorithm().to_string(),
            fingerprint_sha256: remote_manager_lib::hostkeys::fingerprint(&sshd.host_key),
            added_ms: 0,
            modified_by: Some("kollege@pc2".into()),
        };
        let theirs = known.fingerprint_sha256.clone();
        let login = ConnectParams { confirmed_key: Some("SHA256:mine".into()), ..ssh(sshd.port, support::PASSWORD) };
        let f = tunnel_factory(
            login,
            Arc::new(move || vec![known.clone()]),
            Arc::new(TrustingUi),
            "127.0.0.1".into(),
            vnc.port,
            Duration::from_secs(15),
        );
        let e = connect(f, &params(vnc.port, None), &Ui::default()).await.err().unwrap();
        assert_eq!(e.code(), "ssh.host_key_changed");
        let VncError::TunnelLogin(SshError::HostKeyChanged { old, new, changed_by }) = e else { panic!("{e:?}") };
        assert_eq!((old.as_str(), new, changed_by.as_deref()), ("SHA256:mine", theirs, Some("kollege@pc2")));
    }

    /// Trusts the first key and remembers the end that is reported to it.
    #[derive(Default)]
    struct EndUi(Mutex<Vec<DisconnectReason>>);

    #[async_trait]
    impl SshUi for EndUi {
        async fn host_key(&self, _q: HostKeyQuestion) -> Result<(), SshError> {
            Ok(())
        }
        async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
            None
        }
        fn output(&self, _utf8: Vec<u8>) {}
        fn closed(&self, reason: DisconnectReason) {
            self.0.lock().unwrap().push(reason);
        }
        fn host_key_trusted(&self, _h: &str, _p: u16, _a: &str, _f: &str) -> Result<(), SshError> {
            Ok(())
        }
        fn password_to_save(&self, _p: Zeroizing<String>) {}
    }

    /// The tab says so as well when the SSH server comes with another key later on.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_key_of_the_tunnel_server_in_a_later_key_exchange_is_named() {
        use support::raw_ssh::{host_key, RawSsh};
        let [old, new] = [1, 2].map(|n| remote_manager_lib::hostkeys::fingerprint(&host_key(n)));
        let init = [&[0, 8, 0, 8][..], &[0; 16], &4u32.to_be_bytes(), b"test"].concat();
        let hello = b"RFB 003.008\n".to_vec();
        let whole = [&hello[..], &[1, 1, 0, 0, 0, 0], &init].concat();
        let tunnel = |port: u16, ui: &Arc<EndUi>| {
            let (known, wait) = (Arc::new(Vec::new), Duration::from_secs(15));
            tunnel_factory(ssh(port, support::PASSWORD), known, ui.clone(), "127.0.0.1".into(), 5900, wait)
        };

        // While the session runs: the SSH UI hears of both keys.
        let sshd = RawSsh::start(whole).await;
        let ui = Arc::new(EndUi::default());
        let (h, _) = connect(tunnel(sshd.port, &ui), &params(5900, None), &Ui::default()).await.expect("connect");
        let mut s = session(h, Run::default(), unbounded_channel());
        sshd.rekey(2);
        let end = s.event(|e| matches!(e, VncEvent::Closed | VncEvent::Error { .. })).await;
        assert_eq!(end, error("ssh.host_key_changed"));
        assert_eq!(*ui.0.lock().unwrap(), [DisconnectReason::HostKeyChanged { old: old.clone(), new: new.clone() }]);

        // During the VNC handshake: the caller gets the error, as with the login.
        let mut sshd = RawSsh::start(hello).await;
        let ui = Arc::new(EndUi::default());
        let mut open = tunnel(sshd.port, &ui);
        let first = open().await.expect("tunnel");
        sshd.rekey(2);
        sshd.exchanged(2).await;
        let mut first = Some(first);
        let again = move || match first.take() {
            Some(stream) => Box::pin(async { Ok(stream) }),
            None => open(),
        };
        let e = connect(again, &params(5900, None), &Ui::default()).await.err().unwrap();
        assert_eq!(e, VncError::TunnelLogin(SshError::HostKeyChanged { old, new, changed_by: None }));
        assert!(ui.0.lock().unwrap().is_empty());
    }

    /// Far more than one receive window each way, with new keys every now and then. One way after the
    /// other: both at once, two russh ends can each wait for the other to read (see
    /// `large_paste_with_echo_does_not_deadlock` in ssh.rs), also before 0.67. OpenSSH always reads on.
    #[tokio::test(flavor = "multi_thread")]
    async fn large_data_passes_the_tunnel_each_way_across_key_exchanges() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const LEN: usize = 32 << 20;
        // Not a power of two, so that a lost or doubled piece shows.
        let data = |seed: usize| -> Vec<u8> { (0..LEN).map(|i| ((i + seed) % 251) as u8).collect() };
        let opts = support::ServerOptions { rekey_after: Duration::from_millis(100), ..Default::default() };
        let sshd = support::start(opts).await;
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut open = factory(sshd.port, support::PASSWORD, target.local_addr().unwrap().port());
        let far = tokio::spawn(async move {
            let mut tcp = target.accept().await.unwrap().0;
            let mut got = vec![0; LEN];
            tcp.read_exact(&mut got).await.expect("receive");
            tcp.write_all(&data(7)).await.expect("send");
            got
        });
        let (mut stream, _keep) = open().await.expect("tunnel");
        let near = async {
            stream.write_all(&data(0)).await.expect("send");
            let mut got = vec![0; LEN];
            stream.read_exact(&mut got).await.expect("receive");
            got
        };
        let near = tokio::time::timeout(Duration::from_secs(60), near).await.expect("stalled");
        assert!(near == data(7), "what came through the tunnel differs");
        assert!(far.await.unwrap() == data(0), "what went through the tunnel differs");
    }

    #[tokio::test]
    async fn wrong_vnc_password_reuses_one_ssh_login() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let vnc = start(Opts { security: Security::Password("Geheim12"), ..Default::default() }).await;
        let ui = Ui { answers: Mutex::new(vec![Some(("Geheim12", false))]), ..Default::default() };
        let r = connect(factory(sshd.port, support::PASSWORD, vnc.port), &params(vnc.port, Some("falsch")), &ui).await;
        assert!(r.is_ok());
        assert_eq!(vnc.connections.load(std::sync::atomic::Ordering::SeqCst), 2, "two VNC attempts");
        assert_eq!(sshd.shared.clients.load(std::sync::atomic::Ordering::SeqCst), 1, "one SSH login");
    }
    #[tokio::test]
    async fn unanswered_tunnel_channel_times_out() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let f = tunnel_factory(
            ssh(sshd.port, support::PASSWORD),
            Arc::new(Vec::new),
            Arc::new(TrustingUi),
            "blackhole".into(),
            5900,
            Duration::from_millis(300),
        );
        let started = std::time::Instant::now();
        let r = connect(f, &params(5900, None), &Ui::default()).await;
        assert_eq!(r.err().map(|e| e.code()), Some("vnc.timeout"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    #[tokio::test]
    async fn closing_vnc_closes_tunnel() {
        let sshd = support::start(support::ServerOptions::default()).await;
        let vnc = start(Opts::default()).await;
        let (h, _) = connect(factory(sshd.port, support::PASSWORD, vnc.port), &params(vnc.port, None), &Ui::default()).await.unwrap();
        let (etx, mut events) = unbounded_channel();
        let conn = run(
            h,
            Box::new(|_| {}),
            Arc::new(move |e| {
                let _ = etx.send(e);
            }),
            VncOpts { view_only: false, clipboard: None, frame_high_water: 32 << 20 },
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        remote_manager_lib::ssh::manager::Closeable::close(&conn);
        let e = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let e = events.recv().await.unwrap();
                if matches!(e, VncEvent::Closed | VncEvent::Error { .. }) {
                    return e;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(e, VncEvent::Closed);
        for _ in 0..200 {
            if sshd.shared.tunnels_closed.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("tunnel channel still open");
    }

    /// Closing goes on to the SSH connection when the SSH server takes nothing more from RAK,
    /// with nothing on the way as well as with more than all buffers hold.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_vnc_ends_the_connection_of_an_ssh_server_that_does_not_read() {
        for keys in [0, 400_000] {
            let sshd = support::start(support::ServerOptions { window: 64 << 20, ..Default::default() }).await;
            let relay = support::relay::Relay::start(sshd.port).await;
            let vnc = start(Opts::default()).await;
            let p = params(vnc.port, None);
            let (h, _) = connect(factory(relay.port, support::PASSWORD, vnc.port), &p, &Ui::default()).await.unwrap();
            let mut s = session(h, Run::default(), unbounded_channel());
            tokio::time::sleep(Duration::from_millis(200)).await;
            relay.stop_reading();
            for _ in 0..keys {
                s.conn.input(VncInput::Key { keysym: 0x61, scancode: 0x1e, down: true });
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(relay.is_open());
            s.close();
            assert_eq!(s.event(|e| matches!(e, VncEvent::Closed | VncEvent::Error { .. })).await, VncEvent::Closed);
            relay.assert_gone().await;
        }
    }
}

/// `REAL_VNC_HOST=… REAL_VNC_PORT=5900 [REAL_VNC_PASSWORD=…] cargo test --test vnc real_vnc -- --ignored --nocapture`
/// View-only: sends no input to the real machine.
#[tokio::test]
#[ignore]
async fn real_vnc_first_frame() {
    let host = std::env::var("REAL_VNC_HOST").expect("REAL_VNC_HOST");
    let port: u16 = std::env::var("REAL_VNC_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(5900);
    let password = std::env::var("REAL_VNC_PASSWORD").ok();
    let p = VncParams { host: host.clone(), ..params(port, password.as_deref()) };
    let (h, _) = connect(tcp_factory(host, port), &p, &Ui::default()).await.expect("connect");
    println!("server: '{}' {}x{}", h.init.name, h.init.width, h.init.height);
    let (ftx, mut frames) = unbounded_channel::<Vec<u8>>();
    let (etx, mut events) = unbounded_channel();
    let conn = run(
        h,
        Box::new(move |p| {
            let _ = ftx.send(p);
        }),
        Arc::new(move |e| {
            let _ = etx.send(e);
        }),
        VncOpts { view_only: true, clipboard: None, frame_high_water: 32 << 20 },
    );
    let marker = tokio::time::timeout(Duration::from_secs(5), frames.recv()).await.unwrap().unwrap();
    let first = tokio::time::timeout(Duration::from_secs(10), frames.recv()).await.expect("first frame").unwrap();
    let (x, y, w, hh) = header(&first);
    println!("marker {:?}, first rect {x},{y} {w}x{hh} ({} bytes)", header(&marker), first.len());
    conn.ack(marker.len() + first.len());
    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Ok(e) = events.try_recv() {
        println!("event: {e:?}");
    }
    assert!(w > 0 && hh > 0);
}

#[tokio::test]
async fn qemu_extended_keys_use_0x80_for_e0_prefixed_keys() {
    let (s, mut v) = open(Opts { qemu_keys: true, ..Default::default() }, None, Run::default()).await;
    let _ = v.event(|e| *e == VncEvent::Keyboard { physical: true }).await;
    v.conn.input(VncInput::Key { keysym: 0xffff, scancode: 0xe053, down: true });
    assert!(s.wait_for(|m| m.contains(&Msg::QemuKey { down: true, keysym: 0xffff, scancode: 0xd3 })).await);
    v.conn.input(VncInput::CtrlAltDel);
    let want = [0x1d, 0x38, 0xd3, 0xd3, 0x38, 0x1d];
    assert!(
        s.wait_for(|m| {
            let codes: Vec<u32> =
                m.iter().filter_map(|x| if let Msg::QemuKey { scancode, .. } = x { Some(*scancode) } else { None }).collect();
            codes.ends_with(&want)
        })
        .await
    );
}

#[tokio::test]
async fn closing_stops_reading_so_late_server_clipboard_is_ignored() {
    let clip = FakeClip::default();
    let (_s, mut v) = open(
        Opts { cut_on_close: Some(b"late".to_vec()), ..Default::default() },
        None,
        Run { clip: Some(clip.clone()), ..Default::default() },
    )
    .await;
    let _ = v.frame().await;
    remote_manager_lib::ssh::manager::Closeable::close(&v.conn);
    let _ = v.event(|e| matches!(e, VncEvent::Closed)).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(clip.sets.lock().unwrap().is_empty(), "the closed session must not touch the clipboard");
}

/// Server side of an RFB 3.8 handshake without a password; the desktop is 64×48.
async fn greet(s: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    let mut buf = [0u8; 12];
    s.write_all(b"RFB 003.008\n").await.unwrap();
    s.read_exact(&mut buf).await.unwrap();
    s.write_all(&[1, 1]).await.unwrap();
    s.read_exact(&mut buf[..1]).await.unwrap();
    s.write_all(&[0; 4]).await.unwrap();
    s.read_exact(&mut buf[..1]).await.unwrap();
    s.write_all(&[0, 64, 0, 48, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0]).await.unwrap();
}

/// A server without a password that sends `payload` over and over after the handshake.
async fn flood_server(payload: Vec<u8>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        greet(&mut s).await;
        let (mut rd, mut wr) = s.into_split();
        tokio::spawn(async move { while matches!(rd.read(&mut [0u8; 4096]).await, Ok(n) if n > 0) {} });
        while wr.write_all(&payload).await.is_ok() {}
    });
    port
}

const RAW: i32 = 0;
const COPY_RECT: i32 = 1;
const ZRLE: i32 = 16;
const DESKTOP_SIZE: i32 = -223;
const QEMU_KEYS: i32 = -258;

/// A rectangle at the top left.
fn rect(w: u16, h: u16, encoding: i32, data: &[u8]) -> Vec<u8> {
    [&[0; 4][..], &w.to_be_bytes(), &h.to_be_bytes(), &encoding.to_be_bytes(), data].concat()
}

fn update(count: u16, rects: &[u8]) -> Vec<u8> {
    [&[0, 0][..], &count.to_be_bytes(), rects].concat()
}

/// Every message to the UI waits in an unbounded queue of the main thread: a server must not
/// be able to queue more than the flow control allows while the UI has not caught up.
#[tokio::test(flavor = "multi_thread")]
async fn message_floods_are_bounded_while_the_ui_is_behind() {
    let sizes = [rect(1, 1, DESKTOP_SIZE, &[]), rect(2, 1, DESKTOP_SIZE, &[])].concat();
    for (what, payload) in [
        ("bell", vec![2u8; 4096]),
        ("desktop size", update(200, &sizes.repeat(100))),
        ("1x1 pixels", update(200, &rect(1, 1, RAW, &[1, 2, 3, 0]).repeat(200))),
    ] {
        let p = params(flood_server(payload).await, None);
        let (h, _) = connect(tcp_factory("127.0.0.1".into(), p.port), &p, &Ui::default()).await.expect("connect");
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (c1, c2) = (count.clone(), count.clone());
        let add = |c: &std::sync::atomic::AtomicUsize| c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let conn = run(
            h,
            Box::new(move |_| {
                add(&c1);
            }),
            Arc::new(move |_| {
                add(&c2);
            }),
            VncOpts { view_only: false, clipboard: None, frame_high_water: 32 << 20 },
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        remote_manager_lib::ssh::manager::Closeable::close(&conn);
        let n = count.load(std::sync::atomic::Ordering::SeqCst);
        // Each size packet comes with one event.
        assert!(n <= 2 * remote_manager_lib::flow::MAX_MESSAGES + 8, "{what}: {n} messages without an acknowledgement");
    }
}

// ----- servers that do not read -----------------------------------------------------------

/// An update without rectangles: four bytes, no picture, nothing for the UI to acknowledge.
const EMPTY_UPDATE: [u8; 4] = [0, 0, 0, 0];

/// What RAK sends first (pixel format, encodings, request), and each further request.
const START_BYTES: usize = 20 + 24 + 10;
const REQUEST_BYTES: usize = 10;

fn server_cut_text(text: &[u8]) -> Vec<u8> {
    [&[3, 0, 0, 0][..], &(text.len() as u32).to_be_bytes(), text].concat()
}

fn contains(sent: &[u8], part: &[u8]) -> bool {
    sent.windows(part.len()).any(|w| w == part)
}

/// RAK's end of a connection; its writes fail once `broken` is set, reading just waits.
struct Pipe {
    inner: DuplexStream,
    broken: Arc<AtomicBool>,
}

impl AsyncRead for Pipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.broken.load(Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A session with a server the test plays itself. The connection holds `window` bytes per
/// direction, so with a small one RAK's writes wait as soon as the test does not read.
struct Played {
    server: DuplexStream,
    session: Session,
    broken: Arc<AtomicBool>,
}

async fn play(window: usize, r: Run) -> Played {
    let (inner, mut server) = tokio::io::duplex(window);
    let broken = Arc::new(AtomicBool::new(false));
    let (session, ()) = tokio::join!(attach(Pipe { inner, broken: broken.clone() }, r), greet(&mut server));
    Played { server, session, broken }
}

impl Played {
    /// Send updates and read nothing until RAK waits for the server to read.
    async fn stall(&mut self) {
        for _ in 0..100 {
            self.server.write_all(&EMPTY_UPDATE).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// Everything RAK sends until it is quiet or closes.
    async fn read_all(&mut self) -> Vec<u8> {
        let mut sent = Vec::new();
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), self.server.read_buf(&mut sent)).await {
            if n == 0 {
                break;
            }
        }
        sent
    }
}

fn error(code: &str) -> VncEvent {
    VncEvent::Error { code: code.into() }
}

#[tokio::test]
async fn updates_do_not_pile_up_while_the_server_does_not_read() {
    let mut p = play(64, Run::default()).await;
    for _ in 0..1000 {
        p.server.write_all(&EMPTY_UPDATE.repeat(100)).await.unwrap();
    }
    let requests = (p.read_all().await.len() - START_BYTES) / REQUEST_BYTES;
    assert!((1..10).contains(&requests), "{requests} requests waited for the server");
    // None is lost either: the next update is answered as usual.
    p.server.write_all(&EMPTY_UPDATE).await.unwrap();
    assert_eq!(p.read_all().await, [3, 1, 0, 0, 0, 0, 0, 64, 0, 48]);
}

#[tokio::test]
async fn a_new_size_is_remembered_while_the_server_does_not_read() {
    let mut p = play(64, Run::default()).await;
    p.stall().await;
    p.server.write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 32, 0, 16, 0xff, 0xff, 0xff, 0x21]).await.unwrap();
    p.stall().await;
    let full = [3, 0, 0, 0, 0, 0, 0, 32, 0, 16];
    assert!(contains(&p.read_all().await[START_BYTES..], &full), "the whole new picture is requested");
}

#[tokio::test]
async fn closing_ends_a_session_whose_server_does_not_read() {
    let mut p = play(64, Run::default()).await;
    p.stall().await;
    p.session.close();
    assert_eq!(p.session.end_events().await, [VncEvent::Closed]);
}

#[tokio::test]
async fn a_closed_session_takes_no_clipboard_text_while_the_server_does_not_read() {
    let clip = FakeClip::default();
    let mut p = play(64, with_clip(&clip)).await;
    p.stall().await;
    p.session.close();
    let _ = p.server.write_all(&server_cut_text(b"late")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(clip.sets.lock().unwrap().is_empty(), "the closed session must not touch the clipboard");
}

/// Texts that have arrived before the tab is closed, but whose turn has not come yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_session_drops_the_clipboard_texts_it_has_received() {
    let clip = FakeClip { slow: Duration::from_millis(10), ..Default::default() };
    let mut p = play(4096, with_clip(&clip)).await;
    p.server.write_all(&server_cut_text(b"x").repeat(400)).await.unwrap();
    while clip.sets.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    p.session.close();
    let before = clip.sets.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = clip.sets.lock().unwrap().len();
    assert!(after <= before + 1, "{} texts reached the clipboard after closing", after - before);
}

#[tokio::test]
async fn keys_sent_before_closing_still_arrive() {
    let mut p = play(64, Run::default()).await;
    p.stall().await;
    p.session.conn.input(VncInput::Key { keysym: 0xffe3, scancode: 0x1d, down: true });
    p.session.conn.input(VncInput::ReleaseAll);
    p.session.close();
    let sent = p.read_all().await;
    assert!(sent.ends_with(&[4, 1, 0, 0, 0, 0, 0xff, 0xe3, 4, 0, 0, 0, 0, 0, 0xff, 0xe3]), "{sent:?}");
    assert_eq!(p.session.end_events().await, [VncEvent::Closed]);
}

/// The session and the test, like all tabs, share one thread: the session must not wait on it
/// while the program that owns the clipboard hangs.
async fn goes_on(p: &mut Played) {
    let start = Instant::now();
    p.server.write_all(&EMPTY_UPDATE).await.unwrap();
    p.session.conn.input(VncInput::Key { keysym: 0x61, scancode: 0x1e, down: true });
    let sent = p.read_all().await;
    assert!(contains(&sent, &[4, 1, 0, 0, 0, 0, 0, 0x61]), "the key arrives: {sent:?}");
    assert!(contains(&sent, &[3, 1, 0, 0, 0, 0, 0, 64, 0, 48]), "the update is answered: {sent:?}");
    assert!(start.elapsed() < HELD / 2, "the thread was busy for {:?}", start.elapsed());
}

#[tokio::test]
async fn a_hanging_clipboard_holds_nothing_up_when_the_server_hands_over_a_text() {
    let clip = FakeClip::default();
    let mut p = play(4096, with_clip(&clip)).await;
    let _ = p.read_all().await;
    let hung = clip.hold();
    p.server.write_all(&server_cut_text(b"first")).await.unwrap();
    for _ in 0..50 {
        p.server.write_all(&server_cut_text(b"next")).await.unwrap();
    }
    p.server.write_all(&server_cut_text(b"last")).await.unwrap();
    goes_on(&mut p).await;
    drop(hung);
    // The texts are written on another thread.
    let start = Instant::now();
    while clip.sets.lock().unwrap().last().is_none_or(|t| t != "last") && start.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let sets = clip.sets.lock().unwrap().clone();
    assert_eq!(sets.last().map(String::as_str), Some("last"));
    assert!(sets.len() <= 2, "{} texts waited for the clipboard", sets.len());
}

/// The poll does not wait on the thread that all tabs share, but what it holds must not stop
/// the session either.
#[tokio::test]
async fn a_hanging_clipboard_poll_holds_nothing_up() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("local".into());
    let mut p = play(4096, with_clip(&clip)).await;
    let _ = p.read_all().await;
    let hung = clip.hold();
    let conn = p.session.conn.clone();
    let poll = std::thread::spawn(move || conn.clipboard_poll(|| true));
    while clip.held.lock().unwrap().is_some() {
        std::thread::sleep(Duration::from_millis(1));
    }
    p.server.write_all(&server_cut_text(b"from the server")).await.unwrap();
    goes_on(&mut p).await;
    drop(hung);
    poll.join().unwrap();
    let sent = p.read_all().await;
    // The server has copied something since the poll began, so its text wins.
    assert_eq!(clip.text.lock().unwrap().as_deref(), Some("from the server"));
    p.session.conn.clipboard_poll(|| true);
    let sent = [sent, p.read_all().await].concat();
    assert!(!contains(&sent, b"local") && !contains(&sent, b"from the server"), "{sent:?}");
}

/// The poll was allowed because RAK had the focus and the vault was open. A server that
/// lets it wait must not get what the user copies afterwards.
#[tokio::test]
async fn text_copied_after_a_clipboard_poll_is_not_sent() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("copied before".into());
    let mut p = play(64, with_clip(&clip)).await;
    p.stall().await;
    p.session.conn.clipboard_poll(|| true);
    tokio::time::sleep(Duration::from_millis(100)).await;
    *clip.text.lock().unwrap() = Some("copied later".into());
    let sent = p.read_all().await;
    assert!(!contains(&sent, b"copied later"), "the server got text copied after the poll");
    assert!(contains(&sent, b"copied before"));
}

/// A slow read may return what was copied after the user has left RAK or locked the vault.
#[tokio::test]
async fn text_is_not_sent_if_it_may_not_be_shared_any_more_once_it_is_read() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("local".into());
    let mut p = play(4096, with_clip(&clip)).await;
    let _ = p.read_all().await;
    p.session.conn.clipboard_poll(|| false);
    // It reads the clipboard twice, and each time can be the slow one.
    for reads in [1, 2] {
        let asked = std::cell::Cell::new(0);
        p.session.conn.clipboard_poll(|| {
            asked.set(asked.get() + 1);
            asked.get() <= reads
        });
        assert!(!contains(&p.read_all().await, b"local"), "sent after read {reads}");
        assert_eq!(asked.get(), reads + 1);
    }
    // Back in the tab: sent as usual.
    p.session.conn.clipboard_poll(|| true);
    assert!(contains(&p.read_all().await, b"local"));
}

/// The user leaves RAK, copies a password, copies something else and is back before the slow read
/// is over: RAK had the focus before and after it, but never while the password was there.
#[tokio::test]
async fn text_that_was_there_only_while_rak_had_no_focus_is_not_sent() {
    let clip = FakeClip::default();
    *clip.text.lock().unwrap() = Some("password".into());
    let mut p = play(4096, with_clip(&clip)).await;
    let _ = p.read_all().await;
    let asked = std::cell::Cell::new(0);
    p.session.conn.clipboard_poll(|| {
        asked.set(asked.get() + 1);
        if asked.get() == 2 {
            *clip.text.lock().unwrap() = Some("copied since".into());
        }
        true
    });
    let sent = p.read_all().await;
    assert!(!contains(&sent, b"password"));
    p.session.conn.clipboard_poll(|| true);
    assert!(contains(&p.read_all().await, b"copied since"), "offered as usual");
}

#[tokio::test]
async fn one_clipboard_text_at_a_time_waits_for_the_server() {
    let clip = FakeClip::default();
    let mut p = play(64, with_clip(&clip)).await;
    p.stall().await;
    for i in 0..50 {
        *clip.text.lock().unwrap() = Some(format!("text {i:02}"));
        p.session.conn.clipboard_poll(|| true);
    }
    let texts = |sent: &[u8]| sent.windows(5).filter(|w| w == b"text ").count();
    assert_eq!(texts(&p.read_all().await), 1);
    // The next poll offers what is on the clipboard by then.
    p.session.conn.clipboard_poll(|| true);
    assert!(contains(&p.read_all().await, b"text 49"));
}

#[tokio::test]
async fn a_protocol_error_ends_a_session_whose_server_does_not_read() {
    let mut p = play(64, Run::default()).await;
    p.stall().await;
    p.server.write_all(&[99]).await.unwrap();
    assert_eq!(p.session.end_events().await, [error("vnc.protocol")]);
}

#[tokio::test]
async fn a_failed_write_ends_the_session() {
    let mut p = play(4096, Run::default()).await;
    let _ = p.read_all().await;
    p.broken.store(true, Ordering::SeqCst);
    p.session.conn.input(VncInput::Key { keysym: 0x61, scancode: 0x1e, down: true });
    assert_eq!(p.session.end_events().await, [error("vnc.disconnected")]);
}

#[tokio::test]
async fn acknowledgements_that_waited_are_dropped_when_the_tab_is_closed() {
    // The UI has not drawn anything yet. So a new size waits with its picture, and after an
    // empty update the next request waits.
    for received in [update(1, &rect(32, 16, DESKTOP_SIZE, &[])), EMPTY_UPDATE.to_vec()] {
        let mut p = play(64, Run { high_water: 1, ..Default::default() }).await;
        p.server.write_all(&received).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..10 {
            p.session.conn.input(VncInput::Button { button: 0, down: true });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.session.conn.ack(8);
        p.session.close();
        assert_eq!(p.session.event(|_| true).await, VncEvent::Closed);
        let sent = p.read_all().await;
        assert_eq!(sent.len(), START_BYTES + 10 * 6, "the clicks arrive, but no further request");
        assert_eq!(p.session.end_events().await, []);
    }
}

// ----- closing while the server floods --------------------------------------------------

/// Sessions over TCP whose servers send `first`, then `flood` over and over, on threads of their
/// own: they go on when the sessions take up the whole runtime. Each receiver answers once its
/// connection is gone.
async fn flooded(count: usize, first: Vec<u8>, flood: Vec<u8>, r: impl Fn() -> Run) -> Vec<(Session, Receiver<()>)> {
    let mut sessions = Vec::new();
    for _ in 0..count {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(tokio::net::TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let mut server = server.unwrap().0;
        let (session, ()) = tokio::join!(attach(client.unwrap(), r()), greet(&mut server));
        let server = server.into_std().unwrap();
        server.set_nonblocking(false).unwrap();
        sessions.push((session, server));
    }
    let start = |(session, mut wr): (Session, std::net::TcpStream)| {
        let (first, flood, mut rd) = (first.clone(), flood.clone(), wr.try_clone().unwrap());
        std::thread::spawn(move || while matches!(rd.read(&mut [0u8; 4096]), Ok(n) if n > 0) {});
        let (gone_tx, gone) = channel();
        std::thread::spawn(move || {
            let mut sent = wr.write_all(&first);
            while sent.is_ok() {
                sent = wr.write_all(&flood);
            }
            let _ = gone_tx.send(());
        });
        (session, gone)
    };
    sessions.into_iter().map(start).collect()
}

/// Closes sessions in the middle of a flood, as many as the runtime has threads. The end takes
/// milliseconds; the limit leaves room for a busy machine. The clock is the system's and not
/// the runtime's, and a runtime that hangs is left behind.
fn closes_during(first: Vec<u8>, flood: Vec<u8>) {
    const SESSIONS: usize = 4;
    const LIMIT: Duration = Duration::from_secs(10);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(SESSIONS).enable_all().build().unwrap();
    let sessions = rt.block_on(flooded(SESSIONS, first, flood, Run::default));
    std::thread::sleep(Duration::from_millis(500));
    let start = Instant::now();
    sessions.iter().for_each(|(s, _)| s.close());
    let deadline = start + LIMIT;
    let (gone, open): (Vec<_>, Vec<_>) =
        sessions.into_iter().partition(|(_, gone)| gone.recv_timeout(deadline.saturating_duration_since(Instant::now())).is_ok());
    println!("{} of {SESSIONS} connections still open {:?} after closing", open.len(), start.elapsed());
    for (mut s, _) in gone {
        assert_eq!(rt.block_on(s.end_events()).last(), Some(&VncEvent::Closed));
    }
    rt.shutdown_background();
    assert!(open.is_empty(), "{} of {SESSIONS} connections still open {LIMIT:?} after closing", open.len());
}

#[test]
fn closing_ends_a_flood_of_empty_updates() {
    closes_during(Vec::new(), EMPTY_UPDATE.repeat(16 << 10));
}

/// The text makes the read buffer large, so that very many updates fit into it.
#[test]
fn closing_ends_a_flood_of_empty_updates_after_a_large_text() {
    closes_during(server_cut_text(&vec![b'x'; 4 << 20]), EMPTY_UPDATE.repeat(16 << 10));
}

#[test]
fn closing_ends_a_flood_of_bells() {
    closes_during(Vec::new(), vec![2; 64 << 10]);
}

#[test]
fn closing_ends_a_flood_of_rectangles_in_one_update() {
    let two = [rect(0, 0, QEMU_KEYS, &[]), rect(200, 200, DESKTOP_SIZE, &[])].concat();
    closes_during(Vec::new(), update(u16::MAX - 1, &two.repeat(usize::from(u16::MAX / 2))));
}

/// About 1 KB each, and RAK draws a million pixels for it: the runtime alone would interrupt
/// the reader too rarely.
#[test]
fn closing_ends_a_flood_of_large_rectangles() {
    let (w, h) = (1024, 1024);
    // Each tile has one colour.
    let tiles = [1, 9, 8, 7].repeat(256);
    // A zlib block that is stored, not compressed.
    let block = [&[0][..], &1024u16.to_le_bytes(), &(!1024u16).to_le_bytes(), &tiles].concat();
    let zrle = |z: &[u8]| rect(w, h, ZRLE, &[&(z.len() as u32).to_be_bytes(), z].concat());
    let with_zlib_header = zrle(&[&[0x78, 1], &block[..]].concat());
    let first = update(2, &[rect(w, h, DESKTOP_SIZE, &[]), with_zlib_header].concat());
    closes_during(first, update(100, &zrle(&block).repeat(100)));
}

/// How many turns the other tasks get while RAK works through `flood`, which it receives at once.
/// There is only one thread.
async fn turns_during(flood: Vec<u8>) -> usize {
    let clip = FakeClip::default();
    let mut p = play(1 << 20, with_clip(&clip)).await;
    p.server.write_all(&[flood, server_cut_text(b"end")].concat()).await.unwrap();
    let mut turns = 0;
    while clip.sets.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
        turns += 1;
    }
    turns
}

/// Other tasks get their turn in between, such as the input of this session or another tab.
#[tokio::test]
async fn a_flood_leaves_time_for_other_tasks() {
    let rects = update(60_000, &rect(0, 0, QEMU_KEYS, &[]).repeat(60_000));
    for flood in [EMPTY_UPDATE.repeat(200_000), rects] {
        let turns = turns_during(flood).await;
        assert!(turns > 100, "only {turns} turns for other tasks");
    }
}

/// A few bytes for a million pixels each: these need turns more often than small rectangles.
#[tokio::test]
async fn large_rectangles_leave_time_for_other_tasks() {
    let size = rect(1024, 1024, DESKTOP_SIZE, &[]);
    for (what, large) in [("desktop size", size.clone()), ("copy", rect(1024, 1024, COPY_RECT, &[0; 4]))] {
        let turns = turns_during(update(1001, &[size.clone(), large.repeat(1000)].concat())).await;
        assert!(turns > 40, "{what}: only {turns} turns for other tasks");
    }
}

/// Like an end by the user, only without `close()`.
#[tokio::test]
async fn a_session_whose_handle_is_gone_leaves_the_clipboard_alone() {
    let clip = FakeClip::default();
    let mut p = play(64, with_clip(&clip)).await;
    p.stall().await;
    let Session { conn, mut events, .. } = p.session;
    drop(conn);
    while events.recv().await.unwrap() != VncEvent::Closed {}
    let _ = p.server.write_all(&server_cut_text(b"late")).await;
    while events.recv().await.is_some() {}
    assert!(clip.sets.lock().unwrap().is_empty());
}

/// It has only one thread and sends its picture to the end before it reads.
#[tokio::test]
async fn a_server_that_still_sends_gets_the_last_input() {
    let clip = FakeClip::default();
    let mut p = play(64, with_clip(&clip)).await;
    p.stall().await;
    p.session.conn.input(VncInput::Key { keysym: 0xffe3, scancode: 0x1d, down: true });
    p.session.close();
    let picture = [update(1, &rect(64, 48, RAW, &[7; 64 * 48 * 4])), server_cut_text(b"late")].concat().repeat(3);
    p.server.write_all(&picture).await.unwrap();
    let got = p.read_all().await;
    assert!(got.ends_with(&[4, 1, 0, 0, 0, 0, 0xff, 0xe3]), "{got:?}");
    assert_eq!(p.session.end_events().await, [VncEvent::Closed]);
    assert!(clip.sets.lock().unwrap().is_empty());
}

/// The reader works on another thread than the task that tells the end.
#[tokio::test(flavor = "multi_thread")]
async fn no_picture_or_size_follows_the_end() {
    let rects = [rect(1, 1, DESKTOP_SIZE, &[]), rect(1, 1, RAW, &[1, 2, 3, 0])].concat().repeat(500);
    for _ in 0..20 {
        let (mut s, _gone) = flooded(1, Vec::new(), update(1000, &rects), Run::default).await.remove(0);
        // The UI keeps up, so that the reader is never held back.
        let until = tokio::time::Instant::now() + Duration::from_millis(30);
        while let Ok(Some(f)) = tokio::time::timeout_at(until, s.frames.recv()).await {
            s.conn.ack(f.len());
        }
        s.close();
        assert!(s.end_events().await.contains(&VncEvent::Closed));
    }
}
