//! VNC client tests against the in-process VNC server.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use remote_manager_lib::desktop::clipboard::LocalClipboard;
use remote_manager_lib::vnc::client::{
    connect, run, tcp_factory, PasswordAnswer, VncConn, VncError, VncEvent, VncInput, VncOpts, VncUi,
};
use remote_manager_lib::vnc::VncParams;
use rm_vault::VncQuality;
use support::vnc_server::{start, Enc, Msg, Opts, Security, Server};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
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
}

impl LocalClipboard for FakeClip {
    fn get_text(&mut self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }
    fn set_text(&mut self, t: &str) {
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

async fn open(o: Opts, password: Option<&str>, r: Run) -> (Server, Session) {
    let server = start(o).await;
    let p = params(server.port, password);
    let ui = Ui::default();
    let (h, _) = connect(tcp_factory("127.0.0.1".into(), server.port), &p, &ui).await.expect("connect");
    let (ftx, frames) = unbounded_channel();
    let (etx, events) = unbounded_channel();
    let conn = run(
        h,
        Box::new(move |p| {
            let _ = ftx.send(p);
        }),
        Arc::new(move |e| {
            let _ = etx.send(e);
        }),
        VncOpts {
            view_only: r.view_only,
            clipboard: r.clip.map(|c| Box::new(c) as Box<dyn LocalClipboard>),
            frame_high_water: r.high_water,
        },
    );
    (server, Session { conn, frames, events })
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
    v.conn.clipboard_poll();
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
    v.conn.clipboard_poll();
    assert!(s.wait_for(|m| m.contains(&Msg::Cut(b"Gr\xfc\xdfe?".to_vec()))).await);
    v.conn.clipboard_poll();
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
        ConnectParams, CredentialReply, CredentialRequest, DisconnectReason, HostKeyQuestion, SshUi,
    };
    use remote_manager_lib::vnc::tunnel::tunnel_factory;
    use rm_vault::{Auth, Charset, Secret};

    struct TrustingUi;

    #[async_trait]
    impl SshUi for TrustingUi {
        async fn host_key(&self, _q: HostKeyQuestion) -> bool {
            true
        }
        async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
            None
        }
        fn output(&self, _utf8: Vec<u8>) {}
        fn closed(&self, _reason: DisconnectReason) {}
        fn host_key_trusted(&self, _h: &str, _p: u16, _a: &str, _f: &str) {}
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

/// RFB 3.8 server without a password that sends `payload` over and over after the handshake.
async fn flood_server(payload: Vec<u8>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = [0u8; 12];
        s.write_all(b"RFB 003.008\n").await.unwrap();
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&[1, 1]).await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        s.write_all(&[0; 4]).await.unwrap();
        s.read_exact(&mut buf[..1]).await.unwrap();
        s.write_all(&[0, 64, 0, 48, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let (mut rd, mut wr) = s.into_split();
        tokio::spawn(async move { while matches!(rd.read(&mut [0u8; 4096]).await, Ok(n) if n > 0) {} });
        while wr.write_all(&payload).await.is_ok() {}
    });
    port
}

/// Every message to the UI waits in an unbounded queue of the main thread: a server must not
/// be able to queue more than the flow control allows while the UI has not caught up.
#[tokio::test(flavor = "multi_thread")]
async fn message_floods_are_bounded_while_the_ui_is_behind() {
    let rect = |w: u8, enc: i32, data: &[u8]| [&[0, 0, 0, 0, 0, w, 0, 1][..], &enc.to_be_bytes(), data].concat();
    let update = |rects: Vec<u8>, n: u16| [&[0, 0][..], &n.to_be_bytes(), &rects].concat();
    let sizes = [rect(1, -223, &[]), rect(2, -223, &[])].concat();
    for (what, payload) in [
        ("bell", vec![2u8; 4096]),
        ("desktop size", update(sizes.repeat(100), 200)),
        ("1x1 pixels", update(rect(1, 0, &[1, 2, 3, 0]).repeat(200), 200)),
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
