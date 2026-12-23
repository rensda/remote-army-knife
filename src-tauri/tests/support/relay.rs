//! A TCP relay between RAK and a test server. It can stop passing bytes on, like a server that
//! reads or answers nothing more, and notices when RAK's end of the connection is gone.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpSocket, TcpStream};

const TICK: Duration = Duration::from_millis(10);

/// Little room in the system's buffer, so RAK soon feels that nobody reads.
const LITTLE_ROOM: u32 = 8192;

struct State {
    hold_from_rak: AtomicBool,
    hold_to_rak: AtomicBool,
    /// Hold what goes to RAK from the second line on.
    first_line_only: AtomicBool,
    /// How much more to take from RAK.
    left: AtomicUsize,
    gone: AtomicBool,
}

/// For one connection.
pub struct Relay {
    pub port: u16,
    state: Arc<State>,
}

impl Relay {
    pub async fn start(server: u16) -> Relay {
        Relay::with_buffer(server, LITTLE_ROOM).await
    }

    /// `room`: the system's buffer for what RAK sends. How fast a lot of data gets through a
    /// little one differs a lot between the systems.
    pub async fn with_buffer(server: u16, room: u32) -> Relay {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(room).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State {
            hold_from_rak: AtomicBool::new(false),
            hold_to_rak: AtomicBool::new(false),
            first_line_only: AtomicBool::new(false),
            left: AtomicUsize::new(usize::MAX),
            gone: AtomicBool::new(false),
        });
        let st = state.clone();
        tokio::spawn(async move {
            let (rak, _) = listener.accept().await.unwrap();
            run(rak, TcpStream::connect(("127.0.0.1", server)).await.unwrap(), st).await;
        });
        Relay { port, state }
    }

    /// The server answers RAK's version line and nothing after it, until [`Relay::release`].
    pub async fn stuck_in_key_exchange(server: u16) -> Relay {
        let relay = Relay::start(server).await;
        relay.state.first_line_only.store(true, Ordering::SeqCst);
        relay
    }

    /// Take nothing more from RAK.
    pub fn stop_reading(&self) {
        self.state.hold_from_rak.store(true, Ordering::SeqCst);
    }

    /// Take only `bytes` more from RAK, whatever the test does meanwhile.
    pub fn stop_reading_after(&self, bytes: usize) {
        self.state.left.store(bytes, Ordering::SeqCst);
    }

    /// Wait until [`Relay::stop_reading_after`] has come to its end.
    pub async fn stopped(&self) {
        let start = Instant::now();
        while !self.state.hold_from_rak.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(60), "RAK has not sent that much");
            tokio::time::sleep(TICK).await;
        }
    }

    pub fn release(&self) {
        self.state.left.store(usize::MAX, Ordering::SeqCst);
        self.state.first_line_only.store(false, Ordering::SeqCst);
        self.state.hold_to_rak.store(false, Ordering::SeqCst);
        self.state.hold_from_rak.store(false, Ordering::SeqCst);
    }

    /// RAK's end of the connection is gone. It ends within a second after closing; the limit
    /// leaves room for a busy machine. Without that it stays as long as the server likes.
    pub async fn assert_gone(&self) {
        let start = Instant::now();
        while !self.state.gone.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(15), "the connection is still open");
            tokio::time::sleep(TICK).await;
        }
        println!("connection gone after {:?}", start.elapsed());
    }

    pub fn is_open(&self) -> bool {
        !self.state.gone.load(Ordering::SeqCst)
    }
}

async fn run(rak: TcpStream, server: TcpStream, st: Arc<State>) {
    let ((from_rak, mut to_rak), (mut from_server, mut to_server)) = (rak.into_split(), server.into_split());
    let st2 = st.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; 65536];
        while let Ok(n @ 1..) = from_server.read(&mut buf).await {
            let mut rest = &buf[..n];
            if st2.first_line_only.load(Ordering::SeqCst) {
                if let Some(end) = rest.iter().position(|b| *b == b'\n') {
                    let _ = to_rak.write_all(&rest[..=end]).await;
                    rest = &rest[end + 1..];
                    st2.hold_to_rak.store(true, Ordering::SeqCst);
                }
            }
            while st2.hold_to_rak.load(Ordering::SeqCst) {
                tokio::time::sleep(TICK).await;
            }
            if to_rak.write_all(rest).await.is_err() {
                return;
            }
        }
    });
    let mut buf = vec![0; 65536];
    loop {
        // The readiness tells that the other end is gone also while its data stays unread.
        let ready = from_rak.ready(Interest::READABLE).await.unwrap();
        if ready.is_read_closed() {
            st.gone.store(true, Ordering::SeqCst);
        }
        if st.hold_from_rak.load(Ordering::SeqCst) {
            tokio::time::sleep(TICK).await;
            continue;
        }
        let room = st.left.load(Ordering::SeqCst).min(buf.len());
        match from_rak.try_read(&mut buf[..room]) {
            Ok(n @ 1..) => {
                if st.left.fetch_sub(n, Ordering::SeqCst) == n {
                    st.hold_from_rak.store(true, Ordering::SeqCst);
                }
                if to_server.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) | Err(_) => {
                st.gone.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
}
