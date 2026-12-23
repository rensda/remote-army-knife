//! A TCP connection that is over soon after RAK lets go of it, whatever the server does.
//!
//! A plain close leaves the rest to the system. It keeps the input that the server has not taken
//! for minutes, and a server that reads on later still gets it. So a [`Tcp`] says goodbye when it
//! is dropped: the server has [`END_GRACE`] to take what was typed last and to end its side, then
//! the connection is reset, which throws the rest away.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::time::{timeout_at, Instant};

/// How long a connection may go on after its tab let go of it, to send what was typed last.
pub const END_GRACE: Duration = Duration::from_secs(1);

/// The connection to a server, see the top of this file. Dropped outside of a runtime, it is only
/// closed: RAK is ending.
#[derive(Debug)]
pub struct Tcp {
    /// `None` only once it is dropped.
    stream: Option<TcpStream>,
    end: End,
    /// Bytes the system has taken from RAK to send.
    written: u64,
}

/// Tells a [`Tcp`] that others hold by when it has to be over. Without a time that is
/// [`END_GRACE`] after it was dropped.
#[derive(Debug, Clone, Default)]
pub struct End(Arc<OnceLock<Instant>>);

impl End {
    /// Only the first call counts.
    pub fn by(&self, at: Instant) {
        let _ = self.0.set(at);
    }

    /// Over [`END_GRACE`] from now.
    pub fn soon(&self) {
        self.by(Instant::now() + END_GRACE);
    }
}

impl Tcp {
    /// `stream`: just connected, nothing sent yet.
    pub fn new(stream: TcpStream) -> Self {
        Tcp { stream: Some(stream), end: End::default(), written: 0 }
    }

    pub fn end(&self) -> End {
        self.end.clone()
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.stream.as_ref().ok_or(io::ErrorKind::NotConnected)?.local_addr()
    }

    fn stream(&mut self) -> io::Result<Pin<&mut TcpStream>> {
        self.stream.as_mut().map(Pin::new).ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    fn count(&mut self, written: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(n)) = written {
            self.written += n as u64;
        }
        written
    }
}

impl AsyncRead for Tcp {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.stream()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = self.stream()?.poll_write(cx, buf);
        self.count(written)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        let written = self.stream()?.poll_write_vectored(cx, bufs);
        self.count(written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.as_ref().is_some_and(TcpStream::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream()?.poll_flush(cx)
    }

    /// RAK's side is shut down only after the drop, once the server has taken everything. Before
    /// that Windows would never reset the connection any more, and macOS not if the server has
    /// ended its side as well.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        let Some(tcp) = self.stream.take() else { return };
        let now = Instant::now();
        let by = self.end.0.get().copied().unwrap_or(now + END_GRACE);
        if by <= now {
            let _ = tcp.set_zero_linger();
        } else if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(say_goodbye(tcp, by, self.written));
        }
    }
}

/// Ends a connection nobody uses any more by the time `by`.
async fn say_goodbye(mut tcp: TcpStream, by: Instant, written: u64) {
    #[cfg(windows)]
    let socket = std::os::windows::io::AsRawSocket::as_raw_socket(&tcp);
    #[cfg(unix)]
    let socket = std::os::fd::AsRawFd::as_raw_fd(&tcp);
    let (mut rd, mut wr) = tcp.split();
    let mut unread = vec![0; 16 * 1024];
    // Without reading on, the system would answer the close with a reset of its own and throw away
    // the last input, and a server that waits for room to send would not get to read it.
    let server_ends = async { while matches!(rd.read(&mut unread).await, Ok(1..)) {} };
    let rak_ends = async {
        while !all_taken(socket, written) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = wr.shutdown().await;
    };
    // In time, only RAK's end may still be on its way. The system repeats it if it gets lost, but
    // Linux forgets the connection at once with linger 0.
    if timeout_at(by, async { tokio::join!(server_ends, rak_ends) }).await.is_err() {
        let _ = tcp.set_zero_linger();
    }
}

/// Whether the server's system has confirmed everything RAK sent. `false` if this one does not say.
#[cfg(unix)]
fn all_taken(socket: std::os::fd::RawFd, _written: u64) -> bool {
    let mut waiting: libc::c_int = 0;
    // SAFETY: `waiting` has the size both calls write to.
    #[cfg(target_os = "macos")]
    let failed = unsafe {
        let mut len = size_of_val(&waiting) as libc::socklen_t;
        libc::getsockopt(socket, libc::SOL_SOCKET, libc::SO_NWRITE, (&raw mut waiting).cast(), &mut len)
    } != 0;
    // SAFETY: as above.
    #[cfg(not(target_os = "macos"))]
    let failed = unsafe { libc::ioctl(socket, libc::TIOCOUTQ, &raw mut waiting) } != 0;
    !failed && waiting == 0
}

/// Whether the server's system has confirmed the `written` bytes. `false` if Windows does not say
/// (before version 1703).
#[cfg(windows)]
fn all_taken(socket: std::os::windows::io::RawSocket, written: u64) -> bool {
    use windows_sys::Win32::Networking::WinSock::{TCP_INFO_v0, WSAIoctl, SIO_TCP_INFO};
    let version = 0u32;
    // SAFETY: plain numbers.
    let mut info: TCP_INFO_v0 = unsafe { std::mem::zeroed() };
    let mut len = 0;
    // SAFETY: the buffers live until the call returns, which does not wait without OVERLAPPED.
    let failed = unsafe {
        WSAIoctl(
            socket as _,
            SIO_TCP_INFO,
            (&raw const version).cast(),
            size_of_val(&version) as u32,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            &mut len,
            std::ptr::null_mut(),
            None,
        )
    } != 0;
    // Windows counts up to 40 bytes too many as sent. So few would be on their way at once if the
    // server had room for them, and then in flight.
    let room = info.SndWnd > 40;
    !failed && info.BytesInFlight == 0 && room && info.BytesOut.saturating_sub(info.BytesRetrans.into()) >= written
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::sync::mpsc;
    use std::thread;

    use tokio::net::TcpSocket;

    use super::*;

    /// A connection to a server with little room, so that a lot of input stays on RAK's side and
    /// the server cannot send much that RAK does not take.
    async fn connection() -> (Tcp, std::net::TcpStream) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(8 * 1024).unwrap();
        socket.set_send_buffer_size(64 * 1024).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let (tcp, server) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let server = server.unwrap().0.into_std().unwrap();
        server.set_nonblocking(false).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let tcp = tcp.unwrap();
        tcp.set_nodelay(true).unwrap();
        (Tcp::new(tcp), server)
    }

    /// Writes until the system takes no more; how much that was.
    async fn fill(tcp: &mut Tcp) -> usize {
        let mut typed = 0;
        while let Ok(n) = tokio::time::timeout(Duration::from_millis(200), tcp.write(&[b'x'; 16 * 1024])).await {
            typed += n.unwrap();
        }
        typed
    }

    /// Everything the server gets, and whether an ordinary end follows.
    fn read_all(mut server: &std::net::TcpStream) -> (usize, bool) {
        let (mut got, mut buf) = (0, vec![0; 64 * 1024]);
        loop {
            match server.read(&mut buf) {
                Ok(0) => return (got, true),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                    panic!("the connection is still open after {got} bytes")
                }
                Err(_) => return (got, false),
            }
        }
    }

    async fn server_side<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    #[tokio::test]
    async fn a_server_that_reads_gets_everything_and_an_ordinary_end() {
        let (mut tcp, server) = connection().await;
        let reading = thread::spawn(move || {
            let start = Instant::now();
            (read_all(&server), start.elapsed())
        });
        tcp.write_all(&vec![b'x'; 300_000]).await.unwrap();
        tcp.shutdown().await.unwrap();
        drop(tcp);
        let (all, _) = server_side(|| reading.join().unwrap()).await;
        assert_eq!(all, (300_000, true));
    }

    #[tokio::test]
    async fn a_server_that_reads_late_still_gets_the_input_and_may_answer() {
        let (mut tcp, mut server) = connection().await;
        let typed = fill(&mut tcp).await;
        drop(tcp);
        let got = server_side(move || {
            thread::sleep(Duration::from_millis(300));
            // More than fits: it goes on to read only because RAK takes it.
            server.write_all(&vec![b'a'; 3 << 20]).unwrap();
            read_all(&server)
        });
        assert_eq!(got.await, (typed, true));
    }

    #[tokio::test]
    async fn a_server_that_does_not_read_is_reset() {
        // `true`: it ends its own side first, which must not count as the end.
        for half_closed in [false, true] {
            let (mut tcp, server) = connection().await;
            let typed = fill(&mut tcp).await;
            if half_closed {
                server.shutdown(Shutdown::Write).unwrap();
            }
            // As russh and VNC do. It must not end RAK's side yet, see `poll_shutdown`.
            tcp.shutdown().await.unwrap();
            drop(tcp);
            let (got, ordinary) = server_side(move || {
                thread::sleep(END_GRACE * 3);
                read_all(&server)
            })
            .await;
            assert!(!ordinary && got < typed, "half closed {half_closed}: {got} of {typed} bytes, ordinary end {ordinary}");
        }
    }

    #[tokio::test]
    async fn a_server_that_sends_without_a_pause_is_cut_off() {
        let (tcp, mut server) = connection().await;
        let (tell, over) = mpsc::channel();
        thread::spawn(move || {
            while server.write_all(&[b'a'; 64 * 1024]).is_ok() {}
            tell.send(()).unwrap();
        });
        drop(tcp);
        server_side(move || over.recv_timeout(Duration::from_secs(20))).await.expect("the connection is still open");
    }

    #[tokio::test]
    async fn the_time_can_be_set_from_outside() {
        let (mut tcp, server) = connection().await;
        let typed = fill(&mut tcp).await;
        let end = tcp.end();
        end.by(Instant::now());
        end.soon(); // too late
        drop(tcp);
        let (got, ordinary) = server_side(move || read_all(&server)).await;
        assert!(!ordinary && got < typed, "{got} of {typed} bytes, ordinary end {ordinary}");
    }

    #[test]
    fn without_a_runtime_it_is_only_closed() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (tcp, server) = runtime.block_on(connection());
        drop(tcp);
        assert_eq!(read_all(&server), (0, true));
    }
}
