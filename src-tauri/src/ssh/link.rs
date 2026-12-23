//! The TCP connection under an SSH session. russh runs the session in a task of its own that
//! nobody can stop: it looks for RAK's commands only between messages, not while a write waits
//! for the server and not during a key exchange. So a server could keep a closed tab connected.
//! RAK therefore ends the connection from below: once the tab has let go of its [`Hold`], the
//! session has [`END_GRACE`] to end by itself, then every read and write fails.
//!
//! The session also waits while a channel is full of data that nobody reads. So whoever holds a
//! channel must let go of it by then as well, even if the server lets it send nothing more:
//! see [`Link::channel`] and [`Released::over`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long a connection may go on after its tab let go of it, to send what was typed last and
/// a proper goodbye.
pub const END_GRACE: Duration = Duration::from_secs(1);

/// Keeps a connection. Released when dropped, whoever else still has a handle of the session.
pub struct Hold(watch::Sender<Option<Instant>>);

/// The other side of a [`Hold`]: when the connection ends at the latest, once released.
#[derive(Clone)]
pub struct Released(watch::Receiver<Option<Instant>>);

pub fn hold() -> (Hold, Released) {
    let (tx, rx) = watch::channel(None);
    (Hold(tx), Released(rx))
}

impl Hold {
    pub fn released(&self) -> Released {
        Released(self.0.subscribe())
    }

    /// Let go of the connection. Only the first call counts.
    pub fn release(&self) {
        self.0.send_if_modified(|end| {
            let first = end.is_none();
            if first {
                *end = Some(Instant::now() + END_GRACE);
            }
            first
        });
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.release();
    }
}

impl Released {
    /// Waits for the release; the time by which the connection has to be over.
    pub async fn wait(&mut self) -> Instant {
        // The sender always leaves a time behind, see `Drop`.
        let end = self.0.wait_for(Option::is_some).await.ok().and_then(|end| *end);
        end.unwrap_or_else(Instant::now)
    }

    /// Waits until the time after the release is over.
    pub async fn over(&mut self) {
        tokio::time::sleep_until(self.wait().await).await;
    }

    fn already(&self) -> bool {
        self.0.borrow().is_some()
    }
}

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A stream that is cut when the time after the release is over.
pub struct Link<S> {
    stream: S,
    released: Released,
    /// `Some` for the TCP connection: what the cut does to it.
    reset: Option<fn(&S)>,
    /// The same moment twice: a waiting read and a waiting write are both woken.
    cut_read: Wait,
    cut_write: Wait,
    is_cut: bool,
    is_shut: bool,
}

impl Link<TcpStream> {
    /// The TCP connection of a session.
    pub fn new(tcp: TcpStream, released: &Released) -> Self {
        // The system would go on for minutes to offer the unsent rest to the server.
        let reset = |tcp: &TcpStream| {
            let _ = tcp.set_zero_linger();
        };
        Link::with_reset(tcp, released, Some(reset))
    }
}

impl<S> Link<S> {
    /// A channel for a library whose tasks RAK cannot stop.
    pub fn channel(stream: S, released: &Released) -> Self {
        Link::with_reset(stream, released, None)
    }

    fn with_reset(stream: S, released: &Released, reset: Option<fn(&S)>) -> Self {
        let cut = || -> Wait {
            let mut released = released.clone();
            Box::pin(async move { released.over().await })
        };
        Link { stream, released: released.clone(), reset, cut_read: cut(), cut_write: cut(), is_cut: false, is_shut: false }
    }

    /// Checked before each read and write, so also a server that floods RAK is cut off.
    fn check(&mut self, cx: &mut Context<'_>, writing: bool) -> io::Result<()> {
        if !self.is_cut {
            let cut = if writing { &mut self.cut_write } else { &mut self.cut_read };
            self.is_cut = cut.as_mut().poll(cx).is_ready();
            if let (true, Some(reset)) = (self.is_cut, self.reset) {
                reset(&self.stream);
            }
        }
        if self.is_cut {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Link<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.check(cx, false)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Link<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.check(cx, true)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx, true)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// The end of the session. After the release the TCP connection waits for the server to hang
    /// up, until it is cut. Without that the system would keep the connection open while the server
    /// does not read, or throw away the last input if some of the server's output is still unread.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx, true)?;
        if !self.is_shut {
            // Before the shutdown: Windows no longer resets the connection for a cut after it.
            if let (true, Some(reset)) = (self.released.already(), self.reset) {
                reset(&self.stream);
            }
            ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
            self.is_shut = true;
        }
        while self.reset.is_some() && self.released.already() {
            let mut unread = [0; 4096];
            let mut unread = ReadBuf::new(&mut unread);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut unread))?;
            if unread.filled().is_empty() {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_first_release_counts() {
        let (hold, mut released) = hold();
        hold.release();
        let end = released.wait().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(hold);
        assert_eq!(released.wait().await, end);
    }
}
