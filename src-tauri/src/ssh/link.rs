//! The TCP connection under an SSH session. russh runs the session in a task of its own that
//! nobody can stop: it looks for RAK's commands only between messages, not while a write waits
//! for the server and not during a key exchange. So a server could keep a closed tab connected.
//! RAK therefore ends the connection from below: once the tab has let go of its [`Hold`], the
//! session has [`END_GRACE`] to end by itself, then every read and write fails.
//!
//! The session also waits while a channel is full of messages that nobody reads (data in a row
//! counts as one). So whoever holds a channel must let go of it by then as well, even if the server
//! lets it send nothing more: see [`Link::channel`] and [`Released::over`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

pub use crate::tcp::END_GRACE;
use crate::tcp::{End, Tcp};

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

    fn end(&self) -> Option<Instant> {
        *self.0.borrow()
    }
}

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A stream that is cut when the time after the release is over.
pub struct Link<S> {
    stream: S,
    released: Released,
    /// `Some` for the TCP connection: hears of the time as well, to be reset by then.
    tcp: Option<End>,
    /// The same moment twice: a waiting read and a waiting write are both woken.
    cut_read: Wait,
    cut_write: Wait,
    is_cut: bool,
}

impl Link<Tcp> {
    /// The TCP connection of a session.
    pub fn new(tcp: TcpStream, released: &Released) -> Self {
        let tcp = Tcp::new(tcp);
        let end = tcp.end();
        Link::with(tcp, released, Some(end))
    }
}

impl<S> Link<S> {
    /// A channel for a library whose tasks RAK cannot stop.
    pub fn channel(stream: S, released: &Released) -> Self {
        Link::with(stream, released, None)
    }

    fn with(stream: S, released: &Released, tcp: Option<End>) -> Self {
        let cut = || -> Wait {
            let mut released = released.clone();
            Box::pin(async move { released.over().await })
        };
        Link { stream, released: released.clone(), tcp, cut_read: cut(), cut_write: cut(), is_cut: false }
    }

    /// Checked before each read and write, so also a server that floods RAK is cut off.
    fn check(&mut self, cx: &mut Context<'_>, writing: bool) -> io::Result<()> {
        if !self.is_cut {
            let cut = if writing { &mut self.cut_write } else { &mut self.cut_read };
            self.is_cut = cut.as_mut().poll(cx).is_ready();
        }
        if self.is_cut {
            self.tell_end();
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }

    fn tell_end(&self) {
        if let (Some(tcp), Some(end)) = (&self.tcp, self.released.end()) {
            tcp.by(end);
        }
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

    /// The end of the session: the library drops the stream now.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx, true)?;
        self.tell_end();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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
