//! TCP probe: time until a connection to the session's port is established.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use super::TcpResult;

/// One TCP connect to `addr`. An active refusal counts as reachable ([`TcpResult::Refused`]);
/// a timeout or any other error is [`TcpResult::Failed`].
pub async fn tcp_probe(addr: SocketAddr, timeout: Duration) -> TcpResult {
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_)) => TcpResult::Open(start.elapsed()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            TcpResult::Refused(start.elapsed())
        }
        Ok(Err(_)) | Err(_) => TcpResult::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    #[tokio::test]
    async fn tcp_open_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(matches!(tcp_probe(addr, Duration::from_secs(1)).await, TcpResult::Open(_)));
    }

    #[tokio::test]
    async fn tcp_closed_port_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(matches!(tcp_probe(addr, Duration::from_secs(1)).await, TcpResult::Refused(_)));
    }

    #[tokio::test]
    async fn tcp_unroutable_fails() {
        let addr: SocketAddr = "192.0.2.1:22".parse().unwrap();
        assert_eq!(tcp_probe(addr, Duration::from_millis(300)).await, TcpResult::Failed);
    }
}
