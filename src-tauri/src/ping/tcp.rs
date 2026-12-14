//! TCP probe: time until a connection to the session's port is established.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::{TcpSocket, TcpStream};

use super::TcpResult;

/// One TCP connect to `addr`. An active refusal counts as reachable ([`TcpResult::Refused`]);
/// a timeout or any other error is [`TcpResult::Failed`].
pub async fn tcp_probe(addr: SocketAddr, timeout: Duration) -> TcpResult {
    let start = Instant::now();
    match tokio::time::timeout(timeout, connect(addr)).await {
        Ok(Ok(_)) => TcpResult::Open(start.elapsed()),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            TcpResult::Refused(start.elapsed())
        }
        Ok(Err(_)) | Err(_) => TcpResult::Failed,
    }
}

async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    #[cfg(windows)]
    no_syn_retransmissions(&socket);
    socket.connect(addr).await
}

/// Windows answers an RST to the SYN by retransmitting the SYN, so a closed port is reported
/// only after 1-2 s, later than the probe timeout. Without SYN retransmissions the RST fails
/// the connect at once. Best effort: if the ioctl fails, the system default stays.
#[cfg(windows)]
fn no_syn_retransmissions(socket: &TcpSocket) {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        WSAIoctl, SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
        TCP_INITIAL_RTO_PARAMETERS,
    };

    let params = TCP_INITIAL_RTO_PARAMETERS {
        // TCP_INITIAL_RTO_UNSPECIFIED_RTT, `((USHORT)-1)` in mstcpip.h (not in windows-sys).
        Rtt: u16::MAX,
        // `((USHORT)-2)` in mstcpip.h; C truncates it to this UCHAR field (0xFE).
        MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8,
    };
    let mut returned = 0u32;
    // SAFETY: the socket is open and not yet connected; the input buffer is a valid
    // TCP_INITIAL_RTO_PARAMETERS of the size passed; no output buffer, no overlapped I/O.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&params as *const TCP_INITIAL_RTO_PARAMETERS).cast(),
            std::mem::size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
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
