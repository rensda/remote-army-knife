//! ICMP echo without an external program or admin rights: the IP Helper API on Windows,
//! an unprivileged ICMP datagram socket on macOS (and Linux, if `ping_group_range` allows it).

use std::io;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Sends one echo request to `addr` and waits up to `timeout` for the reply. Blocking.
///
/// `Ok(None)`: no reply in time (or an ICMP error such as "unreachable").
/// `Err`: the request could not be sent at all (no ICMP handle or socket, send failed).
pub fn icmp_echo(addr: IpAddr, timeout: Duration) -> io::Result<Option<Duration>> {
    imp::echo(addr, &request_payload(), timeout)
}

/// Echo data that identifies this request: process id and the current time.
fn request_payload() -> [u8; 12] {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    let mut p = [0u8; 12];
    p[..4].copy_from_slice(&std::process::id().to_be_bytes());
    p[4..].copy_from_slice(&nanos.to_be_bytes());
    p
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        Icmp6CreateFile, Icmp6ParseReplies, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile,
        IcmpSendEcho, ICMPV6_ECHO_REPLY_LH, ICMP_ECHO_REPLY, IP_PENDING, IP_STATUS_BASE,
        IP_SUCCESS,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    /// Room for an ICMP error message in the reply buffer, as the API documentation demands.
    const ICMP_ERROR_SPACE: usize = 8;

    /// Timeout in whole milliseconds, at least 1.
    fn timeout_ms(timeout: Duration) -> u32 {
        u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX).max(1)
    }

    /// An ICMP handle, closed on drop.
    struct IcmpHandle(HANDLE);

    impl IcmpHandle {
        fn new(handle: HANDLE) -> io::Result<Self> {
            if handle == INVALID_HANDLE_VALUE {
                Err(io::Error::last_os_error())
            } else {
                Ok(Self(handle))
            }
        }
    }

    impl Drop for IcmpHandle {
        fn drop(&mut self) {
            // SAFETY: the handle came from IcmpCreateFile/Icmp6CreateFile and is closed once.
            unsafe { IcmpCloseHandle(self.0) };
        }
    }

    /// Zeroed reply buffer of at least `len` bytes, aligned for the reply structures.
    fn reply_buffer(len: usize) -> Vec<u64> {
        vec![0u64; len.div_ceil(size_of::<u64>())]
    }

    /// Result of a send call that returned no reply: an IP status (timeout, unreachable, ...)
    /// means no reply, any other error means the request was not sent.
    fn no_reply() -> io::Result<Option<Duration>> {
        // SAFETY: reads the calling thread's last-error value.
        let code = unsafe { GetLastError() };
        if (IP_STATUS_BASE..=IP_PENDING).contains(&code) {
            Ok(None)
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    pub fn echo(addr: IpAddr, payload: &[u8], timeout: Duration) -> io::Result<Option<Duration>> {
        match addr {
            IpAddr::V4(a) => echo_v4(a, payload, timeout),
            IpAddr::V6(a) => echo_v6(a, payload, timeout),
        }
    }

    fn echo_v4(addr: Ipv4Addr, payload: &[u8], timeout: Duration) -> io::Result<Option<Duration>> {
        // SAFETY: no arguments; the result is checked by IcmpHandle::new.
        let handle = IcmpHandle::new(unsafe { IcmpCreateFile() })?;
        let size = size_of::<ICMP_ECHO_REPLY>() + payload.len() + ICMP_ERROR_SPACE;
        let mut buf = reply_buffer(size);
        // Measured here like IPv6: the reply's RoundTripTime is whole milliseconds (a LAN shows 0).
        let start = Instant::now();
        // SAFETY: the handle is open; the request data and the reply buffer are valid for the
        // sizes passed; the destination is the address in network byte order.
        let replies = unsafe {
            IcmpSendEcho(
                handle.0,
                u32::from_ne_bytes(addr.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                size as u32,
                timeout_ms(timeout),
            )
        };
        let rtt = start.elapsed();
        if replies == 0 {
            return no_reply();
        }
        // SAFETY: with at least one reply, the buffer (8-byte aligned) starts with an
        // ICMP_ECHO_REPLY.
        let reply = unsafe { buf.as_ptr().cast::<ICMP_ECHO_REPLY>().read() };
        Ok((reply.Status == IP_SUCCESS).then_some(rtt))
    }

    fn echo_v6(addr: Ipv6Addr, payload: &[u8], timeout: Duration) -> io::Result<Option<Duration>> {
        // SAFETY: no arguments; the result is checked by IcmpHandle::new.
        let handle = IcmpHandle::new(unsafe { Icmp6CreateFile() })?;
        // `::` as source lets the stack choose the outgoing address.
        let source = SOCKADDR_IN6 { sin6_family: AF_INET6, ..Default::default() };
        let mut dest = SOCKADDR_IN6 { sin6_family: AF_INET6, ..Default::default() };
        dest.sin6_addr.u.Byte = addr.octets();
        let size = size_of::<ICMPV6_ECHO_REPLY_LH>()
            + payload.len()
            + ICMP_ERROR_SPACE
            + size_of::<IO_STATUS_BLOCK>();
        let mut buf = reply_buffer(size);
        let start = Instant::now();
        // SAFETY: the handle is open; synchronous call (no event, no APC routine); the
        // addresses, the request data and the reply buffer are valid for the sizes passed.
        let replies = unsafe {
            Icmp6SendEcho2(
                handle.0,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                &source,
                &dest,
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                size as u32,
                timeout_ms(timeout),
            )
        };
        let rtt = start.elapsed();
        if replies == 0 {
            return no_reply();
        }
        // SAFETY: the buffer was filled by Icmp6SendEcho2 and is `size` bytes long.
        if unsafe { Icmp6ParseReplies(buf.as_mut_ptr().cast(), size as u32) } == 0 {
            return Ok(None);
        }
        // SAFETY: after a successful parse, the buffer (8-byte aligned) starts with an
        // ICMPV6_ECHO_REPLY_LH.
        let reply = unsafe { buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>().read() };
        Ok((reply.Status == IP_SUCCESS).then_some(rtt))
    }
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::mem::size_of;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::time::{Duration, Instant};

    /// Shortest receive timeout: a zero `SO_RCVTIMEO` would mean "wait forever".
    const MIN_WAIT: Duration = Duration::from_millis(1);

    static NEXT_SEQ: AtomicU16 = AtomicU16::new(0);

    pub fn echo(addr: IpAddr, payload: &[u8], timeout: Duration) -> io::Result<Option<Duration>> {
        let (domain, protocol, request_type, reply_type) = match addr {
            IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP, 8, 0),
            IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6, 128, 129),
        };
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly created descriptor nobody else owns; closed on drop.
        let sock = unsafe { OwnedFd::from_raw_fd(fd) };

        // The identifier is replaced by the kernel on Linux, so replies are matched by
        // sequence number and payload instead.
        let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut packet = vec![request_type, 0, 0, 0];
        packet.extend_from_slice(&(std::process::id() as u16).to_be_bytes());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(payload);
        if addr.is_ipv4() {
            // ICMPv6 checksums are always filled in by the kernel (pseudo-header).
            let sum = checksum(&packet);
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
        }

        let start = Instant::now();
        send_to(&sock, &packet, addr)?;
        let deadline = start + timeout;
        let mut buf = [0u8; 2048];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            set_recv_timeout(&sock, left.max(MIN_WAIT))?;
            // SAFETY: `buf` is writable for its full length.
            let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // Timeout (EAGAIN) or a reported ICMP error: no reply.
                return Ok(None);
            }
            let received = &buf[..n as usize];
            let message = if addr.is_ipv4() { strip_ipv4_header(received) } else { received };
            if is_reply(message, reply_type, seq, payload) {
                return Ok(Some(start.elapsed()));
            }
        }
    }

    /// macOS delivers ICMPv4 with the IP header in front, Linux without. An echo reply
    /// starts with type 0, an IPv4 header with version nibble 4.
    fn strip_ipv4_header(packet: &[u8]) -> &[u8] {
        match packet.first() {
            Some(b) if b >> 4 == 4 => packet.get(usize::from(b & 0x0f) * 4..).unwrap_or(&[]),
            _ => packet,
        }
    }

    fn is_reply(message: &[u8], reply_type: u8, seq: u16, payload: &[u8]) -> bool {
        message.len() >= 8
            && message[0] == reply_type
            && message[1] == 0
            && message[6..8] == seq.to_be_bytes()
            && &message[8..] == payload
    }

    /// RFC 1071 internet checksum.
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn send_to(sock: &OwnedFd, packet: &[u8], addr: IpAddr) -> io::Result<()> {
        // SAFETY: an all-zero sockaddr_storage is a valid value.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match addr {
            IpAddr::V4(a) => {
                // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr.
                let sin = unsafe {
                    &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
                };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(a.octets()) };
                size_of::<libc::sockaddr_in>()
            }
            IpAddr::V6(a) => {
                // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr.
                let sin6 = unsafe {
                    &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
                };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_addr = libc::in6_addr { s6_addr: a.octets() };
                size_of::<libc::sockaddr_in6>()
            }
        };
        // SAFETY: `packet` is readable for its length; `storage` holds a sockaddr of `len` bytes.
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&storage as *const libc::sockaddr_storage).cast(),
                len as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn set_recv_timeout(sock: &OwnedFd, wait: Duration) -> io::Result<()> {
        let tv = libc::timeval {
            tv_sec: wait.as_secs() as libc::time_t,
            tv_usec: wait.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: `tv` is a valid timeval for the size passed.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    /// Loopback echo, or `None` when this host cannot send ICMP at all (printed). Only for
    /// Linux dev boxes: ICMP sockets refused by `ping_group_range`, or IPv6 disabled.
    fn loopback_echo(addr: IpAddr) -> Option<Option<Duration>> {
        match icmp_echo(addr, Duration::from_secs(1)) {
            Ok(reply) => Some(reply),
            // Linux only: on other systems these errors mean a broken ICMP path and must fail.
            #[cfg(target_os = "linux")]
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                println!(
                    "skipped: ICMP sockets not permitted here (net.ipv4.ping_group_range): {e}"
                );
                None
            }
            #[cfg(target_os = "linux")]
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
                println!("skipped: {addr:?} not supported on this host (IPv6 disabled): {e}");
                None
            }
            Err(e) => panic!("echo to {addr} failed: {e}"),
        }
    }

    #[test]
    fn icmp_loopback_v4_replies() {
        if let Some(reply) = loopback_echo(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            assert!(reply.expect("no reply from 127.0.0.1") < Duration::from_secs(1));
        }
    }

    #[test]
    fn icmp_loopback_v6_replies() {
        if let Some(reply) = loopback_echo(IpAddr::V6(Ipv6Addr::LOCALHOST)) {
            assert!(reply.expect("no reply from ::1") < Duration::from_secs(1));
        }
    }

    #[test]
    fn icmp_unroutable_times_out() {
        let start = Instant::now();
        let r = icmp_echo("192.0.2.1".parse().unwrap(), Duration::from_millis(300));
        assert!(!matches!(r, Ok(Some(_))), "unexpected reply: {r:?}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
