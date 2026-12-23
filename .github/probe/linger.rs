// How a system ends a TCP connection whose peer reads nothing, by the order of the calls.
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread::sleep;
use std::time::Duration;

#[cfg(windows)]
mod sys {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, name: i32, val: *const u8, len: i32) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSAPoll(fds: *mut Pfd, n: u32, timeout: i32) -> i32;
    }
    #[repr(C)]
    struct Pfd(usize, i16, i16);
    pub fn opt<T: AsRawSocket>(s: &T, name: i32, val: &[u8]) -> i32 {
        unsafe { if setsockopt(s.as_raw_socket() as usize, 0xffff, name, val.as_ptr(), val.len() as i32) == 0 { 0 } else { WSAGetLastError() } }
    }
    pub fn poll<T: AsRawSocket>(s: &T) -> i16 {
        let mut p = Pfd(s.as_raw_socket() as usize, 0x0300, 0);
        unsafe { WSAPoll(&mut p, 1, 0) };
        p.2
    }
    pub const LINGER: &[u8] = &[1, 0, 0, 0];
    pub const SO_LINGER: i32 = 0x80;
    pub const SO_RCVBUF: i32 = 0x1002;
}
#[cfg(unix)]
mod sys {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn setsockopt(s: i32, level: i32, name: i32, val: *const u8, len: u32) -> i32;
        #[link_name = "poll"]
        fn c_poll(fds: *mut Pfd, n: usize, timeout: i32) -> i32;
    }
    #[repr(C)]
    struct Pfd(i32, i16, i16);
    const SOL: i32 = if cfg!(target_os = "macos") { 0xffff } else { 1 };
    pub fn opt<T: AsRawFd>(s: &T, name: i32, val: &[u8]) -> i32 {
        unsafe { if setsockopt(s.as_raw_fd(), SOL, name, val.as_ptr(), val.len() as u32) == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap() } }
    }
    pub fn poll<T: AsRawFd>(s: &T) -> i16 {
        let mut p = Pfd(s.as_raw_fd(), 1, 0);
        unsafe { c_poll(&mut p, 1, 0) };
        p.2
    }
    pub const LINGER: &[u8] = &[1, 0, 0, 0, 0, 0, 0, 0];
    pub const SO_LINGER: i32 = if cfg!(target_os = "macos") { 0x80 } else { 13 };
    pub const SO_RCVBUF: i32 = if cfg!(target_os = "macos") { 0x1002 } else { 8 };
}

fn main() {
    for order in ["linger close", "shutdown linger close", "shutdown both linger close", "shutdown close", "close", "linger1 close", "shutdown linger1 close"] {
        for fill in [100 * 1024usize, usize::MAX] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            sys::opt(&l, sys::SO_RCVBUF, &8192i32.to_ne_bytes());
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut s, _) = l.accept().unwrap();
            c.set_nonblocking(true).unwrap();
            let (mut sent, chunk) = (0usize, vec![7u8; 65536]);
            let mut full = 0;
            while sent < fill && full < 20 {
                match c.write(&chunk[..chunk.len().min(fill - sent)]) {
                    Ok(n) => (sent, full) = (sent + n, 0),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => { full += 1; sleep(Duration::from_millis(10)) }
                    Err(e) => panic!("{e}"),
                }
            }
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut results = String::new();
            for step in order.split(' ') {
                match step {
                    "linger" => results += &format!("linger={} ", sys::opt(&c, sys::SO_LINGER, sys::LINGER)),
                    "shutdown" => { results += &format!("shutdown={:?} ", c.shutdown(Shutdown::Write).map_err(|e| e.raw_os_error())); sleep(Duration::from_millis(200)) }
                    "both" => results += &format!("both={:?} ", c.shutdown(Shutdown::Both).map_err(|e| e.raw_os_error())),
                    "linger1" => {
                        c.set_nonblocking(false).unwrap();
                        let one = if cfg!(target_os = "macos") { 0x1080 } else { sys::SO_LINGER };
                        let wish: Vec<u8> = if cfg!(windows) { vec![1, 0, 1, 0] } else { [1i32, 1].iter().flat_map(|n| n.to_ne_bytes()).collect() };
                        results += &format!("linger1={} ", sys::opt(&c, one, &wish));
                    }
                    _ => {}
                }
            }
            let start = std::time::Instant::now();
            drop(c);
            results += &format!("closed in {:?} ", start.elapsed());
            sleep(Duration::from_millis(500));
            let poll = sys::poll(&s);
            let (mut got, mut buf) = (0, vec![0; 65536]);
            let end = loop {
                match s.read(&mut buf) {
                    Ok(0) => break "end".to_string(),
                    Ok(n) => got += n,
                    Err(e) => break format!("{:?} {:?}", e.kind(), e.raw_os_error()),
                }
            };
            println!("{order:<27} sent {sent:>8} | {results}| 500 ms later poll {poll:#x} | then read {got:>8}, {end}");
        }
    }
}
