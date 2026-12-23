// What Windows tells about bytes a server has not taken yet, and how such a connection ends.
#[cfg(windows)]
fn main() {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::windows::io::AsRawSocket;
    use std::thread::{sleep, spawn};
    use std::time::{Duration, Instant};

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, name: i32, val: *const u8, len: i32) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSAIoctl(s: usize, code: u32, i: *const u32, il: u32, o: *mut Info, ol: u32, ret: *mut u32, ov: *mut u8, cb: *mut u8) -> i32;
    }
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Info { state: i32, mss: u32, time: u64, ts: u8, rtt: u32, min_rtt: u32, in_flight: u32, cwnd: u32, snd_wnd: u32, rcv_wnd: u32, rcv_buf: u32, out: u64, inn: u64, reordered: u32, retrans: u32, fast: u32, dup: u32, timeouts: u32, syn: u8 }
    let info = |s: &TcpStream| {
        let (mut i, mut n, v) = (Info::default(), 0u32, 0u32);
        let r = unsafe { WSAIoctl(s.as_raw_socket() as usize, 3623878695, &v, 4, &mut i, std::mem::size_of::<Info>() as u32, &mut n, std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(r, 0, "{}", unsafe { WSAGetLastError() });
        i
    };
    let show = |what: &str, s: &TcpStream, sent: usize| {
        let i = info(s);
        println!("   {what}: written {sent} out {} in_flight {} retrans {} snd_wnd {} mss {} state {}", i.out, i.in_flight, i.retrans, i.snd_wnd, i.mss, i.state);
    };
    let ms = Duration::from_millis;
    // (name, bytes to write (MAX: until full), small window, server reads after ms (None: never), echoes, half-closes)
    let cases: [(&str, usize, bool, Option<u64>, bool, bool); 9] = [
        ("few bytes, never read", 100, false, None, false, false),
        ("100 KB, small window, never read", 100 * 1024, true, None, false, false),
        ("full, small window, never read", usize::MAX, true, None, false, false),
        ("full, normal window, never read", usize::MAX, false, None, false, false),
        ("full, half-closed, never read", usize::MAX, true, None, false, true),
        ("256 KB, small window, read after 300", 256 * 1024, true, Some(300), false, false),
        ("1 MB, normal window, read at once", 1 << 20, false, Some(0), false, false),
        ("1 MB, small window, read after 500, echo", 1 << 20, true, Some(500), true, false),
        ("few bytes, read at once", 100, false, Some(0), false, false),
    ];
    for (name, fill, small, reads, echo, half) in cases {
        println!("{name}");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        if small { unsafe { setsockopt(l.as_raw_socket() as usize, 0xffff, 0x1002, 8192i32.to_ne_bytes().as_ptr(), 4) }; }
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        c.set_nodelay(true).unwrap();
        let (mut s, _) = l.accept().unwrap();
        if half { s.shutdown(Shutdown::Write).unwrap(); }
        c.set_nonblocking(true).unwrap();
        let (mut sent, mut full, chunk) = (0usize, 0, vec![7u8; 65536]);
        let server = spawn(move || {
            sleep(ms(reads.unwrap_or(3000)));
            s.set_read_timeout(Some(ms(3000))).unwrap();
            let (mut got, mut buf) = (0usize, vec![0u8; 65536]);
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break format!("server got {got}, then the end"),
                    Ok(n) => { got += n; if echo { let _ = s.write_all(&buf[..n]); } }
                    Err(e) => break format!("server got {got}, then {:?}", e.kind()),
                }
            }
        });
        let mut buf = vec![0u8; 65536];
        while sent < fill && full < 20 {
            match c.write(&chunk[..chunk.len().min(fill - sent)]) {
                Ok(n) => (sent, full) = (sent + n, 0),
                Err(e) if e.kind() == ErrorKind::WouldBlock => { full += 1; sleep(ms(5)); if echo { let _ = c.read(&mut buf); } }
                Err(e) => panic!("{e}"),
            }
        }
        show("written", &c, sent);
        let start = Instant::now();
        let mut fin = None;
        let (mut ended, mut read) = (false, 0);
        while start.elapsed() < ms(1000) && !(ended && fin.is_some()) {
            let i = info(&c);
            if fin.is_none() && i.in_flight == 0 && i.out >= sent as u64 {
                show(&format!("taken after {} ms", start.elapsed().as_millis()), &c, sent);
                c.shutdown(Shutdown::Write).unwrap();
                fin = Some(start.elapsed());
            }
            match c.read(&mut buf) { Ok(0) => ended = true, Ok(n) => read += n, _ => {} }
            sleep(ms(5));
        }
        show(&format!("over after {} ms, server ended {ended}, read {read}", start.elapsed().as_millis()), &c, sent);
        unsafe { setsockopt(c.as_raw_socket() as usize, 0xffff, 0x80, [1u8, 0, 0, 0].as_ptr(), 4) };
        drop(c);
        println!("   {}", server.join().unwrap());
    }
}
#[cfg(not(windows))]
fn main() {}
