//! In-process VNC server for the client tests. Speaks just enough RFB: version 3.3 or 3.8,
//! security None or VNC authentication, a single-colour framebuffer sent as Raw or ZRLE,
//! optional QEMU extended keys, DesktopSize and server clipboard. Records what the client
//! sends.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use des::cipher::{BlockCipherEncrypt, KeyInit};
use flate2::{Compress, Compression, FlushCompress};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
pub enum Security {
    None,
    Password(&'static str),
    /// Offer only this (unsupported) security type.
    Only(u8),
    /// Refuse with this reason.
    Refuse(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Enc {
    Raw,
    Zrle,
}

#[derive(Clone)]
pub struct Opts {
    pub v33: bool,
    pub security: Security,
    pub width: u16,
    pub height: u16,
    pub colour: [u8; 3],
    pub enc: Enc,
    /// Acknowledge QEMU extended keys when the client asks for them.
    pub qemu_keys: bool,
    /// After the first update, announce this new size.
    pub resize_to: Option<(u16, u16)>,
    /// Send this server clipboard text after the first update.
    pub cut_text: Option<Vec<u8>>,
    /// Send a clipboard message announcing more than the client accepts.
    pub oversized_cut: bool,
    /// Close the connection after the first update.
    pub close_after_first: bool,
    /// When the client closes its side, send this clipboard text before closing.
    pub cut_on_close: Option<Vec<u8>>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            v33: false,
            security: Security::None,
            width: 64,
            height: 48,
            colour: [10, 200, 30],
            enc: Enc::Raw,
            qemu_keys: false,
            resize_to: None,
            cut_text: None,
            oversized_cut: false,
            close_after_first: false,
            cut_on_close: None,
        }
    }
}

/// A client message as recorded by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    Update { incremental: bool, w: u16, h: u16 },
    Key { down: bool, keysym: u32 },
    QemuKey { down: bool, keysym: u32, scancode: u32 },
    Pointer { mask: u8, x: u16, y: u16 },
    Cut(Vec<u8>),
    Encodings(Vec<i32>),
    PixelFormat { bpp: u8 },
}

pub struct Server {
    pub port: u16,
    pub msgs: Arc<Mutex<Vec<Msg>>>,
    pub connections: Arc<AtomicUsize>,
}

impl Server {
    pub fn msgs(&self) -> Vec<Msg> {
        self.msgs.lock().unwrap().clone()
    }
    pub fn update_requests(&self) -> usize {
        self.msgs().iter().filter(|m| matches!(m, Msg::Update { .. })).count()
    }
    /// Wait (max. 2 s) until `f` holds for the recorded messages.
    pub async fn wait_for(&self, f: impl Fn(&[Msg]) -> bool) -> bool {
        for _ in 0..200 {
            if f(&self.msgs()) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }
}

pub async fn start(opts: Opts) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let msgs = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (m, c) = (msgs.clone(), connections.clone());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(s, opts.clone(), m.clone()));
        }
    });
    Server { port, msgs, connections }
}

fn vnc_key(pw: &str) -> [u8; 8] {
    let mut k = [0u8; 8];
    for (d, b) in k.iter_mut().zip(pw.bytes()) {
        *d = b.reverse_bits();
    }
    k
}

async fn serve(mut s: TcpStream, o: Opts, msgs: Arc<Mutex<Vec<Msg>>>) -> std::io::Result<()> {
    s.write_all(if o.v33 { b"RFB 003.003\n" } else { b"RFB 003.008\n" }).await?;
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver).await?;
    let password = match &o.security {
        Security::Refuse(reason) => {
            if o.v33 {
                s.write_all(&0u32.to_be_bytes()).await?;
            } else {
                s.write_all(&[0]).await?;
            }
            s.write_all(&(reason.len() as u32).to_be_bytes()).await?;
            s.write_all(reason.as_bytes()).await?;
            return Ok(());
        }
        Security::Only(t) => {
            s.write_all(&[1, *t]).await?;
            let mut chosen = [0u8; 1];
            let _ = s.read_exact(&mut chosen).await;
            return Ok(());
        }
        Security::None => None,
        Security::Password(p) => Some(*p),
    };
    let ty = if password.is_some() { 2u8 } else { 1 };
    if o.v33 {
        s.write_all(&u32::from(ty).to_be_bytes()).await?;
    } else {
        s.write_all(&[1, ty]).await?;
        let mut chosen = [0u8; 1];
        s.read_exact(&mut chosen).await?;
    }
    if let Some(pw) = password {
        let challenge: [u8; 16] = std::array::from_fn(|i| (i * 7) as u8);
        s.write_all(&challenge).await?;
        let mut answer = [0u8; 16];
        s.read_exact(&mut answer).await?;
        let des = des::Des::new_from_slice(&vnc_key(pw)).unwrap();
        let mut expected = challenge;
        let (a, b) = expected.split_at_mut(8);
        for blk in [a, b] {
            des.encrypt_block(blk.try_into().unwrap());
        }
        if answer != expected {
            s.write_all(&1u32.to_be_bytes()).await?;
            if !o.v33 {
                s.write_all(&6u32.to_be_bytes()).await?;
                s.write_all(b"failed").await?;
            }
            return Ok(());
        }
        s.write_all(&0u32.to_be_bytes()).await?;
    } else if !o.v33 {
        s.write_all(&0u32.to_be_bytes()).await?;
    }
    let mut shared = [0u8; 1];
    s.read_exact(&mut shared).await?;
    // ServerInit: size, pixel format (32/24 true colour, shifts 16/8/0), name
    let mut init = Vec::new();
    init.extend_from_slice(&o.width.to_be_bytes());
    init.extend_from_slice(&o.height.to_be_bytes());
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"test");
    s.write_all(&init).await?;

    let (mut w, mut h) = (o.width, o.height);
    let mut bpp = 4usize;
    let mut zlib = Compress::new(Compression::default(), true);
    let mut ext_keys_wanted = false;
    let mut updates_sent = 0usize;
    loop {
        let mut kind = [0u8; 1];
        if s.read_exact(&mut kind).await.is_err() {
            if let Some(t) = &o.cut_on_close {
                let mut m = vec![3, 0, 0, 0];
                m.extend_from_slice(&(t.len() as u32).to_be_bytes());
                m.extend_from_slice(t);
                let _ = s.write_all(&m).await;
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            return Ok(());
        }
        match kind[0] {
            0 => {
                let mut b = [0u8; 19];
                s.read_exact(&mut b).await?;
                bpp = usize::from(b[3] / 8);
                msgs.lock().unwrap().push(Msg::PixelFormat { bpp: b[3] });
            }
            2 => {
                let mut b = [0u8; 3];
                s.read_exact(&mut b).await?;
                let n = u16::from_be_bytes([b[1], b[2]]);
                let mut encs = Vec::new();
                for _ in 0..n {
                    let mut e = [0u8; 4];
                    s.read_exact(&mut e).await?;
                    encs.push(i32::from_be_bytes(e));
                }
                ext_keys_wanted = encs.contains(&-258);
                msgs.lock().unwrap().push(Msg::Encodings(encs));
            }
            3 => {
                let mut b = [0u8; 9];
                s.read_exact(&mut b).await?;
                let incremental = b[0] == 1;
                let (rw, rh) = (u16::from_be_bytes([b[5], b[6]]), u16::from_be_bytes([b[7], b[8]]));
                msgs.lock().unwrap().push(Msg::Update { incremental, w: rw, h: rh });
                let mut out = Vec::new();
                let mut rects: Vec<Vec<u8>> = Vec::new();
                let rect = |x: u16, y: u16, rw: u16, rh: u16, enc: i32| {
                    let mut r = Vec::new();
                    for v in [x, y, rw, rh] {
                        r.extend_from_slice(&v.to_be_bytes());
                    }
                    r.extend_from_slice(&enc.to_be_bytes());
                    r
                };
                if updates_sent == 0 && ext_keys_wanted && o.qemu_keys {
                    rects.push(rect(0, 0, 0, 0, -258));
                }
                if updates_sent == 1 {
                    if let Some((nw, nh)) = o.resize_to {
                        w = nw;
                        h = nh;
                        rects.push(rect(0, 0, nw, nh, -223));
                    }
                }
                let (pw, ph) = if incremental { (1, 1) } else { (w, h) };
                let pixel: Vec<u8> = if bpp == 4 {
                    vec![o.colour[0], o.colour[1], o.colour[2], 0]
                } else {
                    vec![0; bpp]
                };
                match o.enc {
                    Enc::Raw => {
                        let mut r = rect(0, 0, pw, ph, 0);
                        r.extend(pixel.repeat(usize::from(pw) * usize::from(ph)));
                        rects.push(r);
                    }
                    Enc::Zrle => {
                        let mut r = rect(0, 0, pw, ph, 16);
                        let mut raw = Vec::new();
                        let tiles = usize::from(pw).div_ceil(64) * usize::from(ph).div_ceil(64);
                        for _ in 0..tiles {
                            raw.push(1);
                            raw.extend_from_slice(&[o.colour[0], o.colour[1], o.colour[2]]);
                        }
                        let mut z = Vec::with_capacity(raw.len() + 64);
                        zlib.compress_vec(&raw, &mut z, FlushCompress::Sync).unwrap();
                        r.extend_from_slice(&(z.len() as u32).to_be_bytes());
                        r.extend_from_slice(&z);
                        rects.push(r);
                    }
                }
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
                for r in rects {
                    out.extend(r);
                }
                s.write_all(&out).await?;
                updates_sent += 1;
                if updates_sent == 1 {
                    if o.oversized_cut {
                        let mut m = vec![3, 0, 0, 0];
                        let len = (5u32 << 20) as usize;
                        m.extend_from_slice(&(len as u32).to_be_bytes());
                        s.write_all(&m).await?;
                        s.write_all(&vec![b'x'; len]).await?;
                    }
                    if let Some(t) = &o.cut_text {
                        let mut m = vec![3, 0, 0, 0];
                        m.extend_from_slice(&(t.len() as u32).to_be_bytes());
                        m.extend_from_slice(t);
                        s.write_all(&m).await?;
                    }
                    if o.close_after_first {
                        return Ok(());
                    }
                }
            }
            4 => {
                let mut b = [0u8; 7];
                s.read_exact(&mut b).await?;
                msgs.lock().unwrap().push(Msg::Key { down: b[0] == 1, keysym: u32::from_be_bytes([b[3], b[4], b[5], b[6]]) });
            }
            5 => {
                let mut b = [0u8; 5];
                s.read_exact(&mut b).await?;
                msgs.lock().unwrap().push(Msg::Pointer {
                    mask: b[0],
                    x: u16::from_be_bytes([b[1], b[2]]),
                    y: u16::from_be_bytes([b[3], b[4]]),
                });
            }
            6 => {
                let mut b = [0u8; 7];
                s.read_exact(&mut b).await?;
                let len = u32::from_be_bytes([b[3], b[4], b[5], b[6]]) as usize;
                let mut t = vec![0u8; len];
                s.read_exact(&mut t).await?;
                msgs.lock().unwrap().push(Msg::Cut(t));
            }
            255 => {
                let mut b = [0u8; 11];
                s.read_exact(&mut b).await?;
                msgs.lock().unwrap().push(Msg::QemuKey {
                    down: u16::from_be_bytes([b[1], b[2]]) == 1,
                    keysym: u32::from_be_bytes([b[3], b[4], b[5], b[6]]),
                    scancode: u32::from_be_bytes([b[7], b[8], b[9], b[10]]),
                });
            }
            _ => return Ok(()),
        }
    }
}
