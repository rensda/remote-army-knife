//! Throwaway: minimal RFB 3.8 client (security None only; Raw + CopyRect encodings).

use anyhow::{anyhow, bail, Context};
use tauri::ipc::{Channel, InvokeResponseBody};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::frames::{rect_packet, Stats};
use crate::rdp::InputEvent;

async fn u8_(r: &mut OwnedReadHalf) -> anyhow::Result<u8> {
    Ok(r.read_u8().await?)
}
async fn u16_(r: &mut OwnedReadHalf) -> anyhow::Result<u16> {
    Ok(r.read_u16().await?)
}
async fn u32_(r: &mut OwnedReadHalf) -> anyhow::Result<u32> {
    Ok(r.read_u32().await?)
}
async fn skip(r: &mut OwnedReadHalf, n: usize) -> anyhow::Result<()> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(())
}

fn update_request(incremental: bool, w: u16, h: u16) -> Vec<u8> {
    let mut m = vec![3u8, u8::from(incremental)];
    for v in [0u16, 0, w, h] {
        m.extend_from_slice(&v.to_be_bytes());
    }
    m
}

fn keysym_for_char(c: char) -> u32 {
    let cp = c as u32;
    if (0x20..=0x7e).contains(&cp) || (0xa0..=0xff).contains(&cp) {
        cp
    } else {
        0x0100_0000 | cp
    }
}

pub async fn run(
    host: String,
    port: u16,
    frames: Channel<InvokeResponseBody>,
    status: Channel<String>,
    mut input: mpsc::UnboundedReceiver<InputEvent>,
) -> anyhow::Result<()> {
    let tcp = TcpStream::connect((host.as_str(), port)).await.context("TCP connect")?;
    let _ = tcp.set_nodelay(true);
    let (mut r, mut w) = tcp.into_split();

    // version
    let mut ver = [0u8; 12];
    r.read_exact(&mut ver).await?;
    w.write_all(b"RFB 003.008\n").await?;
    // security
    let n = u8_(&mut r).await?;
    if n == 0 {
        let len = u32_(&mut r).await? as usize;
        let mut reason = vec![0u8; len];
        r.read_exact(&mut reason).await?;
        bail!("server refused: {}", String::from_utf8_lossy(&reason));
    }
    let mut types = vec![0u8; n as usize];
    r.read_exact(&mut types).await?;
    if !types.contains(&1) {
        bail!("server needs authentication {types:?}; the spike only does 'None'");
    }
    w.write_all(&[1]).await?;
    if u32_(&mut r).await? != 0 {
        bail!("security handshake failed");
    }
    // init
    w.write_all(&[1]).await?; // shared
    let fb_w = u16_(&mut r).await?;
    let fb_h = u16_(&mut r).await?;
    skip(&mut r, 16).await?; // server pixel format
    let name_len = u32_(&mut r).await? as usize;
    let mut name = vec![0u8; name_len];
    r.read_exact(&mut name).await?;
    let _ = status.send(format!("vnc: connected to '{}' {}x{}", String::from_utf8_lossy(&name), fb_w, fb_h));

    // 32 bpp, true colour, R at bit 0, G at 8, B at 16 (little endian) => bytes R,G,B,X
    let mut pf = vec![0u8, 0, 0, 0, 32, 24, 0, 1];
    pf.extend_from_slice(&255u16.to_be_bytes());
    pf.extend_from_slice(&255u16.to_be_bytes());
    pf.extend_from_slice(&255u16.to_be_bytes());
    pf.extend_from_slice(&[0, 8, 16, 0, 0, 0]);
    w.write_all(&pf).await?;
    // encodings: CopyRect (1), Raw (0)
    let mut enc = vec![2u8, 0];
    enc.extend_from_slice(&2u16.to_be_bytes());
    enc.extend_from_slice(&1i32.to_be_bytes());
    enc.extend_from_slice(&0i32.to_be_bytes());
    w.write_all(&enc).await?;
    w.write_all(&update_request(false, fb_w, fb_h)).await?;

    // writer task: input + update requests
    let (wtx, mut wrx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(m) = wrx.recv().await {
            if w.write_all(&m).await.is_err() {
                return;
            }
        }
    });
    let wtx_input = wtx.clone();
    let input_task = tokio::spawn(async move {
        let mut buttons = 0u8;
        let (mut px, mut py) = (0u16, 0u16);
        while let Some(ev) = input.recv().await {
            let mut msgs: Vec<Vec<u8>> = Vec::new();
            let pointer = |mask: u8, x: u16, y: u16| {
                let mut m = vec![5u8, mask];
                m.extend_from_slice(&x.to_be_bytes());
                m.extend_from_slice(&y.to_be_bytes());
                m
            };
            let key = |down: bool, keysym: u32| {
                let mut m = vec![4u8, u8::from(down), 0, 0];
                m.extend_from_slice(&keysym.to_be_bytes());
                m
            };
            match ev {
                InputEvent::Move { x, y } => {
                    px = x;
                    py = y;
                    msgs.push(pointer(buttons, x, y));
                }
                InputEvent::Button { button, down } => {
                    let bit = match button { 0 => 1, 1 => 2, _ => 4 };
                    if down { buttons |= bit } else { buttons &= !bit }
                    msgs.push(pointer(buttons, px, py));
                }
                InputEvent::Wheel { delta } => {
                    let bit = if delta > 0 { 8 } else { 16 };
                    msgs.push(pointer(buttons | bit, px, py));
                    msgs.push(pointer(buttons, px, py));
                }
                InputEvent::Key { keysym, down, .. } => {
                    if keysym != 0 {
                        msgs.push(key(down, keysym));
                    }
                }
                InputEvent::Unicode { ch, down } => msgs.push(key(down, keysym_for_char(ch))),
            }
            for m in msgs {
                if wtx_input.send(m).is_err() {
                    return;
                }
            }
        }
    });

    let mut fb = vec![0u8; usize::from(fb_w) * usize::from(fb_h) * 4];
    let mut stats = Stats::new(status.clone(), "vnc");
    let result: anyhow::Result<()> = async {
        loop {
            match u8_(&mut r).await? {
                0 => {
                    skip(&mut r, 1).await?;
                    let rects = u16_(&mut r).await?;
                    for _ in 0..rects {
                        let x = u16_(&mut r).await?;
                        let y = u16_(&mut r).await?;
                        let rw = u16_(&mut r).await?;
                        let rh = u16_(&mut r).await?;
                        let encoding = r.read_i32().await?;
                        if x as usize + rw as usize > fb_w as usize || y as usize + rh as usize > fb_h as usize {
                            bail!("rectangle outside the framebuffer");
                        }
                        match encoding {
                            0 => {
                                let row = usize::from(rw) * 4;
                                let mut buf = vec![0u8; row];
                                for line in 0..usize::from(rh) {
                                    r.read_exact(&mut buf).await?;
                                    let start = ((usize::from(y) + line) * usize::from(fb_w) + usize::from(x)) * 4;
                                    for (i, px) in buf.chunks_exact(4).enumerate() {
                                        let o = start + i * 4;
                                        fb[o..o + 3].copy_from_slice(&px[..3]);
                                        fb[o + 3] = 255;
                                    }
                                }
                            }
                            1 => {
                                let sx = u16_(&mut r).await?;
                                let sy = u16_(&mut r).await?;
                                let copy = rect_packet(&fb, fb_w, sx, sy, rw, rh);
                                let row = usize::from(rw) * 4;
                                for line in 0..usize::from(rh) {
                                    let dst = ((usize::from(y) + line) * usize::from(fb_w) + usize::from(x)) * 4;
                                    fb[dst..dst + row].copy_from_slice(&copy[8 + line * row..8 + (line + 1) * row]);
                                }
                            }
                            other => bail!("unexpected encoding {other}"),
                        }
                        let pkt = rect_packet(&fb, fb_w, x, y, rw, rh);
                        stats.frame(pkt.len());
                        let _ = frames.send(InvokeResponseBody::Raw(pkt));
                    }
                    if wtx.send(update_request(true, fb_w, fb_h)).is_err() {
                        return Ok(());
                    }
                }
                1 => {
                    skip(&mut r, 3).await?;
                    let n = u16_(&mut r).await?;
                    skip(&mut r, usize::from(n) * 6).await?;
                }
                2 => {}
                3 => {
                    skip(&mut r, 3).await?;
                    let len = u32_(&mut r).await? as usize;
                    if len > 1 << 20 {
                        bail!("clipboard text too long");
                    }
                    skip(&mut r, len).await?;
                }
                other => return Err(anyhow!("unknown server message {other}")),
            }
        }
    }
    .await;
    input_task.abort();
    result
}
