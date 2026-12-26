//! The few shell commands the SCP backend sends, served from the in-memory [`Vfs`]:
//! `cd -- P && pwd -P`, `ls -lan|-land|-landL -- P`, `readlink -f -- P`, `id -g`, `mkdir`, `mv`, `rm -f`,
//! `rm -rf`, `rmdir`, `scp -f P` (source) and `scp -t DIR` (sink), and two short scripts for `sh -c`.
#![allow(dead_code)]

use std::collections::VecDeque;

use russh::server::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};

use super::sftp_server::SharedVfs;
use super::vfs::{Meta, VErr, VKind};
use remote_manager_lib::files::scp::{LOOK_AND_MV, MV_LACKS_T};

/// A file with this name is sent with the malicious header `C0644 <n> ../evil`.
pub const EVIL_RECORD: &str = "evil-record";

/// Split a command line like a POSIX shell would (single quotes, backslash escapes).
pub fn words(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quoted = false;
    let mut chars = cmd.chars();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '\'' {
                quoted = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => {
                quoted = true;
                has = true;
            }
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    has = true;
                }
            }
            ' ' => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has {
        out.push(cur);
    }
    out
}

fn perm_string(mode: u32) -> String {
    let t = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::from(t);
    for (shift, special, name) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(match (mode & special != 0, bits & 1 != 0) {
            (true, true) => name,
            (true, false) => name.to_ascii_uppercase(),
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    s
}

fn ls_line(name: &str, m: &Meta, target: Option<String>) -> String {
    let arrow = target.map(|t| format!(" -> {t}")).unwrap_or_default();
    format!("{} 1 {} {} {} Nov 14 22:13 {name}{arrow}\n", perm_string(m.mode), m.uid, m.gid, m.size)
}

fn message(cmd: &str, path: &str, e: VErr) -> String {
    let what = match e {
        VErr::NotFound => "No such file or directory",
        VErr::Denied => "Permission denied",
        VErr::Exists => "File exists",
        VErr::NotDir => "Not a directory",
        VErr::IsDir => "Is a directory",
        VErr::NotEmpty => "Directory not empty",
        VErr::TooLong => "File name too long",
    };
    format!("{cmd}: cannot access '{path}': {what}\n")
}

struct In {
    read: ChannelReadHalf,
    buf: VecDeque<u8>,
}

impl In {
    async fn byte(&mut self) -> Option<u8> {
        while self.buf.is_empty() {
            match self.read.wait().await? {
                ChannelMsg::Data { data } => self.buf.extend(&data[..]),
                ChannelMsg::Eof | ChannelMsg::Close => return None,
                _ => {}
            }
        }
        self.buf.pop_front()
    }
    async fn line(&mut self) -> Option<String> {
        let mut v = Vec::new();
        loop {
            match self.byte().await? {
                b'\n' => return Some(String::from_utf8_lossy(&v).into_owned()),
                b => v.push(b),
            }
        }
    }
    async fn exact(&mut self, n: usize) -> Option<Vec<u8>> {
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            v.push(self.byte().await?);
        }
        Some(v)
    }
}

type Out = ChannelWriteHalf<Msg>;

async fn finish(out: &Out, status: u32) {
    let _ = out.exit_status(status).await;
    let _ = out.eof().await;
    let _ = out.close().await;
}

async fn fail(out: &Out, text: String, status: u32) {
    let _ = out.extended_data(1, text.as_bytes()).await;
    finish(out, status).await;
}

pub async fn run(cmd: String, ch: Channel<Msg>, vfs: SharedVfs) {
    let (read, out) = ch.split();
    let mut input = In { read, buf: VecDeque::new() };
    let noise = {
        let mut v = vfs.lock().unwrap();
        v.shell_noise.first().cloned().inspect(|_| v.shell_noise.rotate_left(1))
    };
    if let Some(line) = noise {
        let _ = out.extended_data(1, format!("{line}\n").as_bytes()).await;
    }
    let mut w = words(&cmd);
    if w.first().map(String::as_str) == Some("LC_ALL=C") {
        w.remove(0);
    }
    let w: Vec<&str> = w.iter().map(String::as_str).collect();
    match w.as_slice() {
        ["cd", "--", p, "&&", "pwd", "-P"] => {
            let r = {
                let v = vfs.lock().unwrap();
                v.realpath(p).and_then(|r| if v.stat(&r)?.kind == VKind::Dir { Ok(r) } else { Err(VErr::NotDir) })
            };
            match r {
                Ok(r) => {
                    let _ = out.data(format!("{r}\n").as_bytes()).await;
                    finish(&out, 0).await;
                }
                Err(e) => fail(&out, message("cd", p, e), 1).await,
            }
        }
        ["readlink", "-f", "--", _] if vfs.lock().unwrap().hides_targets => {
            fail(&out, "readlink: illegal option -- f\nusage: readlink [-n] [file ...]\n".into(), 1).await
        }
        ["readlink", "-f", "--", p] => {
            let r = vfs.lock().unwrap().realpath(p);
            match r {
                Ok(r) => {
                    let _ = out.data(format!("{r}\n").as_bytes()).await;
                    finish(&out, 0).await;
                }
                Err(e) => fail(&out, message("readlink", p, e), 1).await,
            }
        }
        ["ls", "-lan", "--", p] if vfs.lock().unwrap().endless_listing => {
            let m = vfs.lock().unwrap().stat(p).expect("listed folder exists");
            let chunk: String = (0..1000).map(|i| ls_line(&format!("f{i}"), &m, None)).collect();
            // Reads as well: the notes that RAK takes more data fill the queue of the channel, and then
            // the session would wait for room for the news that RAK has closed it.
            tokio::select! {
                _ = async { while out.data(chunk.as_bytes()).await.is_ok() {} } => {}
                _ = async { while input.read.wait().await.is_some() {} } => {}
            }
            finish(&out, 0).await;
        }
        ["ls", flags, "--", p] => {
            let text = {
                let v = vfs.lock().unwrap();
                let one = |follow: bool| -> Result<String, VErr> {
                    let m = if follow { v.stat(p)? } else { v.lstat(p)? };
                    let target = if m.kind == VKind::Link { v.read_link(p).ok() } else { None };
                    let line = ls_line(p, &m, target);
                    Ok(if v.acl.iter().any(|a| a == p) { line.replacen(' ', "+ ", 1) } else { line })
                };
                match *flags {
                    "-lan" => v.stat(p).and_then(|m| {
                        if m.kind != VKind::Dir {
                            return one(true);
                        }
                        let mut s = String::from("total 8\n");
                        s.push_str(&ls_line(".", &m, None));
                        s.push_str(&ls_line("..", &m, None));
                        for (name, em) in v.list(p)? {
                            let full = format!("{}/{name}", p.trim_end_matches('/'));
                            let target = if em.kind == VKind::Link { v.read_link(&full).ok() } else { None };
                            s.push_str(&ls_line(&name, &em, target));
                        }
                        Ok(s)
                    }),
                    "-land" => one(false),
                    "-landL" => one(true),
                    _ => Err(VErr::NotFound),
                }
            };
            match text {
                Ok(t) => {
                    let _ = out.data(t.as_bytes()).await;
                    finish(&out, 0).await;
                }
                Err(e) => fail(&out, message("ls", p, e), 2).await,
            }
        }
        ["id", "-g"] => {
            let gid = vfs.lock().unwrap().login.1;
            let _ = out.data(format!("{gid}\n").as_bytes()).await;
            finish(&out, 0).await;
        }
        ["mkdir", "--", p] => {
            let r = vfs.lock().unwrap().mkdir(p);
            simple(&out, "mkdir", p, r).await
        }
        ["rmdir", "--", p] => {
            let r = vfs.lock().unwrap().rmdir(p);
            simple(&out, "rmdir", p, r).await
        }
        ["rm", "-f", "--", p] => {
            let r = vfs.lock().unwrap().remove(p);
            let r = if r == Err(VErr::NotFound) { Ok(()) } else { r };
            simple(&out, "rm", p, r).await
        }
        ["rm", "-rf", "--", p] => {
            let r = vfs.lock().unwrap().remove_all(p);
            simple(&out, "rm", p, r).await
        }
        ["mv", "-fT", "--", _, to] if vfs.lock().unwrap().plain_mv => {
            // What somebody else puts there now is there before the next command.
            let _ = vfs.lock().unwrap().plant_at(to);
            fail(&out, "mv: illegal option -- T\nusage: mv [-f] source target\n".into(), 1).await
        }
        ["sh", "-c", MV_LACKS_T] => {
            let lacks_t = vfs.lock().unwrap().plain_mv;
            finish(&out, u32::from(!lacks_t)).await
        }
        ["sh", "-c", LOOK_AND_MV, "sh", a, b] => {
            let r = {
                let mut v = vfs.lock().unwrap();
                let is_dir = matches!(v.stat(b), Ok(m) if m.kind == VKind::Dir);
                if is_dir {
                    Err(VErr::Exists)
                } else {
                    v.mv(a, b, false)
                }
            };
            simple(&out, "mv", a, r).await
        }
        ["mv", "-fT", "--", a, b] => {
            let r = vfs.lock().unwrap().mv(a, b, true);
            simple(&out, "mv", a, r).await
        }
        ["scp", "-f", p] => scp_source(&mut input, &out, &vfs, p).await,
        ["scp", "-t", d] => scp_sink(&mut input, &out, &vfs, d).await,
        _ => fail(&out, format!("sh: unknown command: {cmd}\n"), 127).await,
    }
}

async fn simple(out: &Out, cmd: &str, p: &str, r: Result<(), VErr>) {
    match r {
        Ok(()) => finish(out, 0).await,
        Err(e) => fail(out, message(cmd, p, e), 1).await,
    }
}

async fn scp_source(input: &mut In, out: &Out, vfs: &SharedVfs, p: &str) {
    if input.byte().await != Some(0) {
        return finish(out, 1).await;
    }
    let data = vfs.lock().unwrap().read(p);
    let data = match data {
        Ok(d) => d,
        Err(_) => {
            let _ = out.data(format!("\x01scp: {p}: No such file or directory\n").as_bytes()).await;
            return finish(out, 1).await;
        }
    };
    let base = p.rsplit('/').next().unwrap_or(p);
    let name = if base == EVIL_RECORD { "../evil" } else { base };
    let _ = out.data(format!("C0644 {} {name}\n", data.len()).as_bytes()).await;
    if input.byte().await != Some(0) {
        return finish(out, 1).await;
    }
    for chunk in data.chunks(32 * 1024) {
        if out.data(chunk).await.is_err() {
            return;
        }
    }
    let _ = out.data(&[0u8][..]).await;
    let _ = input.byte().await;
    finish(out, 0).await;
}

async fn scp_sink(input: &mut In, out: &Out, vfs: &SharedVfs, d: &str) {
    let is_dir = matches!(vfs.lock().unwrap().stat(d), Ok(m) if m.kind == VKind::Dir);
    if !is_dir {
        let _ = out.data(format!("\x01scp: {d}: No such file or directory\n").as_bytes()).await;
        return finish(out, 1).await;
    }
    let _ = out.data(&[0u8][..]).await;
    let Some(header) = input.line().await else { return finish(out, 1).await };
    let mut it = header.splitn(3, ' ');
    let mode = it.next().and_then(|m| m.strip_prefix('C')).and_then(|m| u32::from_str_radix(m, 8).ok());
    let (size, name) = (it.next().and_then(|s| s.parse::<usize>().ok()), it.next());
    let (Some(mode), Some(size), Some(name)) = (mode, size, name) else {
        let _ = out.data(&b"\x01scp: protocol error\n"[..]).await;
        return finish(out, 1).await;
    };
    let path = format!("{}/{name}", d.trim_end_matches('/'));
    let _ = out.data(&[0u8][..]).await;
    let Some(data) = input.exact(size).await else { return finish(out, 1).await };
    if input.byte().await != Some(0) {
        return finish(out, 1).await;
    }
    let r = {
        let mut v = vfs.lock().unwrap();
        v.create(&path, false, mode).and_then(|_| v.write_at(&path, 0, &data))
    };
    match r {
        Ok(()) => {
            let _ = out.data(&[0u8][..]).await;
            // wait for the client to finish
            while input.byte().await.is_some() {}
            finish(out, 0).await;
        }
        Err(e) => {
            let _ = out.data(format!("\x01scp: {path}: {e:?}\n").as_bytes()).await;
            finish(out, 1).await;
        }
    }
}
