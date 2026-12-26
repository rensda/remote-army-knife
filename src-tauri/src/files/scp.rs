//! SCP fallback for servers without the SFTP subsystem: every operation is a shell
//! command on its own `exec` channel; transfers use the classic `scp -t/-f` protocol.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use async_trait::async_trait;
use russh::client::{Handle, Msg};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

use super::fs::{Access, Entry, EntryKind, FsError, FsMode, Reader, RemoteFile, RemoteFs, Writer, MAX_LIST_BYTES, MAX_LIST_ENTRIES};
use super::{ls, path};
use crate::ssh::client::{ClientHandler, Established};
use crate::ssh::link::Released;

/// Buffer between the caller and the channel task.
const PIPE: usize = 256 * 1024;
const MAX_LINE: usize = 4096;

/// For `sh -c`: succeeds if `mv` does not know the option `-T`. Both commands in it fail; an
/// unknown option makes the one difference. The error of a real `mv` would not do: it has names in
/// it that others chose. `sh` compares, and the exit status is the answer, so that nothing counts
/// that the login shell prints.
pub const MV_LACKS_T: &str = r#"[ "$(mv -T 2>&1)" != "$(mv 2>&1)" ]"#;

/// For `sh -c`: `mv` without `-T`, but not into a folder that is there by now, or a link to one.
pub const LOOK_AND_MV: &str = r#"[ ! -d "$2" ] || { echo "File exists" >&2; exit 1; }; mv -f -- "$1" "$2""#;

fn protocol_error() -> FsError {
    FsError::Io("scp.protocol".into())
}

fn ssh_err(e: russh::Error) -> FsError {
    FsError::Io(e.to_string())
}

fn io_err(e: FsError) -> io::Error {
    io::Error::other(e.code())
}

/// POSIX shell quoting: `'…'`, with `'` written as `'\''`. Backslashes are refused:
/// some login shells (fish) treat `\'` inside single quotes as an escape, which would
/// let a crafted file name end the quote and run commands. csh and tcsh replace `!` even inside
/// single quotes, so it stands outside, as `'\!'`.
pub fn quote(arg: &str) -> Result<String, FsError> {
    if arg.contains(['\n', '\r', '\0', '\\']) {
        return Err(FsError::Unsupported);
    }
    Ok(format!("'{}'", arg.replace('\'', "'\\''").replace('!', "'\\!'")))
}

/// Error text of a failed command (stderr or an scp error line) → error code.
pub(crate) fn map_failure(text: &str) -> FsError {
    if text.contains("No such file") {
        FsError::NotFound
    } else if text.contains("Permission denied") {
        FsError::PermissionDenied
    } else if text.contains("File exists") {
        FsError::Exists
    } else {
        FsError::Io(text.trim().chars().take(200).collect())
    }
}

/// `C<mode> <size> <name>` from `scp -f`. The name must be a single, harmless path
/// component; directories (`D`) and times (`T`) are never requested and are rejected.
pub(crate) fn parse_c_header(line: &str) -> Result<(u64, String), FsError> {
    let rest = line.strip_prefix('C').ok_or_else(protocol_error)?;
    let mut it = rest.splitn(3, ' ');
    let mode = it.next().ok_or_else(protocol_error)?;
    if mode.len() != 4 || !mode.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(protocol_error());
    }
    let size: u64 = it.next().and_then(|s| s.parse().ok()).ok_or_else(protocol_error)?;
    let name = it.next().ok_or_else(protocol_error)?;
    if !path::valid_remote_name(name) || name.contains('\\') {
        return Err(protocol_error());
    }
    Ok((size, name.to_string()))
}

/// Reading side of an exec channel with a byte buffer.
struct ChanIn {
    read: ChannelReadHalf,
    buf: VecDeque<u8>,
    stderr: Vec<u8>,
    status: Option<u32>,
}

impl ChanIn {
    /// Wait for more stdout; `false` once the channel has ended.
    async fn fill(&mut self) -> bool {
        loop {
            match self.read.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    self.buf.extend(&data[..]);
                    return true;
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if self.stderr.len() < MAX_LINE {
                        self.stderr.extend_from_slice(&data);
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => self.status = Some(exit_status),
                Some(_) => {}
                None => return false,
            }
        }
    }

    async fn byte(&mut self) -> Option<u8> {
        if self.buf.is_empty() && !self.fill().await {
            return None;
        }
        self.buf.pop_front()
    }

    async fn line(&mut self) -> Result<String, FsError> {
        let mut out = Vec::new();
        loop {
            match self.byte().await {
                Some(b'\n') => return Ok(String::from_utf8_lossy(&out).into_owned()),
                Some(b) if out.len() < MAX_LINE => out.push(b),
                _ => return Err(protocol_error()),
            }
        }
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    /// One scp acknowledgement: `\0` = ok, `\x01`/`\x02` + message = error.
    async fn ack(&mut self) -> Result<(), FsError> {
        match self.byte().await {
            Some(0) => Ok(()),
            Some(1) | Some(2) => Err(map_failure(&self.line().await.unwrap_or_default())),
            Some(_) => Err(protocol_error()),
            None => Err(map_failure(&self.stderr_text())),
        }
    }
}

/// Writing side of an exec channel.
struct ChanOut {
    write: ChannelWriteHalf<Msg>,
    released: Released,
}

impl ChanOut {
    /// Waits for the server's permission to send, but not longer than the connection lasts.
    async fn data(&self, bytes: &[u8]) -> Result<(), FsError> {
        let mut released = self.released.clone();
        tokio::select! {
            sent = self.write.data(bytes) => sent.map_err(ssh_err),
            _ = released.over() => Err(ssh_err(russh::Error::Disconnect)),
        }
    }
}

pub struct ScpFs {
    handle: Arc<Handle<ClientHandler>>,
    released: Released,
}

impl ScpFs {
    pub fn new(est: &Established) -> ScpFs {
        ScpFs { handle: est.handle.clone(), released: est.hold.released() }
    }

    async fn open(&self, cmd: &str) -> Result<(ChanIn, ChanOut), FsError> {
        let ch = self.handle.channel_open_session().await.map_err(ssh_err)?;
        ch.exec(true, cmd).await.map_err(ssh_err)?;
        let (read, write) = ch.split();
        let out = ChanOut { write, released: self.released.clone() };
        Ok((ChanIn { read, buf: VecDeque::new(), stderr: Vec::new(), status: None }, out))
    }

    /// Run a command to completion; stdout on exit status 0, else the mapped error. More
    /// than [`MAX_LIST_BYTES`] of output ends the command with [`FsError::TooMany`].
    async fn run(&self, cmd: &str) -> Result<Vec<u8>, FsError> {
        let (mut input, out) = self.open(cmd).await?;
        while input.fill().await {
            if input.buf.len() > MAX_LIST_BYTES {
                let _ = out.write.close().await;
                return Err(FsError::TooMany);
            }
        }
        match input.status {
            Some(0) => Ok(input.buf.into()),
            _ => Err(map_failure(&input.stderr_text())),
        }
    }

    /// Run a command that prints an absolute path.
    async fn absolute(&self, cmd: &str) -> Result<String, FsError> {
        let out = self.run(cmd).await?;
        let s = String::from_utf8_lossy(&out).trim_end_matches(['\n', '\r']).to_string();
        if s.starts_with('/') {
            Ok(s)
        } else {
            Err(protocol_error())
        }
    }

    /// `ls -land[L]` of a single path.
    async fn ls_one(&self, p: &str, follow: bool) -> Result<Entry, FsError> {
        let flags = if follow { "-landL" } else { "-land" };
        let out = self.run(&format!("LC_ALL=C ls {flags} -- {}", quote(p)?)).await?;
        let text = String::from_utf8_lossy(&out);
        let line = text.lines().next().ok_or(FsError::NotFound)?;
        // with -d the name column is the path itself; parse_ls_line drops "." and ".."
        let mut e = ls::parse_ls_line(line).or_else(|| ls::parse_ls_line(&format!("{line}x"))).ok_or_else(protocol_error)?;
        e.name = path::file_name(p).to_string();
        Ok(e)
    }

    /// The mode for a new file in `dir` that replaces one with the access `old`. It has to be
    /// right from the start: `chgrp` and `chmod` take a path, which could lead elsewhere by then.
    async fn mode_in(&self, dir: &str, old: Access) -> u32 {
        let other = old.mode_for_another_group();
        if other == old.mode || old.gid.is_none() {
            return other;
        }
        // New files get the folder's group on a BSD, and elsewhere if the folder has the setgid
        // bit; otherwise the group of the login. Only if it is the same one either way:
        let Ok(d) = self.ls_one(dir, true).await else { return other };
        let setgid = d.mode.is_some_and(|m| m & 0o2000 != 0);
        if d.gid == old.gid && (setgid || self.login_group().await == old.gid) {
            old.mode
        } else {
            other
        }
    }

    /// Give `from` the name `to`, which the caller has just looked at. Somebody else could have put
    /// a folder there since, or a link to one. With `-T`, `mv` never moves into it; only where it
    /// does not know the option (it is not in POSIX) a last look right before has to do.
    async fn move_to(&self, from: &str, to: &str) -> Result<(), FsError> {
        let (from, to) = (quote(from)?, quote(to)?);
        let mut moved = self.run(&format!("mv -fT -- {from} {to}")).await;
        if moved.is_err() && !self.mv_knows_t().await {
            moved = self.run(&format!("sh -c '{LOOK_AND_MV}' sh {from} {to}")).await;
        }
        moved.map(|_| ())
    }

    /// Whether `mv` has the option `-T`; also yes if there is no answer.
    async fn mv_knows_t(&self) -> bool {
        self.run(&format!("sh -c '{MV_LACKS_T}'")).await.is_err()
    }

    async fn login_group(&self) -> Option<u32> {
        let out = self.run("id -g").await.ok()?;
        String::from_utf8_lossy(&out).trim().parse().ok()
    }
}

/// Absolute paths for scp (which knows no `--`): never starts with `-`.
fn scp_path(p: &str) -> Result<String, FsError> {
    if p.starts_with('/') {
        quote(p)
    } else {
        quote(&format!("./{p}"))
    }
}

#[async_trait]
impl RemoteFs for ScpFs {
    fn mode(&self) -> FsMode {
        FsMode::Scp
    }

    async fn canonicalize(&self, p: &str) -> Result<String, FsError> {
        self.absolute(&format!("cd -- {} && pwd -P", quote(p)?)).await
    }

    /// `readlink -f` is not in POSIX, but nearly everywhere.
    async fn real_path(&self, link: &str) -> Result<String, FsError> {
        self.absolute(&format!("readlink -f -- {}", quote(link)?)).await
    }

    async fn list(&self, dir: &str) -> Result<Vec<Entry>, FsError> {
        let out = self.run(&format!("LC_ALL=C ls -lan -- {}", quote(dir)?)).await?;
        let text = String::from_utf8_lossy(&out).into_owned();
        let mut entries = Vec::new();
        for line in text.lines() {
            if let Some(mut e) = ls::parse_ls_line(line).filter(|e| path::valid_remote_name(&e.name)) {
                if entries.len() >= MAX_LIST_ENTRIES {
                    return Err(FsError::TooMany);
                }
                if e.kind == EntryKind::Symlink {
                    e.link_target_kind = self.stat(&path::join(dir, &e.name)).await.ok().map(|t| t.kind);
                }
                entries.push(e);
            }
        }
        Ok(entries)
    }

    async fn stat(&self, p: &str) -> Result<Entry, FsError> {
        self.ls_one(p, true).await
    }

    async fn lstat(&self, p: &str) -> Result<Entry, FsError> {
        let mut e = self.ls_one(p, false).await?;
        if e.kind == EntryKind::Symlink {
            e.link_target_kind = self.stat(p).await.ok().map(|t| t.kind);
        }
        Ok(e)
    }

    async fn mkdir(&self, p: &str) -> Result<(), FsError> {
        self.run(&format!("mkdir -- {}", quote(p)?)).await.map(|_| ())
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), FsError> {
        // `mv` would move *into* an existing directory or replace a file.
        match self.ls_one(to, false).await {
            Ok(_) => Err(FsError::Exists),
            Err(FsError::NotFound) => self.move_to(from, to).await,
            // There could be one.
            Err(e) => Err(e),
        }
    }

    async fn replace(&self, from: &str, to: &str) -> Result<(), FsError> {
        // Never onto a directory or a link to one: `mv` would move the file into it.
        let mut there = self.ls_one(to, false).await;
        if matches!(&there, Ok(e) if e.kind == EntryKind::Symlink) {
            there = self.ls_one(to, true).await;
        }
        match there {
            Ok(e) if e.kind == EntryKind::Dir => return Err(FsError::Exists),
            Ok(_) | Err(FsError::NotFound) => {}
            // It could be one.
            Err(e) => return Err(e),
        }
        self.move_to(from, to).await
    }

    async fn remove_file(&self, p: &str) -> Result<(), FsError> {
        self.run(&format!("rm -f -- {}", quote(p)?)).await.map(|_| ())
    }

    async fn remove_dir(&self, p: &str) -> Result<(), FsError> {
        self.run(&format!("rmdir -- {}", quote(p)?)).await.map(|_| ())
    }

    /// One command on the server: between commands of our own, somebody else could replace a
    /// folder by a link.
    async fn remove_tree(&self, dir: &str) -> Result<u64, FsError> {
        self.run(&format!("rm -rf -- {}", quote(dir)?)).await.map(|_| 1)
    }

    async fn open_read(&self, p: &str) -> Result<Reader, FsError> {
        let (mut input, out) = self.open(&format!("scp -f {}", scp_path(p)?)).await?;
        out.data(&[0u8]).await?;
        let size = match input.byte().await {
            Some(b'C') => parse_c_header(&format!("C{}", input.line().await?))?.0,
            Some(1) | Some(2) => return Err(map_failure(&input.line().await.unwrap_or_default())),
            Some(_) => return Err(protocol_error()),
            None => return Err(map_failure(&input.stderr_text())),
        };
        out.data(&[0u8]).await?;

        let (caller, mut pipe) = tokio::io::duplex(PIPE);
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let r: io::Result<()> = async {
                let mut left = size;
                while left > 0 {
                    if input.buf.is_empty() && !input.fill().await {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "scp: connection closed"));
                    }
                    let n = (left.min(input.buf.len() as u64)) as usize;
                    let chunk: Vec<u8> = input.buf.drain(..n).collect();
                    pipe.write_all(&chunk).await?;
                    left -= n as u64;
                }
                input.ack().await.map_err(io_err)?;
                out.data(&[0u8]).await.map_err(io_err)?;
                Ok(())
            }
            .await;
            // russh does nothing else while a message waits for room in here.
            drop(input);
            let _ = out.write.eof().await;
            let _ = out.write.close().await;
            let _ = tx.send(r);
            drop(pipe);
        });
        Ok(Box::new(ScpReader { pipe: caller, done: Some(rx) }))
    }

    async fn open_write(&self, p: &str, size: u64, replaces: Option<Access>) -> Result<Writer, FsError> {
        let name = path::file_name(p);
        if !path::valid_remote_name(name) || name.contains('\n') {
            return Err(FsError::Unsupported);
        }
        let dir = path::parent(p);
        let mode = match replaces {
            Some(old) => self.mode_in(&dir, old).await,
            None => 0o644,
        };
        let (mut input, out) = self.open(&format!("scp -t {}", scp_path(&dir)?)).await?;
        input.ack().await?;
        out.data(format!("C{mode:04o} {size} {name}\n").as_bytes()).await?;
        input.ack().await?;

        let (caller, mut pipe) = tokio::io::duplex(PIPE);
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let r: io::Result<()> = async {
                let mut sent = 0u64;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = pipe.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    sent += n as u64;
                    if sent > size {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "scp: more data than announced"));
                    }
                    out.data(&buf[..n]).await.map_err(io_err)?;
                }
                if sent != size {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "scp: size mismatch"));
                }
                out.data(&[0u8]).await.map_err(io_err)?;
                input.ack().await.map_err(io_err)?;
                Ok(())
            }
            .await;
            // russh does nothing else while a message waits for room in here.
            drop(input);
            let _ = out.write.eof().await;
            let _ = out.write.close().await;
            let _ = tx.send(r);
        });
        Ok(Box::new(ScpWriter { pipe: caller, done: Some(rx) }))
    }
}

type Done = oneshot::Receiver<io::Result<()>>;

fn poll_done(done: &mut Option<Done>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let Some(rx) = done.as_mut() else { return Poll::Ready(Ok(())) };
    let r = ready!(Pin::new(rx).poll(cx));
    *done = None;
    Poll::Ready(match r {
        Ok(r) => r,
        Err(_) => Err(io::Error::other("scp: transfer aborted")),
    })
}

/// Reads what the channel task forwards; at the end reports the task's result, so a
/// broken transfer is an error and never a short, "successful" file.
struct ScpReader {
    pipe: DuplexStream,
    done: Option<Done>,
}

impl AsyncRead for ScpReader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.pipe).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        poll_done(&mut self.done, cx)
    }
}

/// Writes into the channel task; `shutdown` completes only once the server confirmed
/// the whole file.
struct ScpWriter {
    pipe: DuplexStream,
    done: Option<Done>,
}

#[async_trait]
impl RemoteFile for ScpWriter {
    async fn set_modified(&mut self, _unix: i64) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
    async fn set_access(&mut self, _replaces: Access) -> Result<(), FsError> {
        Err(FsError::Unsupported)
    }
}

impl AsyncWrite for ScpWriter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.pipe).poll_shutdown(cx))?;
        poll_done(&mut self.done, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_cases() {
        assert_eq!(quote("a").unwrap(), "'a'");
        assert_eq!(quote("it's").unwrap(), "'it'\\''s'");
        assert_eq!(quote("a b").unwrap(), "'a b'");
        assert_eq!(quote("a!#:2").unwrap(), "'a'\\!'#:2'");
        assert_eq!(quote("$(rm -rf ~)").unwrap(), "'$(rm -rf ~)'");
        assert_eq!(quote("a\nb").unwrap_err(), FsError::Unsupported);
        assert_eq!(quote("a\0b").unwrap_err(), FsError::Unsupported);
        // fish treats \' and \\ as escapes inside single quotes: a name like this would
        // end the quote early there and run `touch` as the user.
        assert_eq!(quote("x\\'; touch /tmp/pwned; echo \\'").unwrap_err(), FsError::Unsupported);
        assert_eq!(quote("a\\b").unwrap_err(), FsError::Unsupported);
    }

    #[test]
    fn scp_header_parsing() {
        assert_eq!(parse_c_header("C0644 3 a.txt").unwrap(), (3, "a.txt".to_string()));
        for bad in ["C0644 3 ../evil", "C0644 3 a/b", "C0644 3 ..", "C0644 3 ", "D0755 0 dir", "T1 0 1 0", "C0644 x a"] {
            assert!(parse_c_header(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stderr_maps_to_codes() {
        assert_eq!(map_failure("ls: cannot access '/nope': No such file or directory"), FsError::NotFound);
        assert_eq!(map_failure("mkdir: cannot create directory '/x': File exists"), FsError::Exists);
        assert_eq!(map_failure("ls: cannot open directory '/root': Permission denied"), FsError::PermissionDenied);
        assert!(matches!(map_failure("something else"), FsError::Io(_)));
    }

    /// The test server only knows the scripts by name; here a real `sh` runs them.
    #[cfg(unix)]
    #[test]
    fn scripts_for_servers_without_mv_t() {
        let sh = |script: &str, args: &[&std::path::Path]| {
            let out = std::process::Command::new("sh").args(["-c", script, "sh"]).args(args).output().unwrap();
            (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
        };
        let lacks_t = |mv: &str| sh(&format!("mv() {{ {mv}; }}; {MV_LACKS_T}"), &[]).0;
        assert!(!lacks_t("echo usage >&2; return 1"));
        assert!(lacks_t(r#"[ "$1" != -T ] || echo "illegal option -- T" >&2; echo usage >&2; return 1"#));

        let d = tempfile::tempdir().unwrap();
        let [from, to, dir, link] = ["it's $(a) \"b\"", "new", "dir", "link"].map(|n| d.path().join(n));
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("dir", &link).unwrap();
        std::fs::write(&from, "abc").unwrap();
        for taken in [&dir, &link] {
            let (moved, error) = sh(LOOK_AND_MV, &[&from, taken]);
            assert!(!moved);
            assert_eq!(map_failure(&error), FsError::Exists);
        }
        assert!(sh(LOOK_AND_MV, &[&from, &to]).0);
        assert_eq!(std::fs::read(&to).unwrap(), b"abc");
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    }
}
