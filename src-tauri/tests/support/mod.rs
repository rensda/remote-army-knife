//! In-process SSH server for the SSH client tests.
#![allow(dead_code)]

pub mod fake_kdc;
pub mod raw_ssh;
pub mod rdp_server;
pub mod rdp_session;
pub mod relay;
pub mod scp_shell;
pub mod sftp_server;
pub mod telnet_server;
pub mod vfs;
pub mod vnc_server;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, Disconnect, MethodKind, MethodSet, Preferred};
use tokio::net::TcpListener;

pub use sftp_server::SharedVfs;
#[allow(unused_imports)]
pub use vfs::{Vfs, HOME};

/// A fresh in-memory file system with `/home/u`.
pub fn new_vfs() -> SharedVfs {
    Arc::new(Mutex::new(Vfs::default()))
}

/// Data messages the shell sends for "empty" (0 bytes each) and "tiny" (1 byte each).
pub const TINY_CHUNKS: usize = 20_000;
pub const USER: &str = "u";
pub const PASSWORD: &str = "pw";
pub const PPK_PASSPHRASE: &str = "123";

pub fn openssh_key() -> String {
    include_str!("id_ed25519").to_string()
}

pub fn ppk_key() -> String {
    include_str!("ppk_ed25519_enc.ppk").to_string()
}

/// Its passphrase is [`PPK_PASSPHRASE`] too.
pub fn rsa_key() -> String {
    include_str!("legacy_rsa_enc.pem").to_string()
}

/// A PKCS#8 key that asks for scrypt with N = 0: the decoder panics there.
pub fn scrypt_zero_key() -> String {
    use data_encoding::BASE64_MIME;
    let pem = include_str!("pkcs8_scrypt_enc.pem");
    let base64: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
    let mut der = BASE64_MIME.decode(base64.as_bytes()).unwrap();
    // N = 2, r = 1, p = 1.
    let at = der.windows(9).position(|w| w == [2, 1, 2, 2, 1, 1, 2, 1, 1]).unwrap();
    der[at + 2] = 0;
    format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}-----END ENCRYPTED PRIVATE KEY-----\n", BASE64_MIME.encode(&der))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Methods {
    Password,
    KeyboardInteractive,
    PublicKey,
}

#[derive(Clone)]
pub struct ServerOptions {
    pub methods: Methods,
    pub legacy_only: bool,
    /// The key algorithms the server names to the client (`server-sig-algs`). It takes every one.
    pub key_algorithms: Vec<Algorithm>,
    pub echo: bool,
    /// Offer the `sftp` subsystem (needs `vfs`).
    pub sftp: bool,
    /// File system behind SFTP/SCP.
    pub vfs: Option<SharedVfs>,
    /// The password the server accepts for USER (method `password`).
    pub password: &'static str,
    /// What the server asks with keyboard-interactive, request by request: prompt, echo and the
    /// answer it accepts.
    pub interactive: Vec<Vec<(&'static str, bool, &'static str)>>,
    /// The server hangs up at the next attempt after this many rejected ones. RAK's first request,
    /// which only asks for the methods, counts.
    pub max_auth_attempts: usize,
    /// How many bytes RAK may send on a channel before the server has read them.
    pub window: u32,
    /// The server starts another key exchange this long after the last one.
    pub rekey_after: std::time::Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        ServerOptions {
            methods: Methods::Password,
            legacy_only: false,
            key_algorithms: Preferred::default().key.into_owned(),
            echo: true,
            sftp: true,
            vfs: None,
            password: PASSWORD,
            interactive: vec![vec![("Password: ", false, PASSWORD)]],
            max_auth_attempts: 10,
            window: 2 << 20,
            rekey_after: std::time::Duration::from_secs(3600),
        }
    }
}

#[derive(Default)]
pub struct Shared {
    pub pty_size: Mutex<Option<(u32, u32)>>,
    /// Keyboard-interactive prompts and what came for them.
    pub answers: Mutex<Vec<(String, String)>>,
    /// What the keys that logged in signed with.
    pub signed_with: Mutex<Vec<Algorithm>>,
    /// Bytes received on the shell channel (any input).
    pub received: std::sync::atomic::AtomicUsize,
    /// Every client session, for `disconnect_all`.
    pub sessions: Mutex<Vec<russh::server::Handle>>,
    /// The session channel opened last.
    pub last_channel: Mutex<Option<ChannelId>>,
    /// direct-tcpip channels that have ended (tunnel tests).
    pub tunnels_closed: std::sync::atomic::AtomicUsize,
    /// SSH client connections accepted (tunnel tests).
    pub clients: std::sync::atomic::AtomicUsize,
    /// Set: a shell ends as soon as it starts (exit status 3), like `bye`.
    pub shell_ends: std::sync::atomic::AtomicBool,
}

pub struct TestServer {
    pub port: u16,
    pub host_key: PublicKey,
    pub shared: Arc<Shared>,
}

impl TestServer {
    /// Drop every client connection (simulates a network failure / server going away).
    pub async fn disconnect_all(&self) {
        self.disconnect_saying("bye").await;
    }

    /// End every client connection with `message` as the reason.
    pub async fn disconnect_saying(&self, message: &str) {
        let handles: Vec<_> = self.shared.sessions.lock().unwrap().drain(..).collect();
        for h in handles {
            let _ = h.disconnect(Disconnect::ByApplication, message.into(), "en".into()).await;
        }
    }
}

struct Handler {
    opts: ServerOptions,
    allowed_keys: Arc<Vec<PublicKey>>,
    shared: Arc<Shared>,
    /// The keyboard-interactive request that is open.
    asking: usize,
    /// Echo queue: like a real sshd, output is sent by a separate writer that waits for
    /// the client's window instead of blocking the receive path.
    echo: Option<tokio::sync::mpsc::UnboundedSender<(ChannelId, Vec<u8>)>>,
    /// Opened session channels not yet claimed by exec/subsystem.
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// Channels running the interactive shell (echo applies only to these).
    shells: HashSet<ChannelId>,
}

impl russh::server::Server for Handler {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.shared.clients.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Handler {
            opts: self.opts.clone(),
            allowed_keys: self.allowed_keys.clone(),
            shared: self.shared.clone(),
            asking: 0,
            echo: None,
            channels: HashMap::new(),
            shells: HashSet::new(),
        }
    }
}

const BIG_LEN: usize = 10 * 1024 * 1024;

/// Deterministic 10 MB payload; the client test compares against the same function.
pub fn big_payload() -> Vec<u8> {
    (0..BIG_LEN).map(|i| b'a' + (i % 23) as u8).collect()
}

impl Handler {
    /// Like OpenSSH: a rejection lists the methods that may still be tried.
    fn reject(&self) -> Auth {
        Auth::Reject { proceed_with_methods: Some(methods_for(self.opts.methods)), partial_success: false }
    }
}

fn methods_for(m: Methods) -> MethodSet {
    match m {
        Methods::Password => MethodSet::from(&[MethodKind::Password][..]),
        Methods::KeyboardInteractive => MethodSet::from(&[MethodKind::KeyboardInteractive][..]),
        Methods::PublicKey => MethodSet::from(&[MethodKind::PublicKey][..]),
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.opts.methods == Methods::Password && user == USER && password == self.opts.password {
            Ok(Auth::Accept)
        } else {
            Ok(self.reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if self.opts.methods != Methods::KeyboardInteractive {
            return Ok(self.reject());
        }
        match response {
            None => self.asking = 0,
            Some(r) => {
                let asked = &self.opts.interactive[self.asking];
                let answers: Vec<String> = r.map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
                let prompts = asked.iter().map(|p| p.0.to_string());
                self.shared.answers.lock().unwrap().extend(prompts.zip(answers.iter().cloned()));
                if user != USER || !answers.iter().eq(asked.iter().map(|p| p.2)) {
                    return Ok(self.reject());
                }
                self.asking += 1;
            }
        }
        Ok(match self.opts.interactive.get(self.asking) {
            Some(prompts) => Auth::Partial {
                name: Cow::Borrowed("login"),
                instructions: Cow::Borrowed(""),
                prompts: prompts.iter().map(|&(text, echo, _)| (Cow::Borrowed(text), echo)).collect(),
            },
            None => Auth::Accept,
        })
    }

    async fn auth_publickey(&mut self, user: &str, key: russh::server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let ok = self.opts.methods == Methods::PublicKey
            && user == USER
            && self.allowed_keys.iter().any(|k| k.key_data() == key.public_key.key_data());
        if ok {
            self.shared.signed_with.lock().unwrap().push(key.algorithm.clone());
        }
        Ok(if ok { Auth::Accept } else { self.reject() })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared.sessions.lock().unwrap().push(session.handle());
        *self.shared.last_channel.lock().unwrap() = Some(channel.id());
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    /// `direct-tcpip` (SSH tunnel): connect to the target and pipe both ways.
    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if host_to_connect == "blackhole" {
            // Never answer the channel open (unroutable target on the SSH side).
            tokio::spawn(async move {
                let _reply = reply;
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            });
            return Ok(());
        }
        let target = format!("{host_to_connect}:{port_to_connect}");
        match tokio::net::TcpStream::connect(target).await {
            Ok(mut tcp) => {
                reply.accept().await;
                let shared = self.shared.clone();
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                    shared.tunnels_closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn subsystem_request(&mut self, channel: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
        let ch = self.channels.remove(&channel);
        match (name, ch, &self.opts.vfs) {
            ("sftp", Some(ch), Some(vfs)) if self.opts.sftp => {
                session.channel_success(channel)?;
                let handler = sftp_server::SftpHandler::new(vfs.clone());
                tokio::spawn(russh_sftp::server::run(ch.into_stream(), handler));
            }
            _ => session.channel_failure(channel)?,
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.shared.pty_size.lock().unwrap() = Some((cols, rows));
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        // The shell is served through the `data` callback; nobody reads the channel object.
        self.channels.remove(&channel);
        self.shells.insert(channel);
        if self.shared.shell_ends.load(std::sync::atomic::Ordering::SeqCst) {
            session.exit_status_request(channel, 3)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.shared.pty_size.lock().unwrap() = Some((cols, rows));
        Ok(())
    }

    /// `exec`: `echo <text>` prints `<text>\n` and exits 0. With a file system, the SCP
    /// backend's commands are served by [`scp_shell`]; anything else exits 127.
    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        let ch = self.channels.remove(&channel);
        session.channel_success(channel)?;
        if let (false, Some(ch), Some(vfs)) = (cmd.starts_with("echo "), ch, &self.opts.vfs) {
            tokio::spawn(scp_shell::run(cmd, ch, vfs.clone()));
            return Ok(());
        }
        let handle = session.handle();
        tokio::spawn(async move {
            let status = match cmd.strip_prefix("echo ") {
                Some(text) => {
                    let _ = handle.data(channel, format!("{text}\n").into_bytes()).await;
                    0
                }
                None => 127,
            };
            let _ = handle.exit_status_request(channel, status).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }

    /// Echo, plus a few commands: `big` (10 MB), `utf8` (ü split in two packets),
    /// `size` (report PTY size), `bye` (exit status 3 and close).
    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        if !self.shells.contains(&channel) {
            return Ok(());
        }
        self.shared.received.fetch_add(data.len(), std::sync::atomic::Ordering::SeqCst);
        if !self.opts.echo {
            return Ok(());
        }
        let text = String::from_utf8_lossy(data);
        let handle = session.handle();
        match text.trim() {
            "big" => {
                tokio::spawn(async move {
                    for chunk in big_payload().chunks(32 * 1024) {
                        if handle.data(channel, chunk.to_vec()).await.is_err() {
                            return;
                        }
                    }
                });
            }
            "empty" | "tiny" => {
                let chunk = if text.trim() == "tiny" { vec![b'x'] } else { Vec::new() };
                tokio::spawn(async move {
                    for _ in 0..TINY_CHUNKS {
                        if handle.data(channel, chunk.clone()).await.is_err() {
                            return;
                        }
                    }
                    let _ = handle.data(channel, b"END".to_vec()).await;
                });
            }
            "utf8" => {
                tokio::spawn(async move {
                    let _ = handle.data(channel, vec![0xc3u8]).await;
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    let _ = handle.data(channel, vec![0xbcu8]).await;
                });
            }
            "size" => {
                let s = *self.shared.pty_size.lock().unwrap();
                let (c, r) = s.unwrap_or((0, 0));
                session.data(channel, format!("SIZE {c} {r}\r\n").into_bytes())?;
            }
            "bye" => {
                session.exit_status_request(channel, 3)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            _ => {
                if self.echo.is_none() {
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(ChannelId, Vec<u8>)>();
                    let h = session.handle();
                    tokio::spawn(async move {
                        while let Some((ch, d)) = rx.recv().await {
                            if h.data(ch, d).await.is_err() {
                                return;
                            }
                        }
                    });
                    self.echo = Some(tx);
                }
                let _ = self.echo.as_ref().unwrap().send((channel, data.to_vec()));
            }
        }
        Ok(())
    }
}

/// Host key of the test server (fixed file, so tests are deterministic).
pub fn host_private_key() -> PrivateKey {
    russh::keys::decode_secret_key(include_str!("host_ed25519"), None).unwrap()
}

/// Start a server on 127.0.0.1 with the test host key.
pub async fn start(opts: ServerOptions) -> TestServer {
    let host = host_private_key();
    let host_key = host.public_key().clone();
    let mut allowed = vec![PublicKey::from_openssh(include_str!("id_ed25519.pub")).unwrap()];
    for key in [ppk_key(), rsa_key()] {
        allowed.push(russh::keys::decode_secret_key(&key, Some(PPK_PASSPHRASE)).unwrap().public_key().clone());
    }

    let mut preferred = Preferred { key: Cow::Owned(opts.key_algorithms.clone()), ..Preferred::default() };
    if opts.legacy_only {
        preferred.kex = Cow::Owned(vec![russh::kex::DH_G14_SHA1]);
    }
    let methods = match opts.methods {
        Methods::Password => MethodSet::from(&[MethodKind::Password][..]),
        Methods::KeyboardInteractive => MethodSet::from(&[MethodKind::KeyboardInteractive][..]),
        Methods::PublicKey => MethodSet::from(&[MethodKind::PublicKey][..]),
    };
    let mut config = russh::server::Config::default();
    config.keys = vec![host];
    config.preferred = preferred;
    config.methods = methods;
    config.auth_rejection_time = std::time::Duration::from_millis(10);
    config.auth_rejection_time_initial = Some(std::time::Duration::from_millis(0));
    config.max_auth_attempts = opts.max_auth_attempts;
    config.inactivity_timeout = Some(std::time::Duration::from_secs(60));
    config.window_size = opts.window;
    config.limits.rekey_time_limit = opts.rekey_after;
    let config = Arc::new(config);
    let shared = Arc::new(Shared::default());
    let mut handler = Handler {
        opts,
        allowed_keys: Arc::new(allowed),
        shared: shared.clone(),
        asking: 0,
        echo: None,
        channels: HashMap::new(),
        shells: HashSet::new(),
    };
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = handler.run_on_socket(config, &socket).await;
    });
    TestServer { port, host_key, shared }
}

/// A port with nothing listening on it.
pub async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}
