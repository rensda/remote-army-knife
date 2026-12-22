//! Connecting: TCP, key exchange with host-key check, authentication, PTY shell, and the
//! per-connection task that shuttles bytes between server and UI.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Disconnect};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use rm_vault::{Auth, Charset, KnownHost};

use super::auth;
use super::charset::{self, Decoder};
use super::config::client_config;
use crate::flow::Unacked;
use crate::hostkeys::{self, HostKeyStatus};

/// Time allowed for TCP connect + key exchange.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15); // default for ConnectParams::connect_timeout

/// Everything needed to connect. Holds the connection's own copy of the credentials
/// (wiped on drop), so it can keep running while the vault is locked. `Debug` is safe:
/// secrets inside `Auth` print as `Secret(***)`.
#[derive(Debug, Clone)]
pub struct ConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: Auth,
    pub legacy: bool,
    pub charset: Charset,
    pub cols: u16,
    pub rows: u16,
    /// Stored session: a prompted password may be saved to the vault.
    pub can_save: bool,
    /// Budget for TCP connect + key exchange. Time the user spends on the host-key
    /// question does not count.
    pub connect_timeout: Duration,
    /// The host key this PC trusted for the session at this target last (M5): another key
    /// the shared known-hosts list trusts in its place is refused as changed.
    pub confirmed_key: Option<String>,
}

/// Flow control: stop reading from the server while this much output is not yet
/// acknowledged by the terminal; resume below the low-water mark.
pub const FLOW_HIGH_WATER: usize = 1024 * 1024;
pub const FLOW_LOW_WATER: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyQuestion {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub other_algorithms_known: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialKind {
    Password,
    Passphrase,
    Interactive { name: String, instructions: String, prompts: Vec<(String, bool)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    pub kind: CredentialKind,
    /// 1-based attempt number.
    pub attempt: u8,
    pub can_save: bool,
}

/// What the user typed. No `Debug`.
pub struct CredentialReply {
    pub values: Vec<Zeroizing<String>>,
    pub save: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectReason {
    ServerClosed { exit_status: Option<u32> },
    Network(String),
    UserClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    /// `changed_by`: the vault trusts `new`, put there by this colleague in place of `old`,
    /// the key this PC trusted (M5).
    HostKeyChanged {
        old: String,
        new: String,
        changed_by: Option<String>,
    },
    HostKeyRejected,
    AuthFailed,
    NoAuthMethods,
    Cancelled,
    Unreachable(String),
    Protocol(String),
    NoAlgorithm,
}

impl SshError {
    pub fn code(&self) -> &'static str {
        match self {
            SshError::HostKeyChanged { .. } => "ssh.host_key_changed",
            SshError::HostKeyRejected => "ssh.host_key_rejected",
            SshError::AuthFailed => "ssh.auth_failed",
            SshError::NoAuthMethods => "ssh.no_auth_methods",
            SshError::Cancelled => "ssh.cancelled",
            SshError::Unreachable(_) => "ssh.unreachable",
            SshError::Protocol(_) => "ssh.protocol",
            SshError::NoAlgorithm => "ssh.no_common_algorithm",
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SshError {}

/// The UI side of a connection: questions to the user and where output goes.
#[async_trait]
pub trait SshUi: Send + Sync + 'static {
    async fn host_key(&self, q: HostKeyQuestion) -> bool;
    async fn credentials(&self, r: CredentialRequest) -> Option<CredentialReply>;
    fn output(&self, utf8: Vec<u8>);
    fn closed(&self, reason: DisconnectReason);
    fn host_key_trusted(&self, host: &str, port: u16, algorithm: &str, fingerprint: &str);
    fn password_to_save(&self, password: Zeroizing<String>);
    /// The host key passed the check (known, or just trusted by the user), before the login.
    fn host_key_accepted(&self, _host: &str, _port: u16, _fingerprint: &str) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub legacy: bool,
}

enum Cmd {
    Input(Vec<u8>),
    Resize(u16, u16),
    /// The terminal has rendered this many output bytes.
    Ack(usize),
    Close,
}

/// Commands for the writer task (input never blocks reading output).
enum WriteCmd {
    Data(Vec<u8>),
    Resize(u16, u16),
    Close,
}

/// A running shell. Dropping it closes the connection.
pub struct SshConnection {
    tx: mpsc::UnboundedSender<Cmd>,
    info: ConnectionInfo,
}

impl fmt::Debug for SshConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnection").field("info", &self.info).finish_non_exhaustive()
    }
}

impl SshConnection {
    pub fn input(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Cmd::Input(bytes));
    }
    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(Cmd::Resize(cols, rows));
    }
    /// The terminal has rendered `bytes` of output (flow control).
    pub fn ack(&self, bytes: usize) {
        let _ = self.tx.send(Cmd::Ack(bytes));
    }
    pub fn close(&self) {
        let _ = self.tx.send(Cmd::Close);
    }
    pub fn info(&self) -> ConnectionInfo {
        self.info
    }
}

pub struct ClientHandler {
    host: String,
    port: u16,
    known: Vec<KnownHost>,
    /// [`ConnectParams::confirmed_key`].
    confirmed: Option<String>,
    ui: Arc<dyn SshUi>,
    /// Why the host key was refused, if it was.
    refusal: Arc<Mutex<Option<SshError>>>,
    /// Last transport error, for the disconnect reason.
    net_error: Arc<Mutex<Option<String>>>,
    /// Set while the user is looking at the host-key question (pauses the timeout).
    asking: Arc<AtomicBool>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            // Host certificates are not supported (yet): refuse rather than guess.
            *self.refusal.lock().unwrap_or_else(|e| e.into_inner()) = Some(SshError::HostKeyRejected);
            return Ok(false);
        };
        let algorithm = key.algorithm().to_string();
        let fp = hostkeys::fingerprint(key);
        match hostkeys::check_confirmed(&self.known, &self.host, self.port, &algorithm, &fp, self.confirmed.as_deref()) {
            HostKeyStatus::Trusted => {
                self.ui.host_key_accepted(&hostkeys::normalize_host(&self.host), self.port, &fp);
                Ok(true)
            }
            HostKeyStatus::Changed { old_fingerprint, changed_by } => {
                *self.refusal.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(SshError::HostKeyChanged { old: old_fingerprint, new: fp, changed_by });
                Ok(false)
            }
            HostKeyStatus::Unknown { other_algorithms_known } => {
                let q = HostKeyQuestion {
                    host: hostkeys::normalize_host(&self.host),
                    port: self.port,
                    algorithm: algorithm.clone(),
                    fingerprint: fp.clone(),
                    other_algorithms_known,
                };
                self.asking.store(true, Ordering::SeqCst);
                let trusted = self.ui.host_key(q).await;
                self.asking.store(false, Ordering::SeqCst);
                if trusted {
                    let host = hostkeys::normalize_host(&self.host);
                    self.ui.host_key_trusted(&host, self.port, &algorithm, &fp);
                    self.ui.host_key_accepted(&host, self.port, &fp);
                    Ok(true)
                } else {
                    *self.refusal.lock().unwrap_or_else(|e| e.into_inner()) = Some(SshError::HostKeyRejected);
                    Ok(false)
                }
            }
        }
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        let msg = match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => info.message,
            client::DisconnectReason::Error(e) => e.to_string(),
        };
        *self.net_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
        Ok(())
    }
}

fn map_connect_error(e: russh::Error) -> SshError {
    match e {
        russh::Error::IO(io) => SshError::Unreachable(io.kind().to_string()),
        russh::Error::NoCommonAlgo { .. } => SshError::NoAlgorithm,
        russh::Error::ConnectionTimeout | russh::Error::Elapsed(_) => SshError::Unreachable("timeout".into()),
        russh::Error::UnknownKey => SshError::HostKeyRejected,
        other => SshError::Protocol(other.to_string()),
    }
}

fn proto(e: russh::Error) -> SshError {
    SshError::Protocol(e.to_string())
}

/// Run `fut` with a time budget that does not tick while `paused` is set (the user is
/// looking at the host-key question).
async fn with_pausable_timeout<T>(budget: Duration, paused: &AtomicBool, fut: impl std::future::Future<Output = T>) -> Option<T> {
    const TICK: Duration = Duration::from_millis(100);
    let mut left = budget;
    tokio::pin!(fut);
    loop {
        tokio::select! {
            r = &mut fut => return Some(r),
            _ = tokio::time::sleep(TICK) => {
                if !paused.load(Ordering::SeqCst) {
                    left = left.saturating_sub(TICK);
                    if left.is_zero() {
                        return None;
                    }
                }
            }
        }
    }
}

/// An authenticated SSH connection, ready for channels (shell, SFTP, exec).
pub struct Established {
    pub handle: Arc<Handle<ClientHandler>>,
    /// Last transport error, for the disconnect reason.
    pub net_error: Arc<Mutex<Option<String>>>,
}

impl fmt::Debug for Established {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established").finish_non_exhaustive()
    }
}

/// Connect, verify the host key and authenticate. Shared by terminal and file tabs.
pub async fn establish(p: &ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<Established, SshError> {
    let refusal = Arc::new(Mutex::new(None));
    let net_error = Arc::new(Mutex::new(None));
    let asking = Arc::new(AtomicBool::new(false));
    // Ask the server for the key types we already know for this host first, so a
    // legitimate server presents the stored key (like OpenSSH).
    let host = hostkeys::normalize_host(&p.host);
    let known_types: Vec<String> = known
        .iter()
        .filter(|k| k.kind == rm_vault::TrustKind::SshHostKey && k.host == host && k.port == p.port)
        .map(|k| k.algorithm.clone())
        .collect();
    let handler = ClientHandler {
        host: p.host.clone(),
        port: p.port,
        known,
        confirmed: p.confirmed_key.clone(),
        ui: ui.clone(),
        refusal: refusal.clone(),
        net_error: net_error.clone(),
        asking: asking.clone(),
    };
    let addr = (p.host.clone(), p.port);
    let connecting = client::connect(client_config(p.legacy, &known_types), addr, handler);
    let mut handle: Handle<ClientHandler> = match with_pausable_timeout(p.connect_timeout, &asking, connecting).await {
        None => return Err(SshError::Unreachable("timeout".into())),
        Some(Err(e)) => return Err(refusal.lock().unwrap_or_else(|p| p.into_inner()).take().unwrap_or_else(|| map_connect_error(e))),
        Some(Ok(h)) => h,
    };

    auth::authenticate(&mut handle, p, ui.as_ref()).await?;
    Ok(Established { handle: Arc::new(handle), net_error })
}

/// Connect, verify the host key, authenticate and start a PTY shell.
pub async fn connect(p: ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<SshConnection, SshError> {
    let Established { handle, net_error } = establish(&p, known, ui.clone()).await?;

    let channel = handle.channel_open_session().await.map_err(proto)?;
    channel.request_pty(false, "xterm-256color", u32::from(p.cols), u32::from(p.rows), 0, 0, &[]).await.map_err(proto)?;
    channel.request_shell(true).await.map_err(proto)?;

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let (mut read, write) = channel.split();
    let charset = p.charset;

    // Writer task: a large paste waiting for the server's window must never stop us
    // from reading output (the server's window adjustments arrive on that path).
    let (wtx, mut wrx) = mpsc::unbounded_channel::<WriteCmd>();
    let write_failed = Arc::new(AtomicBool::new(false));
    let write_failed2 = write_failed.clone();
    tokio::spawn(async move {
        while let Some(cmd) = wrx.recv().await {
            match cmd {
                WriteCmd::Data(b) => {
                    if write.data(&b[..]).await.is_err() {
                        write_failed2.store(true, Ordering::SeqCst);
                        return;
                    }
                }
                WriteCmd::Resize(c, r) => {
                    let _ = write.window_change(u32::from(c), u32::from(r), 0, 0).await;
                }
                WriteCmd::Close => {
                    let _ = write.close().await;
                    return;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut exit_status = None;
        // Output handed to the UI but not yet rendered by the terminal.
        let mut unacked = Unacked::default();
        let mut paused = false;
        let reason = loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Input(b)) => {
                        if wtx.send(WriteCmd::Data(charset::encode(charset, &b))).is_err()
                            || write_failed.load(Ordering::SeqCst)
                        {
                            break DisconnectReason::Network(net_error.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default());
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        let _ = wtx.send(WriteCmd::Resize(c, r));
                    }
                    Some(Cmd::Ack(n)) => {
                        unacked.ack(n);
                        if paused && unacked.drained(FLOW_LOW_WATER) {
                            paused = false;
                        }
                    }
                    Some(Cmd::Close) | None => {
                        let _ = wtx.send(WriteCmd::Close);
                        break DisconnectReason::UserClosed;
                    }
                },
                // While paused we stop reading; russh then stops widening the window
                // and the server waits.
                msg = read.wait(), if !paused => match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let out = decoder.decode(&data);
                        // Empty data costs the server no window, so nothing would stop it.
                        if !out.is_empty() {
                            unacked.sent(out.len());
                            ui.output(out);
                            paused = unacked.full(FLOW_HIGH_WATER);
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status: s }) => exit_status = Some(s),
                    Some(_) => {}
                    None => {
                        let err = net_error.lock().unwrap_or_else(|e| e.into_inner()).take();
                        break match err {
                            Some(m) if exit_status.is_none() => DisconnectReason::Network(m),
                            _ => DisconnectReason::ServerClosed { exit_status },
                        };
                    }
                },
            }
        };
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        ui.closed(reason);
    });

    Ok(SshConnection { tx, info: ConnectionInfo { legacy: p.legacy } })
}
