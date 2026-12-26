//! Connecting: TCP, key exchange with host-key check, authentication, PTY shell, and the
//! per-connection task that shuttles bytes between server and UI.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use russh::client::{self, ChannelOpenHandle, Handle, Msg, RekeyServerKey, Session};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, ChannelOpenFailure, Disconnect};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use rm_vault::{Auth, Charset, KnownHost};

use super::auth;
use super::charset::{self, Decoder};
use super::config::client_config;
use super::link::{self, Hold, Link, Released, END_GRACE};
use crate::commands::dialog_text;
use crate::flow::Unacked;
use crate::hostkeys::{self, HostKeyStatus};
use crate::text::single_spaced;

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
    /// The user deleted the known key of this target on this PC and has trusted none since, or it is
    /// unknown which one this PC trusted last (these fingerprints): a key that only the shared list
    /// trusts is asked about ([`hostkeys::check_again`]).
    pub ask_again: Option<Vec<String>>,
}

/// Flow control: stop reading from the server while this much output is not yet
/// acknowledged by the terminal; resume below the low-water mark.
pub const FLOW_HIGH_WATER: usize = 1024 * 1024;
pub const FLOW_LOW_WATER: usize = 256 * 1024;
/// Output for the terminal in one message, in bytes: as much as a packet of the server holds. russh
/// joins what waits, up to 2 MB, and the marks above would only be looked at after all of it.
const OUTPUT_PIECE: usize = 32 * 1024;

/// Input that may wait for a server that does not read it, in bytes. The terminal answers a
/// server's queries on its own, so without a limit a server could fill the memory. More ends the
/// session. RAK cannot pause the output meanwhile, as Telnet does: the server's permission to
/// send on arrives on the same path. And leaving input out could change the meaning of the rest.
const MAX_QUEUED: usize = 64 * 1024 * 1024;
/// What each message counts on top of its bytes: at most 65,536 answers wait, or a paste of
/// nearly [`MAX_QUEUED`].
const MESSAGE_COST: usize = 1024;
const NOT_READING: &str = "the server does not read what the terminal sends";

/// Room for the reason a connection ended, in characters. A server can send 256 KiB of it, and
/// with some scripts (Thai) that much text holds up the window for more than a minute. The longest
/// messages of the system itself, those of Windows, have about 250.
const REASON_MAX: usize = 300;

/// Channels a server may try to open before the session ends. RAK asks for none, and during a
/// key exchange the refusals wait in memory.
const MAX_REFUSED_CHANNELS: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyQuestion {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint: String,
    pub other_algorithms_known: bool,
    /// This is no first contact ([`ConnectParams::ask_again`]).
    pub ask_again: bool,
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
    ServerClosed {
        exit_status: Option<u32>,
    },
    Network(String),
    /// SSH: the server came with another host key (`new`) in a later key exchange.
    HostKeyChanged {
        old: String,
        new: String,
    },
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
    /// Opening the private key would take far more memory or time than usual.
    KeyTooCostly,
    AuthFailed,
    NoAuthMethods,
    /// The server asked more questions at once than RAK shows.
    TooManyPrompts,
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
            SshError::KeyTooCostly => "ssh.key_too_costly",
            SshError::AuthFailed => "ssh.auth_failed",
            SshError::NoAuthMethods => "ssh.no_auth_methods",
            SshError::TooManyPrompts => "ssh.too_many_prompts",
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
    /// `Err`: refused, by the user or because the key differs from the known one by now.
    async fn host_key(&self, q: HostKeyQuestion) -> Result<(), SshError>;
    async fn credentials(&self, r: CredentialRequest) -> Option<CredentialReply>;
    /// The shell is open (always reported before `closed`).
    fn connected(&self, _info: ConnectionInfo) {}
    fn output(&self, utf8: Vec<u8>);
    fn closed(&self, reason: DisconnectReason);
    /// Remember the key the user trusts. `Err`: another one is known by now, so the connection ends.
    /// One that cannot be saved (the vault is locked or busy) connects.
    fn host_key_trusted(&self, host: &str, port: u16, algorithm: &str, fingerprint: &str) -> Result<(), SshError>;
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

impl WriteCmd {
    /// What it counts towards [`MAX_QUEUED`].
    fn cost(&self) -> usize {
        MESSAGE_COST + if let WriteCmd::Data(b) = self { b.len() } else { 0 }
    }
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
    /// [`ConnectParams::ask_again`].
    ask_again: Option<Vec<String>>,
    ui: Arc<dyn SshUi>,
    /// Why the host key was refused, if it was.
    refusal: Arc<Mutex<Option<SshError>>>,
    ended: Ended,
    /// Set while the user is looking at the host-key question (pauses the timeout).
    asking: Arc<AtomicBool>,
    /// The tab was closed or the attempt given up; russh finishes a key exchange regardless.
    released: Released,
    /// Channels the server tried to open.
    refused: u32,
}

/// Why a connection ended, once it has: what the tab says then.
#[derive(Clone, Default)]
pub struct Ended(Arc<Mutex<Option<DisconnectReason>>>);

impl Ended {
    fn lock(&self) -> MutexGuard<'_, Option<DisconnectReason>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The first reason counts: russh gives one more after a refused host key.
    fn set(&self, reason: DisconnectReason) {
        self.lock().get_or_insert(reason);
    }

    pub fn take(&self) -> Option<DisconnectReason> {
        self.lock().take()
    }

    /// The error if the server came with another host key. Whatever failed then failed because of it.
    pub fn changed_key(&self) -> Option<SshError> {
        match &*self.lock() {
            Some(DisconnectReason::HostKeyChanged { old, new }) => {
                Some(SshError::HostKeyChanged { old: old.clone(), new: new.clone(), changed_by: None })
            }
            _ => None,
        }
    }
}

impl ClientHandler {
    /// RAK asks no server for port, agent or X11 forwarding, so no server has a reason to open a
    /// channel. russh would refuse them as well, but as many as the server likes.
    async fn refuse(&mut self, reply: ChannelOpenHandle) -> Result<(), russh::Error> {
        reply.reject(ChannelOpenFailure::AdministrativelyProhibited).await;
        self.refused += 1;
        if self.refused > MAX_REFUSED_CHANNELS {
            return Err(std::io::Error::other("the server keeps opening channels").into());
        }
        Ok(())
    }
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
        let (mine, ask_again) = (self.confirmed.as_deref(), self.ask_again.as_deref());
        match hostkeys::check_again(&self.known, &self.host, self.port, &algorithm, &fp, mine, ask_again) {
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
                    ask_again: ask_again.is_some(),
                };
                self.asking.store(true, Ordering::SeqCst);
                let answer = tokio::select! {
                    biased;
                    _ = self.released.wait() => Err(SshError::HostKeyRejected),
                    answer = self.ui.host_key(q) => answer,
                };
                self.asking.store(false, Ordering::SeqCst);
                let host = hostkeys::normalize_host(&self.host);
                match answer.and_then(|()| self.ui.host_key_trusted(&host, self.port, &algorithm, &fp)) {
                    Ok(()) => {
                        self.ui.host_key_accepted(&host, self.port, &fp);
                        Ok(true)
                    }
                    Err(refused) => {
                        *self.refusal.lock().unwrap_or_else(|e| e.into_inner()) = Some(refused);
                        Ok(false)
                    }
                }
            }
        }
    }

    /// A later key exchange: the server has to show the key it started with. Any other one ends the
    /// session, without a question and also if the vault knows it.
    async fn check_server_key_rekey(&mut self, key: RekeyServerKey<'_>) -> Result<bool, Self::Error> {
        if key.presented == key.previous {
            return Ok(true);
        }
        // RAK offers no certificates, so both are keys.
        if let (PublicKeyOrCertificate::PublicKey { key: old, .. }, PublicKeyOrCertificate::PublicKey { key: new, .. }) =
            (key.previous, key.presented)
        {
            self.ended.set(DisconnectReason::HostKeyChanged { old: hostkeys::fingerprint(old), new: hostkeys::fingerprint(new) });
        }
        Ok(false)
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        self.ended.set(DisconnectReason::Network(reason_text(reason)));
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_x11(
        &mut self,
        _: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _: Channel<Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(reply).await
    }
}

/// The reason for the tab, on one line, without hidden characters and cut at [`REASON_MAX`]. An
/// error can hold words of the server as well: the names of its algorithms.
fn reason_text(reason: client::DisconnectReason<russh::Error>) -> String {
    let text = match reason {
        client::DisconnectReason::ReceivedDisconnect(info) => info.message,
        client::DisconnectReason::Error(e) => e.to_string(),
    };
    // Spaces first: a line break is a hidden character, and it stands between two words.
    let spaces: String = text.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).collect();
    dialog_text(&single_spaced(&dialog_text(&spaces, usize::MAX)), REASON_MAX)
}

/// Where to cut off the next [`OUTPUT_PIECE`]. Not inside a character: xterm.js loses some of those.
fn piece_end(output: &[u8]) -> usize {
    if output.len() <= OUTPUT_PIECE {
        return output.len();
    }
    let starts = |at: &usize| output[*at] & 0xc0 != 0x80;
    (OUTPUT_PIECE - 3..=OUTPUT_PIECE).rev().find(starts).unwrap_or(OUTPUT_PIECE)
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

/// An authenticated SSH connection, ready for channels (shell, SFTP, exec). Dropping it ends
/// the connection, also while copies of `handle` are still in use.
pub struct Established {
    /// Dropped first: the session ends in an orderly way only if it knows that it was let go.
    pub hold: Hold,
    pub handle: Arc<Handle<ClientHandler>>,
    pub ended: Ended,
}

impl fmt::Debug for Established {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established").finish_non_exhaustive()
    }
}

/// Connect, verify the host key and authenticate. Shared by terminal and file tabs.
pub async fn establish(p: &ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<Established, SshError> {
    let refusal = Arc::new(Mutex::new(None));
    let ended = Ended::default();
    let asking = Arc::new(AtomicBool::new(false));
    // Ask the server for the key types we already know for this host first, so a
    // legitimate server presents the stored key (like OpenSSH).
    let host = hostkeys::normalize_host(&p.host);
    let known_types: Vec<String> = known
        .iter()
        .filter(|k| hostkeys::is_entry_of(k, rm_vault::TrustKind::SshHostKey, &host, p.port))
        .map(|k| crate::text::clean_name(&k.algorithm))
        .collect();
    // Released on every way out but success, also when the caller drops this future: the
    // session, once russh has started it, goes on without us.
    let (hold, released) = link::hold();
    let handler = ClientHandler {
        host: p.host.clone(),
        port: p.port,
        known,
        confirmed: p.confirmed_key.clone(),
        ask_again: p.ask_again.clone(),
        ui: ui.clone(),
        refusal: refusal.clone(),
        ended: ended.clone(),
        asking: asking.clone(),
        released: released.clone(),
        refused: 0,
    };
    let connecting = async {
        let tcp = TcpStream::connect((p.host.as_str(), p.port)).await?;
        client::connect_stream(client_config(p.legacy, &known_types), Link::new(tcp, &released), handler).await
    };
    let mut handle: Handle<ClientHandler> = match with_pausable_timeout(p.connect_timeout, &asking, connecting).await {
        None => return Err(SshError::Unreachable("timeout".into())),
        Some(Err(e)) => return Err(refusal.lock().unwrap_or_else(|p| p.into_inner()).take().unwrap_or_else(|| map_connect_error(e))),
        Some(Ok(h)) => h,
    };

    auth::authenticate(&mut handle, p, ui.as_ref()).await.map_err(|e| ended.changed_key().unwrap_or(e))?;
    Ok(Established { hold, handle: Arc::new(handle), ended })
}

/// Connect, verify the host key, authenticate and start a PTY shell.
pub async fn connect(p: ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<SshConnection, SshError> {
    let Established { hold, handle, ended } = establish(&p, known, ui.clone()).await?;

    let failed = |e| ended.changed_key().unwrap_or_else(|| proto(e));
    let channel = handle.channel_open_session().await.map_err(failed)?;
    channel.request_pty(false, "xterm-256color", u32::from(p.cols), u32::from(p.rows), 0, 0, &[]).await.map_err(failed)?;
    channel.request_shell(true).await.map_err(failed)?;
    // Reported here, before the task that reports the end exists: a shell may end at once.
    let info = ConnectionInfo { legacy: p.legacy };
    ui.connected(info);

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let (mut read, write) = channel.split();
    let charset = p.charset;

    // Writer task: a large paste waiting for the server's window must never stop us
    // from reading output (the server's window adjustments arrive on that path).
    let (wtx, mut wrx) = mpsc::unbounded_channel::<WriteCmd>();
    let write_failed = Arc::new(AtomicBool::new(false));
    let write_failed2 = write_failed.clone();
    // What waits for the writer, see MAX_QUEUED.
    let queued = Arc::new(AtomicUsize::new(0));
    let queued2 = queued.clone();
    let mut writer = tokio::spawn(async move {
        while let Some(cmd) = wrx.recv().await {
            let cost = cmd.cost();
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
            queued2.fetch_sub(cost, Ordering::SeqCst);
        }
    });
    // `false`: too much waits already.
    let enqueue = move |cmd: WriteCmd| {
        let cost = cmd.cost();
        let fits = queued.fetch_add(cost, Ordering::SeqCst) + cost <= MAX_QUEUED;
        if fits {
            let _ = wtx.send(cmd);
        }
        fits
    };

    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut exit_status = None;
        // Output handed to the UI but not yet rendered by the terminal.
        let mut unacked = Unacked::default();
        let mut paused = false;
        // Taken from russh, but not yet handed to the UI. Empty unless paused.
        let mut waiting = Default::default();
        let reason = loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Input(b)) => {
                        if !enqueue(WriteCmd::Data(charset::encode(charset, &b))) {
                            break DisconnectReason::Network(NOT_READING.into());
                        }
                        if write_failed.load(Ordering::SeqCst) {
                            break ended.take().unwrap_or(DisconnectReason::Network(String::new()));
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        if !enqueue(WriteCmd::Resize(c, r)) {
                            break DisconnectReason::Network(NOT_READING.into());
                        }
                    }
                    Some(Cmd::Ack(n)) => {
                        unacked.ack(n);
                        if paused && unacked.drained(FLOW_LOW_WATER) {
                            paused = false;
                        }
                    }
                    Some(Cmd::Close) | None => {
                        enqueue(WriteCmd::Close);
                        break DisconnectReason::UserClosed;
                    }
                },
                // While paused we stop reading; russh then stops widening the window
                // and the server waits.
                msg = read.wait(), if !paused => match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => waiting = data,
                    Some(ChannelMsg::ExitStatus { exit_status: s }) => exit_status = Some(s),
                    Some(_) => {}
                    None => {
                        break match ended.take() {
                            Some(r) if exit_status.is_none() || matches!(r, DisconnectReason::HostKeyChanged { .. }) => r,
                            _ => DisconnectReason::ServerClosed { exit_status },
                        };
                    }
                },
            }
            while !paused && !waiting.is_empty() {
                let out = decoder.decode(&waiting.split_to(piece_end(&waiting)));
                unacked.sent(out.len());
                ui.output(out);
                paused = unacked.full(FLOW_HIGH_WATER);
            }
        };
        let by_user = reason == DisconnectReason::UserClosed;
        // The tab first: a server that does not cooperate can draw out the rest until the
        // connection is cut.
        ui.closed(reason);
        hold.release();
        // russh does nothing else while a message waits for room in here.
        drop(read);
        if by_user {
            // What was typed last (an "exit") still goes out, with time left for the goodbye.
            let _ = tokio::time::timeout(END_GRACE / 2, &mut writer).await;
        }
        // It would wait for the server's permission to send also after the end.
        writer.abort();
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    });

    Ok(SshConnection { tx, info })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(message: &str) -> client::DisconnectReason<russh::Error> {
        let (message, lang_tag) = (message.to_string(), String::new());
        client::DisconnectReason::ReceivedDisconnect(client::RemoteDisconnectInfo {
            reason_code: Disconnect::ByApplication,
            message,
            lang_tag,
        })
    }

    fn error(message: &'static str) -> client::DisconnectReason<russh::Error> {
        client::DisconnectReason::Error(std::io::Error::other(message).into())
    }

    #[test]
    fn output_is_cut_between_characters() {
        for len in [0, 1, OUTPUT_PIECE] {
            assert_eq!(piece_end(&vec![0xb1; len]), len);
        }
        for c in ["a", "é", "–", "😀"] {
            for before in 0..4 {
                let text = "x".repeat(before) + &c.repeat(OUTPUT_PIECE);
                let end = piece_end(text.as_bytes());
                assert!(text.is_char_boundary(end) && (OUTPUT_PIECE - 3..=OUTPUT_PIECE).contains(&end), "{c} {before}: {end}");
            }
        }
        // No text at all: cut somewhere.
        assert_eq!(piece_end(&vec![0xb1; OUTPUT_PIECE + 1]), OUTPUT_PIECE);
    }

    #[test]
    fn a_reason_with_words_of_the_server_is_cut_and_on_one_line() {
        // A key exchange during the session: the error names the server's algorithms.
        let theirs = vec!["\u{E01}".repeat(80_000)];
        let kind = russh::AlgorithmKind::Kex;
        let kex = client::DisconnectReason::Error(russh::Error::NoCommonAlgo { kind, ours: vec!["curve25519".into()], theirs });
        for (reason, start) in [(kex, "No common Kex algorithm - ours: "), (received(&"\u{E01}".repeat(80_000)), "\u{E01}")] {
            let text = reason_text(reason);
            assert_eq!(text.chars().count(), REASON_MAX);
            assert!(text.starts_with(start) && text.ends_with('…'), "{text}");
        }
        let hidden = "\u{202E} idle\r\n\u{2028}time\tout,\u{3000}bye\u{200B}\u{0}\n";
        assert_eq!(reason_text(received(hidden)), "idle time out, bye");
        assert_eq!(reason_text(received("")), "");
        // RAK's own reasons come out whole, and those of the system: Windows writes them in its own
        // language, and the number at the end tells the most.
        let timed_out = "Ein Verbindungsversuch ist fehlgeschlagen, da die Gegenstelle nach einer bestimmten Zeitspanne \
                         nicht richtig reagiert hat, oder die hergestellte Verbindung war fehlerhaft, da der verbundene \
                         Host nicht reagiert hat. (os error 10060)";
        for own in [NOT_READING, "the server keeps opening channels", timed_out] {
            assert_eq!(reason_text(error(own)), own);
        }
    }
}
