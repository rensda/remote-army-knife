//! Connecting: TCP, key exchange with host-key check, authentication, PTY shell, and the
//! per-connection task that shuttles bytes between server and UI.

use std::fmt;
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
use crate::hostkeys::{self, HostKeyStatus};

/// Time allowed for TCP connect + key exchange.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Everything needed to connect. Holds the connection's own copy of the credentials
/// (wiped on drop), so it can keep running while the vault is locked. `Debug` is safe:
/// secrets inside `Auth` print as `Secret(***)`.
#[derive(Debug)]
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
}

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
    HostKeyChanged { old: String, new: String },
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub legacy: bool,
}

enum Cmd {
    Input(Vec<u8>),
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
    pub fn close(&self) {
        let _ = self.tx.send(Cmd::Close);
    }
    pub fn info(&self) -> ConnectionInfo {
        self.info
    }
}

pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    known: Vec<KnownHost>,
    ui: Arc<dyn SshUi>,
    /// Why the host key was refused, if it was.
    refusal: Arc<Mutex<Option<SshError>>>,
    /// Last transport error, for the disconnect reason.
    net_error: Arc<Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            // Host certificates are not supported (yet): refuse rather than guess.
            *self.refusal.lock().unwrap() = Some(SshError::HostKeyRejected);
            return Ok(false);
        };
        let algorithm = key.algorithm().to_string();
        let fp = hostkeys::fingerprint(key);
        match hostkeys::check(&self.known, &self.host, self.port, &algorithm, &fp) {
            HostKeyStatus::Trusted => Ok(true),
            HostKeyStatus::Changed { old_fingerprint } => {
                *self.refusal.lock().unwrap() = Some(SshError::HostKeyChanged { old: old_fingerprint, new: fp });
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
                if self.ui.host_key(q).await {
                    self.ui.host_key_trusted(&hostkeys::normalize_host(&self.host), self.port, &algorithm, &fp);
                    Ok(true)
                } else {
                    *self.refusal.lock().unwrap() = Some(SshError::HostKeyRejected);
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
        *self.net_error.lock().unwrap() = Some(msg);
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

/// Connect, verify the host key, authenticate and start a PTY shell.
pub async fn connect(p: ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<SshConnection, SshError> {
    let refusal = Arc::new(Mutex::new(None));
    let net_error = Arc::new(Mutex::new(None));
    let handler = ClientHandler {
        host: p.host.clone(),
        port: p.port,
        known,
        ui: ui.clone(),
        refusal: refusal.clone(),
        net_error: net_error.clone(),
    };
    let addr = (p.host.clone(), p.port);
    let connecting = client::connect(client_config(p.legacy), addr, handler);
    let mut handle: Handle<ClientHandler> = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Err(_) => return Err(SshError::Unreachable("timeout".into())),
        Ok(Err(e)) => return Err(refusal.lock().unwrap().take().unwrap_or_else(|| map_connect_error(e))),
        Ok(Ok(h)) => h,
    };

    auth::authenticate(&mut handle, &p, ui.as_ref()).await?;

    let channel = handle.channel_open_session().await.map_err(proto)?;
    channel
        .request_pty(false, "xterm-256color", u32::from(p.cols), u32::from(p.rows), 0, 0, &[])
        .await
        .map_err(proto)?;
    channel.request_shell(true).await.map_err(proto)?;

    let (tx, mut rx) = mpsc::unbounded_channel::<Cmd>();
    let (mut read, write) = channel.split();
    let charset = p.charset;
    tokio::spawn(async move {
        let mut decoder = Decoder::new(charset);
        let mut exit_status = None;
        let reason = loop {
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Input(b)) => {
                        let bytes = charset::encode(charset, &b);
                        if write.data(&bytes[..]).await.is_err() {
                            break DisconnectReason::Network(net_error.lock().unwrap().take().unwrap_or_default());
                        }
                    }
                    Some(Cmd::Resize(c, r)) => {
                        let _ = write.window_change(u32::from(c), u32::from(r), 0, 0).await;
                    }
                    Some(Cmd::Close) | None => {
                        let _ = write.close().await;
                        break DisconnectReason::UserClosed;
                    }
                },
                msg = read.wait() => match msg {
                    Some(ChannelMsg::Data { data }) => ui.output(decoder.decode(&data)),
                    Some(ChannelMsg::ExtendedData { data, .. }) => ui.output(decoder.decode(&data)),
                    Some(ChannelMsg::ExitStatus { exit_status: s }) => exit_status = Some(s),
                    Some(_) => {}
                    None => {
                        let err = net_error.lock().unwrap().take();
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
