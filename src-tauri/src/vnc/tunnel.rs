//! "Over SSH tunnel" (spec 7): an SSH connection to a session from the vault, and in it a
//! `direct-tcpip` channel to the VNC target (host/port as seen from the SSH server). No
//! local port is opened; the channel is the VNC stream.

use std::sync::Arc;

use rm_vault::KnownHost;
use russh::client::Msg;
use russh::ChannelStream;

use super::client::{BoxFut, KeepAlive, VncError};
use crate::ssh::client::{establish, ConnectParams, Established, SshUi};

/// Fresh list of known host keys (it may change between attempts when the user trusts one).
pub type KnownHosts = Arc<dyn Fn() -> Vec<KnownHost> + Send + Sync>;

/// The [`KeepAlive`] of a session over a tunnel.
struct Tunnel {
    login: Arc<Established>,
    ui: Arc<dyn SshUi>,
}

/// The error of a session that ended because the SSH server of its tunnel came with another host key.
/// Of a session that was `running`, the SSH UI hears as well: it shows both keys.
pub(super) fn changed_key(keep: &KeepAlive, running: bool) -> Option<VncError> {
    let Tunnel { login, ui } = keep.as_ref()?.downcast_ref()?;
    let error = login.ended.changed_key()?;
    if let (true, Some(reason)) = (running, login.ended.take()) {
        ui.closed(reason);
    }
    Some(VncError::TunnelLogin(error))
}

/// Streams for [`super::client::connect`]. The SSH login happens once per connect; every
/// attempt (e.g. after a wrong VNC password) opens a new channel on the same connection,
/// which is the session's [`KeepAlive`]. Opening a channel waits at most `open_timeout`.
pub fn tunnel_factory(
    ssh: ConnectParams,
    known: KnownHosts,
    ui: Arc<dyn SshUi>,
    host: String,
    port: u16,
    open_timeout: std::time::Duration,
) -> impl FnMut() -> BoxFut<Result<(ChannelStream<Msg>, KeepAlive), VncError>> {
    let login: Arc<tokio::sync::Mutex<Option<Arc<Established>>>> = Arc::default();
    move || {
        let (ssh, known, ui, host, login) = (ssh.clone(), known.clone(), ui.clone(), host.clone(), login.clone());
        Box::pin(async move {
            let est = {
                let mut g = login.lock().await;
                match g.as_ref() {
                    Some(e) => e.clone(),
                    None => {
                        let e = Arc::new(establish(&ssh, known(), ui.clone()).await.map_err(VncError::TunnelLogin)?);
                        *g = Some(e.clone());
                        e
                    }
                }
            };
            let channel = tokio::time::timeout(
                open_timeout,
                est.handle.channel_open_direct_tcpip(host.as_str(), u32::from(port), "127.0.0.1", 0),
            )
            .await
            .map_err(|_| VncError::Timeout)?
            .map_err(|_| est.ended.changed_key().map_or(VncError::Tunnel("vnc.tunnel_failed"), VncError::TunnelLogin))?;
            Ok((channel.into_stream(), Some(Box::new(Tunnel { login: est, ui }) as Box<dyn std::any::Any + Send>)))
        })
    }
}
