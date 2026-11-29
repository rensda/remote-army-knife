//! "Over SSH tunnel" (spec 7): an SSH connection to a session from the vault, and in it a
//! `direct-tcpip` channel to the VNC target (host/port as seen from the SSH server). No
//! local port is opened; the channel is the VNC stream.

use std::sync::Arc;

use russh::client::Msg;
use russh::ChannelStream;
use rm_vault::KnownHost;

use super::client::{BoxFut, KeepAlive, VncError};
use crate::ssh::client::{establish, ConnectParams, Established, SshUi};

/// Keeps the SSH connection of a tunnel alive.
pub struct Tunnel {
    _ssh: Established,
}

/// Fresh list of known host keys (it may change between attempts when the user trusts one).
pub type KnownHosts = Arc<dyn Fn() -> Vec<KnownHost> + Send + Sync>;

/// Open the SSH connection and the channel to `host:port`.
pub async fn open(
    ssh: &ConnectParams,
    known: Vec<KnownHost>,
    ui: Arc<dyn SshUi>,
    host: &str,
    port: u16,
) -> Result<(Tunnel, ChannelStream<Msg>), VncError> {
    let est = establish(ssh, known, ui).await.map_err(|e| VncError::Tunnel(e.code()))?;
    let channel = est
        .handle
        .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0)
        .await
        .map_err(|_| VncError::Tunnel("vnc.tunnel_failed"))?;
    Ok((Tunnel { _ssh: est }, channel.into_stream()))
}

/// Streams for [`super::client::connect`]: a new tunnel per attempt; the tunnel is the
/// session's [`KeepAlive`].
pub fn tunnel_factory(
    ssh: ConnectParams,
    known: KnownHosts,
    ui: Arc<dyn SshUi>,
    host: String,
    port: u16,
) -> impl FnMut() -> BoxFut<Result<(ChannelStream<Msg>, KeepAlive), VncError>> {
    move || {
        let (ssh, known, ui, host) = (ssh.clone(), known(), ui.clone(), host.clone());
        Box::pin(async move {
            let (tunnel, stream) = open(&ssh, known, ui, &host, port).await?;
            Ok((stream, Some(Box::new(tunnel) as Box<dyn std::any::Any + Send>)))
        })
    }
}
