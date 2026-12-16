//! Ping tab core: probes a host once per second, ICMP first with a TCP fallback.

mod icmp;
mod monitor;
pub mod run;
mod tcp;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub use icmp::icmp_echo;
pub use monitor::{Attempt, Mode, Monitor, Outcome, Probes, TcpResult};
pub use tcp::tcp_probe;

/// Timeout of each single probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// The real network probes against one resolved address and the session's port.
#[derive(Debug, Clone)]
pub struct NetProbes {
    pub addr: IpAddr,
    pub port: u16,
    /// The system refused an ICMP socket (Linux: this user's group is not in
    /// `net.ipv4.ping_group_range`).
    denied: Arc<AtomicBool>,
}

impl NetProbes {
    pub fn new(addr: IpAddr, port: u16) -> Self {
        Self {
            addr,
            port,
            denied: Arc::default(),
        }
    }
}

/// An ICMP error that means "not allowed here", not "no answer".
pub fn icmp_refused(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

impl Probes for NetProbes {
    fn icmp(&self) -> impl Future<Output = Option<Duration>> + Send {
        let addr = self.addr;
        let denied = self.denied.clone();
        async move {
            match tokio::task::spawn_blocking(move || icmp_echo(addr, PROBE_TIMEOUT)).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(e)) => {
                    if icmp_refused(&e) {
                        denied.store(true, Ordering::SeqCst);
                    }
                    None
                }
                Err(_) => None,
            }
        }
    }

    fn icmp_unavailable(&self) -> bool {
        self.denied.load(Ordering::SeqCst)
    }

    fn tcp(&self) -> impl Future<Output = TcpResult> + Send {
        tcp_probe(SocketAddr::new(self.addr, self.port), PROBE_TIMEOUT)
    }
}
