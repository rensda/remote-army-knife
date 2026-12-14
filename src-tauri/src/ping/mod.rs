//! Ping tab core: probes a host once per second, ICMP first with a TCP fallback.

mod icmp;
mod monitor;
pub mod run;
mod tcp;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub use icmp::icmp_echo;
pub use monitor::{Attempt, Mode, Monitor, Outcome, Probes, TcpResult};
pub use tcp::tcp_probe;

/// Timeout of each single probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// The real network probes against one resolved address and the session's port.
#[derive(Debug, Clone, Copy)]
pub struct NetProbes {
    pub addr: IpAddr,
    pub port: u16,
}

impl Probes for NetProbes {
    fn icmp(&self) -> impl Future<Output = Option<Duration>> + Send {
        let addr = self.addr;
        async move {
            tokio::task::spawn_blocking(move || icmp_echo(addr, PROBE_TIMEOUT))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
        }
    }

    fn tcp(&self) -> impl Future<Output = TcpResult> + Send {
        tcp_probe(SocketAddr::new(self.addr, self.port), PROBE_TIMEOUT)
    }
}
