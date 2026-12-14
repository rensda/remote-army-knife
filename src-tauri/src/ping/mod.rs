//! Ping tab core: probes a host once per second, ICMP first with a TCP fallback.

mod monitor;

pub use monitor::{Attempt, Mode, Monitor, Outcome, Probes, TcpResult};
