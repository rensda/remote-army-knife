//! Mode state machine of the ping tab (ICMP <-> TCP). It performs no network I/O of its
//! own: the probes are injected through [`Probes`], so the logic is testable without a network.

use std::future::Future;
use std::time::Duration;

/// ICMP attempts in a row without a reply before switching to TCP.
const SWITCH_AFTER_LOST: u8 = 3;
/// In TCP mode, every this many ticks an ICMP attempt is made first.
const ICMP_CHECK_EVERY: u32 = 30;

/// The probe method currently in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Icmp,
    Tcp,
}

/// Result of one TCP connect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpResult {
    /// Connection established after this time.
    Open(Duration),
    /// Actively refused (port closed): the host is reachable.
    Refused(Duration),
    /// Timeout or other error.
    Failed,
}

/// The network probes, one attempt each. Each call has its own 1 s timeout.
pub trait Probes {
    /// One ICMP echo; `None` when there was no reply.
    fn icmp(&self) -> impl Future<Output = Option<Duration>> + Send;
    /// One TCP connect to the session's port.
    fn tcp(&self) -> impl Future<Output = TcpResult> + Send;
    /// The system does not allow ICMP for this user at all (seen at an earlier `icmp`).
    fn icmp_unavailable(&self) -> bool {
        false
    }
}

/// Outcome of a counted attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Reply(Duration),
    /// TCP connection refused: counts as an answer.
    Refused(Duration),
    Lost,
}

/// One counted attempt: the method that produced it and the mode for the next tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub method: Mode,
    pub outcome: Outcome,
    pub mode_after: Mode,
}

/// Decides per tick which probe runs and when to switch modes.
#[derive(Debug)]
pub struct Monitor {
    mode: Mode,
    icmp_lost_in_row: u8,
    ticks_in_tcp: u32,
}

impl Default for Monitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor {
    pub fn new() -> Self {
        Self { mode: Mode::Icmp, icmp_lost_in_row: 0, ticks_in_tcp: 0 }
    }

    /// Runs one counted attempt.
    pub async fn tick(&mut self, p: &impl Probes) -> Attempt {
        match self.mode {
            Mode::Icmp => {
                let reply = p.icmp().await;
                if reply.is_none() && p.icmp_unavailable() {
                    // Not a lost ping: ICMP cannot be used here, so TCP answers this tick.
                    self.mode = Mode::Tcp;
                    self.ticks_in_tcp = 0;
                    self.icmp_lost_in_row = 0;
                    return self.tcp_attempt(p).await;
                }
                match reply {
                    Some(_) => self.icmp_lost_in_row = 0,
                    None => self.icmp_lost_in_row += 1,
                }
                if self.icmp_lost_in_row >= SWITCH_AFTER_LOST {
                    self.mode = Mode::Tcp;
                    self.ticks_in_tcp = 0;
                    self.icmp_lost_in_row = 0;
                }
                Attempt {
                    method: Mode::Icmp,
                    outcome: reply.map_or(Outcome::Lost, Outcome::Reply),
                    mode_after: self.mode,
                }
            }
            Mode::Tcp => {
                self.ticks_in_tcp += 1;
                if self.ticks_in_tcp.is_multiple_of(ICMP_CHECK_EVERY) && !p.icmp_unavailable() {
                    // Check tick: a reply counts and returns to ICMP; no reply is not counted.
                    if let Some(d) = p.icmp().await {
                        self.mode = Mode::Icmp;
                        return Attempt {
                            method: Mode::Icmp,
                            outcome: Outcome::Reply(d),
                            mode_after: Mode::Icmp,
                        };
                    }
                }
                self.tcp_attempt(p).await
            }
        }
    }

    async fn tcp_attempt(&self, p: &impl Probes) -> Attempt {
        let outcome = match p.tcp().await {
            TcpResult::Open(d) => Outcome::Reply(d),
            TcpResult::Refused(d) => Outcome::Refused(d),
            TcpResult::Failed => Outcome::Lost,
        };
        Attempt { method: Mode::Tcp, outcome, mode_after: Mode::Tcp }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Scripted probe answers plus call counters. An exhausted script answers "no reply".
    #[derive(Default)]
    pub(crate) struct FakeProbes {
        pub icmp_answers: Mutex<VecDeque<Option<Duration>>>,
        pub tcp_answers: Mutex<VecDeque<TcpResult>>,
        pub icmp_calls: AtomicU32,
        pub tcp_calls: AtomicU32,
        /// Answer like a system that refuses ICMP sockets.
        pub icmp_denied: bool,
    }

    impl FakeProbes {
        pub fn icmp_script(answers: impl IntoIterator<Item = Option<Duration>>) -> Self {
            Self { icmp_answers: Mutex::new(answers.into_iter().collect()), ..Self::default() }
        }
    }

    impl Probes for FakeProbes {
        async fn icmp(&self) -> Option<Duration> {
            self.icmp_calls.fetch_add(1, Ordering::SeqCst);
            self.icmp_answers.lock().unwrap().pop_front().flatten()
        }
        async fn tcp(&self) -> TcpResult {
            self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            self.tcp_answers.lock().unwrap().pop_front().unwrap_or(TcpResult::Failed)
        }
        fn icmp_unavailable(&self) -> bool {
            self.icmp_denied && self.icmp_calls.load(Ordering::SeqCst) > 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeProbes;
    use super::*;
    use std::sync::atomic::Ordering;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn assert_send<T: Send>(_: T) {}

    #[tokio::test]
    async fn refused_icmp_goes_to_tcp_at_once_without_a_lost_ping() {
        let p = FakeProbes { icmp_denied: true, ..FakeProbes::default() };
        p.tcp_answers.lock().unwrap().extend([TcpResult::Open(MS(4)), TcpResult::Refused(MS(2))]);
        let mut m = Monitor::new();
        assert_eq!(m.tick(&p).await, Attempt { method: Mode::Tcp, outcome: Outcome::Reply(MS(4)), mode_after: Mode::Tcp });
        assert_eq!(p.icmp_calls.load(Ordering::SeqCst), 1);
        // No further ICMP attempts, also not on the check ticks.
        for _ in 0..(ICMP_CHECK_EVERY * 2) {
            assert_eq!(m.tick(&p).await.method, Mode::Tcp);
        }
        assert_eq!(p.icmp_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn tick_future_is_send() {
        let p = FakeProbes::default();
        let mut m = Monitor::new();
        assert_send(m.tick(&p));
    }

    /// A monitor already in TCP mode (3 lost ICMP attempts consumed).
    async fn in_tcp(p: &FakeProbes) -> Monitor {
        let mut m = Monitor::new();
        for _ in 0..3 {
            m.tick(p).await;
        }
        m
    }

    #[tokio::test]
    async fn icmp_replies_stay_icmp() {
        let p = FakeProbes::icmp_script((0..5).map(|_| Some(MS(1))));
        let mut m = Monitor::new();
        for _ in 0..5 {
            let a = m.tick(&p).await;
            assert_eq!(a.method, Mode::Icmp);
            assert_eq!(a.outcome, Outcome::Reply(MS(1)));
        }
        assert_eq!(p.tcp_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn three_lost_icmp_switch_to_tcp() {
        let p = FakeProbes::default();
        let mut m = Monitor::new();
        for i in 1..=3 {
            let a = m.tick(&p).await;
            assert_eq!((a.method, a.outcome), (Mode::Icmp, Outcome::Lost));
            assert_eq!(a.mode_after, if i == 3 { Mode::Tcp } else { Mode::Icmp });
        }
        assert_eq!(m.tick(&p).await.method, Mode::Tcp);
    }

    #[tokio::test]
    async fn two_lost_then_reply_stays_icmp() {
        let p = FakeProbes::icmp_script([None, None, Some(MS(1)), None, None]);
        let mut m = Monitor::new();
        for _ in 0..5 {
            let a = m.tick(&p).await;
            assert_eq!(a.method, Mode::Icmp);
            assert_eq!(a.mode_after, Mode::Icmp);
        }
    }

    #[tokio::test]
    async fn tcp_mode_checks_icmp_every_30_ticks() {
        let p = FakeProbes::default();
        let mut m = in_tcp(&p).await;
        let icmp_before = p.icmp_calls.load(Ordering::SeqCst);
        for _ in 1..=29 {
            assert_eq!(m.tick(&p).await.method, Mode::Tcp);
        }
        assert_eq!(p.icmp_calls.load(Ordering::SeqCst), icmp_before);
        assert_eq!(p.tcp_calls.load(Ordering::SeqCst), 29);
        m.tick(&p).await;
        assert_eq!(p.icmp_calls.load(Ordering::SeqCst), icmp_before + 1);
    }

    #[tokio::test]
    async fn failed_icmp_check_is_not_counted() {
        let p = FakeProbes::default();
        let mut m = in_tcp(&p).await;
        for _ in 1..=29 {
            m.tick(&p).await;
        }
        p.tcp_answers.lock().unwrap().push_back(TcpResult::Open(MS(5)));
        let a = m.tick(&p).await;
        assert_eq!(
            a,
            Attempt { method: Mode::Tcp, outcome: Outcome::Reply(MS(5)), mode_after: Mode::Tcp }
        );
    }

    #[tokio::test]
    async fn answered_icmp_check_returns_to_icmp() {
        let p = FakeProbes::default();
        let mut m = in_tcp(&p).await;
        for _ in 1..=29 {
            m.tick(&p).await;
        }
        let tcp_before = p.tcp_calls.load(Ordering::SeqCst);
        p.icmp_answers.lock().unwrap().push_back(Some(MS(2)));
        let a = m.tick(&p).await;
        assert_eq!(
            a,
            Attempt { method: Mode::Icmp, outcome: Outcome::Reply(MS(2)), mode_after: Mode::Icmp }
        );
        assert_eq!(p.tcp_calls.load(Ordering::SeqCst), tcp_before);
        // Back in ICMP mode: the next tick probes ICMP.
        assert_eq!(m.tick(&p).await.method, Mode::Icmp);
    }

    #[tokio::test]
    async fn refused_counts_as_answer() {
        let p = FakeProbes::default();
        let mut m = in_tcp(&p).await;
        p.tcp_answers.lock().unwrap().extend([TcpResult::Refused(MS(3)), TcpResult::Failed]);
        assert_eq!(m.tick(&p).await.outcome, Outcome::Refused(MS(3)));
        assert_eq!(m.tick(&p).await.outcome, Outcome::Lost);
    }
}
