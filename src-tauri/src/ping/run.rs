//! One ping run per tab: resolves the host, then makes one counted attempt per second and
//! hands each result to the tab. A run takes host and port once at start and never touches
//! the vault service afterwards, so it keeps running while the vault is locked.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::task::AbortHandle;
use tokio::time::{Interval, MissedTickBehavior};

use super::{Attempt, Mode, Monitor, NetProbes, Outcome, Probes};
use crate::dto::PingEvent;

/// One attempt per second.
const TICK: Duration = Duration::from_secs(1);

/// Runs until aborted: resolves `host` (again each tick until it resolves; the first address
/// is used), then makes one attempt per tick with the probes made by `probes` from the
/// resolved address (the registry passes the real network probes, tests inject fakes).
/// Nothing happens while `paused` is set.
pub(crate) async fn run_with<P>(
    host: String,
    port: u16,
    paused: Arc<AtomicBool>,
    send: impl Fn(PingEvent) + Send,
    probes: impl FnOnce(SocketAddr) -> P + Send,
) where
    P: Probes + Send + Sync,
{
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let addr = loop {
        next_tick(&mut ticks, &paused).await;
        let first = tokio::net::lookup_host((host.as_str(), port)).await.ok().and_then(|mut a| a.next());
        match first {
            Some(addr) => break addr,
            None => send(PingEvent::Unresolved { at_ms: now_ms() }),
        }
    };
    send(PingEvent::Resolved { ip: addr.ip().to_string() });
    let probes = probes(addr);
    let mut monitor = Monitor::new();
    let mut told_denied = false;
    loop {
        let attempt = monitor.tick(&probes).await;
        if !told_denied && probes.icmp_unavailable() {
            told_denied = true;
            send(PingEvent::IcmpDenied);
        }
        send(attempt_event(attempt, port, now_ms()));
        next_tick(&mut ticks, &paused).await;
    }
}

/// Waits for the next tick that is not paused.
async fn next_tick(ticks: &mut Interval, paused: &AtomicBool) {
    loop {
        ticks.tick().await;
        if !paused.load(Ordering::SeqCst) {
            return;
        }
    }
}

fn mode_name(m: Mode) -> String {
    match m {
        Mode::Icmp => "icmp",
        Mode::Tcp => "tcp",
    }
    .to_string()
}

/// The event of one counted attempt; `port` is named for TCP attempts only.
fn attempt_event(a: Attempt, port: u16, at_ms: i64) -> PingEvent {
    let (outcome, time) = match a.outcome {
        Outcome::Reply(d) => ("reply", Some(d)),
        Outcome::Refused(d) => ("refused", Some(d)),
        Outcome::Lost => ("lost", None),
    };
    PingEvent::Attempt {
        at_ms,
        method: mode_name(a.method),
        port: (a.method == Mode::Tcp).then_some(port),
        outcome: outcome.to_string(),
        ms: time.map(|d| d.as_secs_f64() * 1000.0),
        mode: mode_name(a.mode_after),
    }
}

/// Wall-clock time in milliseconds since the Unix epoch.
fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// A running ping of one tab.
struct PingRun {
    /// Label of the window that started it: closing that window ends the run.
    window: String,
    task: AbortHandle,
    paused: Arc<AtomicBool>,
    /// Cleared on stop, under its lock; every event is sent under the same lock, so no
    /// event follows a stop even while an attempt was in flight on another thread.
    live: Arc<Mutex<bool>>,
}

impl PingRun {
    fn stop(self) {
        *lock(&self.live) = false;
        self.task.abort();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The ping runs by tab id.
#[derive(Default)]
pub struct PingRuns(Mutex<HashMap<String, PingRun>>);

impl PingRuns {
    /// Start pinging `host`/`port` for `tab` of window `window`, replacing a run the tab
    /// already has.
    pub fn start(&self, window: &str, tab: String, host: String, port: u16, send: impl Fn(PingEvent) + Send + 'static) {
        self.start_with(window, tab, host, port, send, |a| NetProbes::new(a.ip(), a.port()));
    }

    /// [`Self::start`] with injected probes.
    pub(crate) fn start_with<P>(
        &self,
        window: &str,
        tab: String,
        host: String,
        port: u16,
        send: impl Fn(PingEvent) + Send + 'static,
        probes: impl FnOnce(SocketAddr) -> P + Send + 'static,
    ) where
        P: Probes + Send + Sync + 'static,
    {
        let paused = Arc::new(AtomicBool::new(false));
        let live = Arc::new(Mutex::new(true));
        let gate = live.clone();
        let gated = move |e| {
            let live = lock(&gate);
            if *live {
                send(e);
            }
        };
        // Under the map lock: two starts for one tab cannot leave a run nobody can stop.
        let mut runs = lock(&self.0);
        if let Some(old) = runs.remove(&tab) {
            old.stop();
        }
        let task = tokio::spawn(run_with(host, port, paused.clone(), gated, probes)).abort_handle();
        runs.insert(tab, PingRun { window: window.to_string(), task, paused, live });
    }

    /// Pause or resume the tab's run; `false` when the tab has none.
    pub fn pause(&self, tab: &str, paused: bool) -> bool {
        lock(&self.0).get(tab).map(|r| r.paused.store(paused, Ordering::SeqCst)).is_some()
    }

    /// End the tab's run; no event follows. Nothing happens when the tab has none.
    pub fn stop(&self, tab: &str) {
        let run = lock(&self.0).remove(tab);
        if let Some(r) = run {
            r.stop();
        }
    }

    /// The window `label` is gone (closed without its tabs unmounting): end every run it
    /// started; no event follows.
    pub fn stop_window(&self, label: &str) {
        let gone: Vec<PingRun> = {
            let mut runs = lock(&self.0);
            let tabs: Vec<String> = runs.iter().filter(|(_, r)| r.window == label).map(|(t, _)| t.clone()).collect();
            tabs.iter().filter_map(|t| runs.remove(t)).collect()
        };
        gone.into_iter().for_each(PingRun::stop);
    }

    /// Program exit: end every run.
    pub fn stop_all(&self) {
        let gone: Vec<PingRun> = lock(&self.0).drain().map(|(_, r)| r).collect();
        gone.into_iter().for_each(PingRun::stop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::PingEvent;
    use crate::ping::monitor::testing::FakeProbes;
    use crate::ping::TcpResult;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    /// A sink that records every event.
    fn sink() -> (Arc<Mutex<Vec<PingEvent>>>, impl Fn(PingEvent) + Send + Sync + 'static) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let e = events.clone();
        (events, move |ev| e.lock().unwrap().push(ev))
    }

    fn taken(events: &Mutex<Vec<PingEvent>>) -> Vec<PingEvent> {
        std::mem::take(&mut *events.lock().unwrap())
    }

    /// `(method, port, outcome, ms, mode)` of an attempt event.
    fn attempt(e: &PingEvent) -> (&str, Option<u16>, &str, Option<f64>, &str) {
        match e {
            PingEvent::Attempt { method, port, outcome, ms, mode, .. } => {
                (method.as_str(), *port, outcome.as_str(), *ms, mode.as_str())
            }
            other => panic!("not an attempt: {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_sends_resolved_then_attempts() {
        let (events, send) = sink();
        let probes = FakeProbes::icmp_script([Some(MS(2)), None, None, None]);
        probes.tcp_answers.lock().unwrap().push_back(TcpResult::Refused(Duration::from_micros(3500)));
        let task = tokio::spawn(run_with("127.0.0.1".into(), 22, Arc::default(), send, move |_| probes));
        tokio::time::sleep(MS(4500)).await;
        task.abort();
        let ev = taken(&events);
        assert_eq!(ev.len(), 6, "{ev:?}");
        assert_eq!(ev[0], PingEvent::Resolved { ip: "127.0.0.1".into() });
        assert_eq!(attempt(&ev[1]), ("icmp", None, "reply", Some(2.0), "icmp"));
        assert_eq!(attempt(&ev[2]), ("icmp", None, "lost", None, "icmp"));
        assert_eq!(attempt(&ev[3]), ("icmp", None, "lost", None, "icmp"));
        assert_eq!(attempt(&ev[4]), ("icmp", None, "lost", None, "tcp"));
        assert_eq!(attempt(&ev[5]), ("tcp", Some(22), "refused", Some(3.5), "tcp"));
    }

    #[tokio::test(start_paused = true)]
    async fn refused_icmp_is_reported_once_and_tcp_answers() {
        let (events, send) = sink();
        let probes = FakeProbes { icmp_denied: true, ..FakeProbes::default() };
        probes.tcp_answers.lock().unwrap().extend([TcpResult::Open(MS(3)), TcpResult::Open(MS(4))]);
        let task = tokio::spawn(run_with("127.0.0.1".into(), 22, Arc::default(), send, move |_| probes));
        tokio::time::sleep(MS(1500)).await;
        task.abort();
        let ev = taken(&events);
        assert_eq!(ev.len(), 4, "{ev:?}");
        assert_eq!(ev[0], PingEvent::Resolved { ip: "127.0.0.1".into() });
        assert_eq!(ev[1], PingEvent::IcmpDenied);
        assert_eq!(attempt(&ev[2]), ("tcp", Some(22), "reply", Some(3.0), "tcp"));
        assert_eq!(attempt(&ev[3]), ("tcp", Some(22), "reply", Some(4.0), "tcp"));
    }

    #[tokio::test(start_paused = true)]
    async fn unresolvable_host_sends_unresolved_each_tick_and_no_attempt() {
        let (events, send) = sink();
        let made = Arc::new(AtomicBool::new(false));
        let m = made.clone();
        let task = tokio::spawn(run_with("nonexistent.invalid".into(), 22, Arc::default(), send, move |_| {
            m.store(true, Ordering::SeqCst);
            FakeProbes::default()
        }));
        tokio::time::sleep(MS(2500)).await;
        task.abort();
        let ev = taken(&events);
        assert_eq!(ev.len(), 3, "one per tick: {ev:?}");
        assert!(ev.iter().all(|e| matches!(e, PingEvent::Unresolved { .. })), "{ev:?}");
        assert!(!made.load(Ordering::SeqCst), "no probe without an address");
    }

    #[tokio::test(start_paused = true)]
    async fn paused_run_sends_nothing() {
        let (events, send) = sink();
        let paused = Arc::new(AtomicBool::new(true));
        let task = tokio::spawn(run_with("127.0.0.1".into(), 22, paused.clone(), send, |_| FakeProbes::default()));
        tokio::time::sleep(MS(3500)).await;
        assert!(taken(&events).is_empty());
        // Resumed: it carries on at the next tick.
        paused.store(false, Ordering::SeqCst);
        tokio::time::sleep(MS(1000)).await;
        task.abort();
        let ev = taken(&events);
        assert_eq!(ev[0], PingEvent::Resolved { ip: "127.0.0.1".into() });
        assert_eq!(ev.len(), 2, "{ev:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn stopped_run_sends_nothing_more() {
        let runs = PingRuns::default();
        let (events, send) = sink();
        runs.start_with("main", "tab-1".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        tokio::time::sleep(MS(1500)).await;
        assert_eq!(taken(&events).len(), 3, "resolved and two attempts");
        runs.stop("tab-1");
        tokio::time::sleep(MS(5000)).await;
        assert!(taken(&events).is_empty());
        assert!(!runs.pause("tab-1", true), "the run is gone");
    }

    #[tokio::test(start_paused = true)]
    async fn pause_and_restart_through_the_registry() {
        let runs = PingRuns::default();
        let (old, send) = sink();
        runs.start_with("main", "tab-1".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        tokio::time::sleep(MS(500)).await;
        assert!(runs.pause("tab-1", true));
        taken(&old);
        tokio::time::sleep(MS(3000)).await;
        assert!(taken(&old).is_empty(), "paused");
        // A second start for the same tab replaces the old run.
        let (new, send) = sink();
        runs.start_with("main", "tab-1".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        tokio::time::sleep(MS(1500)).await;
        assert!(taken(&old).is_empty(), "the old run is stopped");
        assert_eq!(taken(&new).len(), 3);
        runs.stop("tab-1");
    }

    #[tokio::test(start_paused = true)]
    async fn stop_window_stops_only_that_windows_runs() {
        let runs = PingRuns::default();
        let (a1, send) = sink();
        runs.start_with("a", "tab-1".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        let (a2, send) = sink();
        runs.start_with("a", "tab-2".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        let (b, send) = sink();
        runs.start_with("b", "tab-3".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        tokio::time::sleep(MS(500)).await;
        runs.stop_window("a");
        taken(&a1);
        taken(&a2);
        taken(&b);
        tokio::time::sleep(MS(3000)).await;
        assert!(taken(&a1).is_empty(), "window a's first run is stopped");
        assert!(taken(&a2).is_empty(), "window a's second run is stopped");
        assert_eq!(taken(&b).len(), 3, "window b's run goes on");
        assert!(!runs.pause("tab-1", true) && !runs.pause("tab-2", true), "a's runs are gone");
        assert!(runs.pause("tab-3", false), "b's run is still there");
        runs.stop("tab-3");
    }

    #[tokio::test(start_paused = true)]
    async fn stop_all_stops_everything() {
        let runs = PingRuns::default();
        let (a, send) = sink();
        runs.start_with("a", "tab-1".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        let (b, send) = sink();
        runs.start_with("b", "tab-2".into(), "127.0.0.1".into(), 22, send, |_| FakeProbes::default());
        tokio::time::sleep(MS(500)).await;
        runs.stop_all();
        taken(&a);
        taken(&b);
        tokio::time::sleep(MS(3000)).await;
        assert!(taken(&a).is_empty() && taken(&b).is_empty());
        assert!(!runs.pause("tab-1", true) && !runs.pause("tab-2", true));
    }

    #[test]
    fn events_serialize_camel_case_with_kind() {
        let e = PingEvent::Attempt {
            at_ms: 5,
            method: "tcp".into(),
            port: Some(22),
            outcome: "refused".into(),
            ms: Some(1.5),
            mode: "tcp".into(),
        };
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            serde_json::json!({"kind": "attempt", "atMs": 5, "method": "tcp", "port": 22, "outcome": "refused", "ms": 1.5, "mode": "tcp"})
        );
        assert_eq!(
            serde_json::to_value(PingEvent::Unresolved { at_ms: 7 }).unwrap(),
            serde_json::json!({"kind": "unresolved", "atMs": 7})
        );
    }
}
