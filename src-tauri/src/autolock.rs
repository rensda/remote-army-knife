//! Lock the vault after inactivity, on OS session lock and before suspend.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, Manager};

use crate::commands::AppState;
use crate::platform::{self, PlatformEvent};

/// How often the idle timer is checked.
const TICK: Duration = Duration::from_secs(5);

fn timeout(minutes: Option<u32>) -> Option<Duration> {
    minutes.filter(|m| *m > 0).map(|m| Duration::from_secs(u64::from(m) * 60))
}

pub fn should_lock(last_activity: Instant, now: Instant, minutes: Option<u32>) -> bool {
    timeout(minutes).is_some_and(|t| now.saturating_duration_since(last_activity) >= t)
}

pub fn remaining_secs(last_activity: Instant, now: Instant, minutes: Option<u32>) -> Option<u32> {
    let t = timeout(minutes)?;
    let left = t.saturating_sub(now.saturating_duration_since(last_activity));
    Some(left.as_secs() as u32)
}

/// Lock even when no vault is open: an unlock deriving its key right now must not install
/// it afterwards (the lock bumps the service's epoch).
fn lock_now(app: &AppHandle) {
    let state = app.state::<AppState>();
    let unlocked = state.svc().vault_status().unlocked;
    state.lock_vault();
    if unlocked {
        let _ = app.emit("vault-locked", ());
    }
}

fn check_idle(app: &AppHandle) {
    let state = app.state::<AppState>();
    // Only an open vault times out: the tick does not lock again and again while locked.
    let (unlocked, minutes) = {
        let svc = state.svc();
        (svc.vault_status().unlocked, svc.settings_get().autolock_minutes)
    };
    if unlocked && should_lock(state.last_activity(), Instant::now(), minutes) {
        lock_now(app);
    }
}

/// Start the idle timer thread and the OS lock/suspend watcher.
pub fn spawn(app: AppHandle) {
    let (tx, rx) = mpsc::channel::<PlatformEvent>();
    platform::spawn_session_watcher(tx);
    std::thread::spawn(move || loop {
        match rx.recv_timeout(TICK) {
            Ok(PlatformEvent::SessionLocked | PlatformEvent::Suspending) => lock_now(&app),
            Err(mpsc::RecvTimeoutError::Timeout) => check_idle(&app),
            // No watcher on this platform: keep the idle timer running on its own.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                std::thread::sleep(TICK);
                check_idle(&app);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mins(m: u64) -> Duration {
        Duration::from_secs(m * 60)
    }

    #[test]
    fn never_locks_when_disabled() {
        let t0 = Instant::now();
        assert!(!should_lock(t0, t0 + mins(600), None));
        assert_eq!(remaining_secs(t0, t0 + mins(600), None), None);
    }

    #[test]
    fn locks_after_timeout() {
        let t0 = Instant::now();
        assert!(!should_lock(t0, t0 + mins(14), Some(15)));
        assert!(should_lock(t0, t0 + mins(15), Some(15)));
    }

    #[test]
    fn remaining_counts_down_and_stops_at_zero() {
        let t0 = Instant::now();
        assert_eq!(remaining_secs(t0, t0 + Duration::from_secs(60), Some(15)), Some(840));
        assert_eq!(remaining_secs(t0, t0 + mins(20), Some(15)), Some(0));
    }

    #[test]
    fn zero_minutes_is_treated_as_never() {
        let t0 = Instant::now();
        assert!(!should_lock(t0, t0 + mins(60), Some(0)));
    }
}
