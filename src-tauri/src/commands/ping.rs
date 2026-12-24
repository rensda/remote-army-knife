//! Ping tabs.

use super::*;

/// Start pinging the session's host for a tab (replacing the tab's run, if any). Host and
/// port are read from the vault only now; the run itself never needs the vault again.
#[tauri::command(async)]
pub fn ping_start(
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: String,
    events: Channel<PingEvent>,
) -> Res<PingTargetDto> {
    let (host, port) = state.svc().ping_target(&session_id)?;
    let target = PingTargetDto { host, port };
    start_ping(&state, window.label(), tab_id, &target, move |e| {
        let _ = events.send(e);
    });
    Ok(target)
}

/// Tied to the calling window: closing it ends the run even if the tab never unmounts, also while
/// the command still waited for the service lock.
fn start_ping(state: &AppState, window: &str, tab: String, to: &PingTargetDto, send: impl Fn(PingEvent) + Send + 'static) {
    state.pings.start(window, tab, to.host.clone(), to.port, send);
    // Only now: a window that closes from here on finds the run.
    if !state.window_open(window) {
        state.pings.stop_window(window);
    }
}

/// Pause or resume the tab's ping. A tab without a run is left alone.
#[tauri::command(async)]
pub fn ping_pause(state: State<'_, AppState>, tab_id: String, paused: bool) -> Res<()> {
    state.pings.pause(&tab_id, paused);
    Ok(())
}

/// Tab closed: end its ping; no event follows.
#[tauri::command(async)]
pub fn ping_stop(state: State<'_, AppState>, tab_id: String) {
    state.pings.stop(&tab_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::*;

    #[tokio::test]
    async fn no_ping_starts_for_a_window_that_is_closed() {
        let (_dir, state) = state();
        let spec = TabWindowSpec { protocol: rm_vault::Protocol::Ssh, title: "h".into(), session_id: None, target: None, kind: None };
        let label = state.remember_tab_window(spec);
        let to = PingTargetDto { host: "127.0.0.1".into(), port: 22 };
        let runs = |tab: &str| state.pings.pause(tab, true);
        start_ping(&state, &label, "open".into(), &to, |_| {});
        assert!(runs("open"));
        state.close_window(&label);
        start_ping(&state, &label, "late".into(), &to, |_| {});
        assert!(!runs("open") && !runs("late"));
        start_ping(&state, "main", "main".into(), &to, |_| {});
        assert!(runs("main"));
        state.pings.stop_all();
    }
}
