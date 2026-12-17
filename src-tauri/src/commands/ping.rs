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
    // Tied to the calling window: closing it ends the run even if the tab never unmounts.
    state.pings.start(window.label(), tab_id, host.clone(), port, move |e| {
        let _ = events.send(e);
    });
    Ok(PingTargetDto { host, port })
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
