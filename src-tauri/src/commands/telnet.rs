//! Telnet tabs.

use super::*;

fn telnet_not_connected() -> CommandError {
    CommandError::new("telnet.not_connected")
}

/// Open (or re-open) the Telnet connection of a tab. Same channels as `ssh_connect`.
/// No credentials are sent automatically (spec 7). A stored password asks already here (M5);
/// `without_stored_secret`: connect anyway, "send password" stays refused.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn telnet_connect(
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.telnet_params(id, cols, rows, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_telnet_params(&q.host, q.port, cols, rows)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    let ui = Arc::new(TauriTermUi { events, data });
    ui.send(SshEvent::Connecting);
    let ui2 = ui.clone();
    state.telnet.start(
        tab_id,
        async move {
            let (host, port) = (params.host.clone(), params.port);
            let conn = telnet_connect_raw(params, ui.clone()).await?;
            Ok(TelnetTab { conn, session_id, host, port })
        },
        move |e: TelnetError| ui2.send(SshEvent::Error { code: e.code().to_string() }),
    );
    Ok(())
}

#[tauri::command(async)]
pub fn telnet_input(state: State<'_, AppState>, tab_id: String, data: String) {
    state.telnet.with(&tab_id, |t| t.conn.input(data.into_bytes()));
}

#[tauri::command(async)]
pub fn telnet_resize(state: State<'_, AppState>, tab_id: String, cols: u16, rows: u16) {
    state.telnet.with(&tab_id, |t| t.conn.resize(cols, rows));
}

#[tauri::command(async)]
pub fn telnet_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.telnet.with(&tab_id, |t| t.conn.ack(bytes));
}

#[tauri::command(async)]
pub fn telnet_close(state: State<'_, AppState>, tab_id: String) {
    state.telnet.close(&tab_id);
}

/// Type the session's stored password (and Enter) — only on the user's explicit request.
/// The password goes from the vault straight to the connection, never through the UI.
#[tauri::command(async)]
pub fn telnet_send_password(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    let (session_id, host, port) = state
        .telnet
        .with(&tab_id, |t| (t.session_id.clone(), t.host.clone(), t.port))
        .ok_or_else(telnet_not_connected)?;
    let session_id = session_id.ok_or_else(|| CommandError::new("telnet.no_password"))?;
    let password = state.svc().telnet_password(&session_id, &host, port)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    bytes.extend_from_slice(password.as_bytes());
    bytes.push(b'\r');
    // never echoed locally, kept in Zeroizing all the way to the socket
    state
        .telnet
        .with(&tab_id, move |t| t.conn.input_secret(bytes))
        .ok_or_else(telnet_not_connected)
}
