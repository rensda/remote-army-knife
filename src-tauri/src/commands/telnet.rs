//! Telnet tabs.

use super::*;

fn telnet_not_connected() -> CommandError {
    CommandError::new("telnet.not_connected")
}

/// Parameters of a stored session for a connect of its tab. The confirmation of the "unencrypted"
/// warning is checked under the same lock, so it is for exactly the address these name.
fn telnet_stored(
    svc: &VaultService,
    id: &str,
    (cols, rows): (u16, u16),
    without_stored_secret: bool,
    acknowledged: Option<&AddressDto>,
) -> Res<crate::telnet::client::TelnetParams> {
    let params = svc.telnet_params(id, cols, rows, without_stored_secret)?;
    svc.check_insecure_ack(id, acknowledged)?;
    Ok(params)
}

/// Open (or re-open) the Telnet connection of a tab. Same channels as `ssh_connect`.
/// No credentials are sent automatically (spec 7). A stored password asks already here (M5);
/// `without_stored_secret`: connect anyway, "send password" stays refused. `acknowledged`: the
/// address the user just confirmed in the "unencrypted" warning; without a confirmation for where
/// the session points now `session.insecure_unconfirmed` ([`VaultService::check_insecure_ack`]).
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn telnet_connect(
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
    acknowledged: Option<AddressDto>,
) -> Res<()> {
    let place = state.reserve(&state.telnet, window.label(), &tab_id);
    let params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => telnet_stored(&svc, id, (cols, rows), without_stored_secret.unwrap_or(false), acknowledged.as_ref())?,
            (None, Some(q)) => svc.quick_telnet_params(&q.host, q.port, cols, rows)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    let ui = Arc::new(TauriTermUi { events, data });
    let ui2 = ui.clone();
    place.start(
        async move {
            // Telnet itself logs nobody in: no user name.
            ui.send(SshEvent::Connecting { address: AddressDto::new(&params.host, params.port, None) });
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
    let (session_id, host, port) =
        state.telnet.with(&tab_id, |t| (t.session_id.clone(), t.host.clone(), t.port)).ok_or_else(telnet_not_connected)?;
    let session_id = session_id.ok_or_else(|| CommandError::new("telnet.no_password"))?;
    let password = state.svc().telnet_password(&session_id, &host, port)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    bytes.extend_from_slice(password.as_bytes());
    bytes.push(b'\r');
    // never echoed locally, kept in Zeroizing all the way to the socket
    state.telnet.with(&tab_id, move |t| t.conn.input_secret(bytes)).ok_or_else(telnet_not_connected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::{state, unencrypted_session};

    #[test]
    fn a_connect_goes_only_where_the_warning_was_confirmed() {
        let (dir, state) = state();
        let (id, shown) = unencrypted_session(&dir, &state, rm_vault::Protocol::Telnet);
        let connect = |shown: Option<&AddressDto>| {
            telnet_stored(&state.svc(), &id, (80, 24), false, shown).map(|p| (p.host, p.port)).map_err(|e| e.code)
        };
        let refused = Err("session.insecure_unconfirmed".to_string());
        // Never confirmed, then confirmed just now, which need not have been remembered yet.
        assert_eq!(connect(None), refused);
        assert_eq!(connect(Some(&shown)), Ok(("host.example".into(), 23)));
        assert_eq!(connect(Some(&AddressDto::new("old.example", 23, None))), refused, "changed while the warning was open");
        state.svc().session_ack_insecure(&id, &shown).unwrap();
        assert_eq!(connect(None), Ok(("host.example".into(), 23)));
    }
}
