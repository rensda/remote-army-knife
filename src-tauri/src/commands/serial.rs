//! Serial tabs.

use super::*;

fn serial_not_connected() -> CommandError {
    CommandError::new("serial.not_connected")
}

/// The serial ports of this PC, for the picker.
#[tauri::command(async)]
pub fn serial_list_ports(state: State<'_, AppState>) -> Vec<crate::dto::PortInfoDto> {
    state.svc().serial_list_ports().into_iter().map(Into::into).collect()
}

/// This PC's port for a serial session (`None`: not chosen yet), for the session editor.
#[tauri::command(async)]
pub fn serial_get_port(state: State<'_, AppState>, session_id: String) -> Res<Option<String>> {
    state.svc().serial_get_port(&session_id)
}

/// Remember this PC's port for a session: only `settings.json`, never the vault.
#[tauri::command(async)]
pub fn serial_set_port(state: State<'_, AppState>, session_id: String, port: String) -> Res<()> {
    state.svc().serial_set_port(&session_id, &port)
}

/// Open (or re-open) the serial line of a tab. Same channels as `telnet_connect`; no port
/// for this PC yet: `serial.port_needed`, the UI shows the picker.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn serial_connect(
    state: State<'_, AppState>,
    tab_id: String,
    session_id: String,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
) -> Res<()> {
    let _ = (cols, rows); // a serial line has no window size
    let params = state.svc().serial_params(&session_id)?;
    let ui = Arc::new(TauriTermUi { events, data });
    ui.send(SshEvent::Connecting);
    let ui2 = ui.clone();
    state.serial.start(
        tab_id,
        async move {
            let conn = serial_connect_raw(params, ui.clone()).await?;
            Ok(SerialTab { conn, session_id })
        },
        move |e: SerialError| ui2.send(SshEvent::Error { code: e.code().to_string() }),
    );
    Ok(())
}

#[tauri::command(async)]
pub fn serial_input(state: State<'_, AppState>, tab_id: String, data: String) {
    state.serial.with(&tab_id, |t| t.conn.input(data.into_bytes()));
}

#[tauri::command(async)]
pub fn serial_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.serial.with(&tab_id, |t| t.conn.ack(bytes));
}

#[tauri::command(async)]
pub fn serial_close(state: State<'_, AppState>, tab_id: String) {
    state.serial.close(&tab_id);
}

#[tauri::command(async)]
pub fn serial_send_break(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    state.serial.with(&tab_id, |t| t.conn.send_break()).ok_or_else(serial_not_connected)
}

/// Type the session's stored password (and Enter) on explicit request, like
/// `telnet_send_password` but without a target to confirm.
#[tauri::command(async)]
pub fn serial_send_password(state: State<'_, AppState>, tab_id: String) -> Res<()> {
    serial_send_password_in(&state, &tab_id)
}

/// The line end is added by the connection (the session's setting), not here.
fn serial_send_password_in(state: &AppState, tab_id: &str) -> Res<()> {
    let session_id = state.serial.with(tab_id, |t| t.session_id.clone()).ok_or_else(serial_not_connected)?;
    let password = state.svc().serial_password(&session_id)?;
    let bytes = Zeroizing::new(password.as_bytes().to_vec());
    state.serial.with(tab_id, move |t| t.conn.input_secret(bytes)).ok_or_else(serial_not_connected)
}

#[cfg(test)]
mod serial_password_tests {
    use super::*;
    use crate::dto::{AuthInput, AuthKind, SerialLineDto, SessionInput, SessionOptionsDto};
    use crate::serial::client::SerialConnection;
    use rm_vault::{KdfParams, LineEnd, Protocol};

    async fn sent(line_end: LineEnd) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
        state.svc().vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
        let id = state
            .svc()
            .session_save(SessionInput {
                id: None,
                folder_id: None,
                name: "console".into(),
                protocol: Protocol::Serial,
                host: String::new(),
                port: 0,
                username: None,
                favorite: false,
                notes: String::new(),
                auth: AuthInput {
                    kind: AuthKind::Password,
                    password: Some("pw".into()),
                    private_key: None,
                    passphrase: None,
                    credential_id: None,
                },
                options: SessionOptionsDto {
                    serial: Some(SerialLineDto { line_end, ..SerialLineDto::default() }),
                    ..SessionOptionsDto::default()
                },
                base_modified_ms: None,
                overwrite: false,
            })
            .unwrap();
        let (conn, take) = SerialConnection::detached(line_end);
        state.serial.start("tab".into(), async move { Ok::<_, ()>(SerialTab { conn, session_id: id }) }, |_| {});
        while state.serial.with("tab", |_| ()).is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        serial_send_password_in(&state, "tab").unwrap();
        let first = take().expect("one input");
        assert!(take().is_none());
        first
    }

    #[tokio::test]
    async fn password_gets_the_line_end_once() {
        assert_eq!(sent(LineEnd::Cr).await, b"pw\r");
        assert_eq!(sent(LineEnd::CrLf).await, b"pw\r\n");
    }
}
