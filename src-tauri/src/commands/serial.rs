//! Serial tabs.

use super::*;
use crate::serial::ports::{port_state, PortState, PORT_NAME_MAX};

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

/// Text of the core's own question before RAK uses a port that is not in its list (German,
/// English): the name as given, the device behind it, and what it is if RAK can tell. It does not
/// say that the system knows no such port: the list leaves some out (`rfcomm0`, macOS `tty.*`).
/// And it speaks of the name: the device behind a link may well be in the list.
pub fn serial_port_question(port: &str, device: Option<&str>, terminal: bool) -> String {
    let name = |s: &str| dialog_text(s, PORT_NAME_MAX);
    let mut shown = name(port);
    if let Some(device) = device.filter(|d| *d != port) {
        shown.push_str(&format!("\n(= {})", name(device)));
    }
    let (mut de, mut en) = (String::new(), String::new());
    if terminal {
        de.push_str(" Es ist ein Terminal, meist das Fenster eines anderen Programms: RAK kann dort mitlesen und hineinschreiben.");
        en.push_str(" It is a terminal, usually the window of another program: RAK can read along and type there.");
    }
    if device.is_none() {
        de.push_str(" Zurzeit ist dort kein Gerät.");
        en.push_str(" There is no device at the moment.");
    }
    format!(
        "Diesen Anschluss als serielle Schnittstelle öffnen?\n{shown}\n\nDieser Name steht nicht in RAKs Liste \
         der seriellen Schnittstellen.{de} Nur zustimmen, wenn Sie ihn selbst gewählt haben.\n\nOpen this as a serial port?\n{shown}\n\n\
         This name is not in RAK's list of serial ports.{en} Only agree if you chose it yourself."
    )
}

/// What to do with a port this PC has not approved yet.
#[derive(Debug, PartialEq, Eq)]
enum PortStep {
    Approve,
    Ask(String),
    /// Error code.
    Refuse(&'static str),
}

/// `connecting`: the port was saved before RAK asked (up to 1.9.3), and a tab connects now.
/// Nothing there then is an unplugged adapter: no question, the UI shows the picker as ever.
fn port_step(port: &str, state: &PortState, connecting: bool) -> PortStep {
    match state {
        PortState::Listed => PortStep::Approve,
        PortState::NoDevice => PortStep::Refuse(if connecting { "serial.port_needed" } else { "input.invalid" }),
        PortState::Unlisted { device: None, .. } if connecting => PortStep::Refuse("serial.not_found"),
        PortState::Unlisted { device, terminal } => PortStep::Ask(serial_port_question(port, device.as_deref(), *terminal)),
    }
}

/// Approve `port` for this PC ([`VaultService::serial_approve_port`]): one the system lists at
/// once, any other only after a native question, so a script in the UI cannot name another
/// terminal of the user. `false`: the user said no, nothing changed.
async fn approve_port(app: &AppHandle, window: &tauri::Window, port: String, connecting: bool) -> Res<bool> {
    let (handle, name) = (app.clone(), port.clone());
    // The lock is not held while the path is looked up (it may be on a slow drive).
    let state = tauri::async_runtime::spawn_blocking(move || {
        let listed = handle.state::<AppState>().svc().serial_list_ports();
        port_state(&name, &listed)
    })
    .await
    .map_err(|_| CommandError::new("serial.io"))?;
    match port_step(&port, &state, connecting) {
        PortStep::Approve => {}
        PortStep::Refuse(code) => return Err(CommandError::new(code)),
        PortStep::Ask(question) => {
            if !native_confirm(app, Some(window), question, "Verwenden", "Abbrechen").await {
                return Ok(false);
            }
        }
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || handle.state::<AppState>().svc().serial_approve_port(&port))
        .await
        .map_err(|_| CommandError::new("vault.io"))?;
    Ok(true)
}

/// Remember this PC's port for a session: only `settings.json`, never the vault. macOS and
/// Linux: a port the system does not list needs a yes to the core's own question
/// ([`approve_port`]). `false`: the user said no, nothing changed.
#[tauri::command]
pub async fn serial_set_port(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    session_id: String,
    port: String,
) -> Res<bool> {
    let unapproved = state.svc().serial_port_to_approve(&session_id, Some(&port))?;
    if let Some(p) = unapproved {
        if !approve_port(&app, &window, p, false).await? {
            return Ok(false);
        }
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || handle.state::<AppState>().svc().serial_set_port(&session_id, &port))
        .await
        .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// Open (or re-open) the serial line of a tab. Same channels as `telnet_connect`; no port
/// for this PC yet: `serial.port_needed`, the UI shows the picker. The same, as an event, when
/// the user says no to the question about a saved port ([`approve_port`]).
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn serial_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: String,
    cols: u16,
    rows: u16,
    data: Channel<InvokeResponseBody>,
    events: Channel<SshEvent>,
) -> Res<()> {
    let _ = (cols, rows); // a serial line has no window size
    let place = state.reserve(&state.serial, window.label(), &tab_id);
    let unapproved = state.svc().serial_port_to_approve(&session_id, None)?;
    // Nothing to ask: a missing port is the answer of the command itself.
    let ready = if unapproved.is_none() { Some(state.svc().serial_params(&session_id)?) } else { None };
    let ui = Arc::new(TauriTermUi { events, data });
    let ui2 = ui.clone();
    place.start(
        async move {
            let connecting = |port: &str| SshEvent::Connecting { address: AddressDto::new(port, 0, None) };
            ui.send(connecting(unapproved.as_deref().or(ready.as_ref().map(|p| p.port.as_str())).unwrap_or_default()));
            // Asked as part of the connect: closing the tab ends it, and a yes given after that
            // opens nothing.
            if let Some(p) = unapproved {
                if !approve_port(&app, &window, p, true).await? {
                    return Err(CommandError::new("serial.port_needed"));
                }
            }
            let params = match ready {
                Some(params) => params,
                None => {
                    let params = app.state::<AppState>().svc().serial_params(&session_id)?;
                    // Another port may have been chosen while the question was open.
                    ui.send(connecting(&params.port));
                    params
                }
            };
            let conn = serial_connect_raw(params, ui.clone()).await.map_err(|e| CommandError::new(e.code()))?;
            Ok(SerialTab { conn, session_id })
        },
        move |e: CommandError| ui2.send(SshEvent::Error { code: e.code }),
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
                shown: None,
                picked_jump: None,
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

#[cfg(test)]
mod port_question_tests {
    use super::*;

    fn unlisted(device: Option<&str>, terminal: bool) -> PortState {
        PortState::Unlisted { device: device.map(Into::into), terminal }
    }

    #[test]
    fn a_port_the_system_does_not_list_needs_a_question() {
        for connecting in [false, true] {
            assert_eq!(port_step("/dev/ttyUSB0", &PortState::Listed, connecting), PortStep::Approve);
            let step = port_step("/dev/rfcomm0", &unlisted(Some("/dev/rfcomm0"), false), connecting);
            assert!(matches!(step, PortStep::Ask(q) if q.contains("\n/dev/rfcomm0\n")), "connecting: {connecting}");
        }
        // Chosen while the adapter is unplugged: a question. Saved before the update: the
        // picker opens as it did, there is nothing to open.
        let missing = unlisted(None, false);
        assert!(matches!(port_step("/dev/ttyUSB1", &missing, false), PortStep::Ask(_)));
        assert_eq!(port_step("/dev/ttyUSB1", &missing, true), PortStep::Refuse("serial.not_found"));
        assert_eq!(port_step("/etc/passwd", &PortState::NoDevice, false), PortStep::Refuse("input.invalid"));
        assert_eq!(port_step("/etc/passwd", &PortState::NoDevice, true), PortStep::Refuse("serial.port_needed"));
    }

    #[test]
    fn the_question_names_the_port_the_device_and_a_terminal() {
        assert_eq!(
            serial_port_question("/dev/serial/by-id/usb-FTDI", Some("/dev/ttyUSB0"), false),
            "Diesen Anschluss als serielle Schnittstelle öffnen?\n/dev/serial/by-id/usb-FTDI\n(= /dev/ttyUSB0)\n\n\
             Dieser Name steht nicht in RAKs Liste der seriellen Schnittstellen. Nur zustimmen, wenn Sie ihn selbst gewählt haben.\n\n\
             Open this as a serial port?\n/dev/serial/by-id/usb-FTDI\n(= /dev/ttyUSB0)\n\n\
             This name is not in RAK's list of serial ports. Only agree if you chose it yourself."
        );
        let q = serial_port_question("/dev/pts/3", Some("/dev/pts/3"), true);
        assert!(q.contains("\n/dev/pts/3\n\n") && !q.contains("(="), "{q}");
        assert!(q.contains("Es ist ein Terminal") && q.contains("It is a terminal"), "{q}");
        assert!(!q.contains("kein Gerät"), "{q}");
        let q = serial_port_question("/dev/ttyUSB1", None, false);
        assert!(q.contains("kein Gerät") && q.contains("no device") && !q.contains("Terminal"), "{q}");
        // The device's name is not the UI's, but nobody reorders the question with it either.
        assert!(!serial_port_question("/dev/a", Some("/dev/\u{202E}b"), false).contains('\u{202E}'));
    }
}
