//! SSH tabs and known hosts.

use super::*;

/// Open (or re-open) the SSH connection of a tab. Progress, questions and errors arrive
/// on `events`, terminal output as raw UTF-8 on `data`. Needs an unlocked vault. A session
/// whose stored secret would go to a target this PC has not confirmed fails with
/// `session.target_unconfirmed { by, old, new }` (M5); `without_stored_secret` (the user
/// declined) connects without anything stored, the connection asks.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn ssh_connect(
    app: AppHandle,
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
) -> Res<()> {
    let place = state.reserve(&state.ssh, window.label(), &tab_id);
    let (params, known) = {
        let svc = state.svc();
        let params = match (&session_id, quick) {
            (Some(id), _) => svc.connect_params(id, cols, rows, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_params(&q.host, q.port, q.user, cols, rows)?,
            (None, None) => return Err(CommandError::invalid()),
        };
        (params, svc.known_hosts_raw()?)
    };
    let ui = Arc::new(TauriSshUi {
        app,
        tab: tab_id.clone(),
        window: window.label().to_string(),
        session_id,
        address: AddressDto::new(&params.host, params.port, Some(&params.username)),
        prompts: state.ssh.prompts().clone(),
        events,
        data: Some(data),
        timed_out: Default::default(),
    });
    let (host, port) = (params.host.clone(), params.port);
    let ui2 = ui.clone();
    let prompts = state.ssh.prompts().clone();
    place.start(
        async move {
            ui.send(SshEvent::Connecting { address: ui.address.clone() });
            connect(params, known, ui).await
        },
        move |e| {
            // A failed connect must never leave a question open.
            prompts.cancel_tab(&tab_id);
            ui2.report_error(&host, port, &e);
        },
    );
    Ok(())
}

#[tauri::command(async)]
pub fn ssh_input(state: State<'_, AppState>, tab_id: String, data: String) {
    // No touch(): xterm also sends automatic replies (cursor reports, focus events);
    // only real keyboard/mouse activity in the UI resets the auto-lock timer.
    state.ssh.input(&tab_id, data.into_bytes());
}

#[tauri::command(async)]
pub fn ssh_resize(state: State<'_, AppState>, tab_id: String, cols: u16, rows: u16) {
    state.ssh.resize(&tab_id, cols, rows);
}

#[tauri::command(async)]
pub fn ssh_close(state: State<'_, AppState>, tab_id: String) {
    state.ssh.close(&tab_id);
}

#[tauri::command(async)]
pub fn prompt_answer(state: State<'_, AppState>, prompt_id: u64, answer: PromptAnswer) -> bool {
    state.ssh.prompts().answer(prompt_id, answer)
}

#[tauri::command(async)]
pub fn known_hosts_list(state: State<'_, AppState>) -> Res<Vec<KnownHostDto>> {
    state.svc().known_hosts_list()
}

/// Delete a known host key. It belongs to the whole team, so the core asks in a native
/// dialog first (a script in the UI cannot confirm it); the lock is not held while it is
/// open. A vault that locked meanwhile fails the delete (`vault.locked`), and so does an entry
/// that is not the one the dialog showed any more (`input.invalid`). `false`: the user said no,
/// nothing changed.
#[tauri::command]
pub async fn known_host_delete(app: AppHandle, window: tauri::Window, state: State<'_, AppState>, id: String) -> Res<bool> {
    let shown = state.svc().known_host_question(&id)?;
    if !native_confirm(&app, Some(&window), known_host_delete_question(&shown), "Löschen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = handle.state::<AppState>();
        saving(&handle, &state, |svc| svc.known_host_delete(&shown))
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

#[tauri::command(async)]
pub fn ssh_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.ssh.ack(&tab_id, bytes);
}
