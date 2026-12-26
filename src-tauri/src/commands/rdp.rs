//! RDP tabs.

use super::*;

/// Open (or re-open) the RDP connection of a tab. `width`/`height` are the tab size in CSS
/// pixels, `dpr` the `devicePixelRatio`. Frames arrive on `frames` (rectangle packets),
/// everything else on `events`. A reconnect of the same tab to the same target reuses the
/// password the tab already used (spec 6). `without_stored_secret` as in [`ssh_connect`]; then
/// nothing typed is saved to the session either.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn rdp_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    width: u32,
    height: u32,
    dpr: f64,
    frames: Channel<InvokeResponseBody>,
    events: Channel<RdpEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let place = state.reserve(&state.rdp, window.label(), &tab_id);
    let without_stored_secret = without_stored_secret.unwrap_or(false);
    let mut params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.rdp_params(id, without_stored_secret)?,
            (None, Some(q)) => svc.quick_rdp_params(&q.host, q.port, q.user)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    // macOS text input sources (TIS) must be queried on the main thread.
    #[cfg(target_os = "macos")]
    {
        let (layout_tx, layout_rx) = std::sync::mpsc::channel();
        let _ = app.run_on_main_thread(move || {
            let _ = layout_tx.send(crate::platform::keyboard_layout());
        });
        params.keyboard_layout = layout_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(0);
    }
    // Windows: GetKeyboardLayoutNameW answers for the calling thread, as before the port.
    #[cfg(not(target_os = "macos"))]
    {
        params.keyboard_layout = crate::platform::keyboard_layout();
    }
    // Reconnect: reuse what this tab logged in with, if the target is unchanged. The copy
    // goes with the attempt because starting it closes the tab's old entry. Declined target
    // (M5): nothing of it is used, nor kept.
    let carried = match without_stored_secret {
        true => TabCreds::default(),
        false => state.rdp.with(&tab_id, |t| t.creds.snapshot()).unwrap_or_default(),
    };
    let login_key = rdp_login_key(&params);
    if let Some((user, pw)) = carried_rdp_login(&carried, &params, without_stored_secret) {
        params.username = user;
        params.password = Some(pw);
    }
    let size = rdp_config::desktop_size(params.resolution, width, height, dpr);
    let scale = rdp_config::scale_factor(dpr);
    let fit = params.resolution == rm_vault::RdpResolution::Fit;
    let ui = Arc::new(TauriRdpUi {
        app: app.clone(),
        tab: tab_id,
        window: window.label().to_string(),
        session_id: params.session_id.clone(),
        prompts: state.rdp.prompts().clone(),
        events,
        asked: Default::default(),
    });
    let lock_app = app.clone();
    place.start_with_hook(
        async move {
            let address = AddressDto::new(&params.host, params.port, Some(&params.username));
            ui.send(RdpEvent::Connecting { address, vm: params.vm_id.clone() });
            let clip = params.clipboard.then(crate::rdp::clipboard::ClipQueue::default);
            let channels = rdp_config::channel_setup(clip.clone());
            let (c, login) = match rdp_connect_raw(&params, size, scale, ui.as_ref(), channels).await {
                Ok(v) => v,
                Err(e) => {
                    ui.send(RdpEvent::Error { code: e.code().to_string() });
                    return Ok::<_, ()>(tab_after_failure(&e, carried, params.session_id.clone()));
                }
            };
            // Declined target (M5): nothing typed there goes into the vault either.
            if let (true, false, Some(id), Some(pw)) = (login.save, without_stored_secret, &params.session_id, &login.password) {
                let vm = params.vm_id.as_deref();
                save_in_background(&app, |svc| svc.session_store_login(id, &params.host, params.port, None, vm, pw));
            }
            let creds = match login.password {
                Some(pw) => TabCreds::with_user(&params.host, params.port, &login_key, &login.username, pw),
                None => TabCreds::default(),
            };
            let d = c.result.desktop_size;
            let address = AddressDto::new(&params.host, params.port, Some(&login.username));
            ui.send(RdpEvent::Connected { width: d.width, height: d.height, cert: c.cert, address });
            let out: rdp_session::FrameOut = Box::new(move |p| {
                let _ = frames.send(InvokeResponseBody::Raw(p));
            });
            let ev = ui.clone();
            let clip = clip.map(|queue| rdp_session::ClipOpts { queue, local: Box::new(crate::rdp::clipboard::SystemClipboard) });
            let conn = rdp_session::run(c, out, Arc::new(move |e| ev.send(e)), rdp_session::SessionOpts { fit, clip });
            Ok(RdpTab { conn: Some(conn), session_id: params.session_id.clone(), creds })
        },
        |_| {},
        // Runs under the manager lock right after the entry is stored: a vault lock that
        // happened while connecting cannot be missed by `forget_credentials`.
        move |t: &RdpTab| {
            if !lock_app.state::<AppState>().svc().vault_status().unlocked {
                t.creds.clear();
            }
        },
    );
    Ok(())
}

/// Synchronous on purpose: Tauri runs these in order, so a move and the click after it
/// (or releaseAll and the next key) cannot overtake each other.
#[tauri::command]
pub fn rdp_input(state: State<'_, AppState>, tab_id: String, event: RdpInput) {
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.input(event)));
}

#[tauri::command(async)]
pub fn rdp_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.ack(bytes)));
}

/// The tab changed size (CSS pixels); only has an effect with resolution "fit" and a
/// server that supports DisplayControl.
#[tauri::command(async)]
pub fn rdp_resize(state: State<'_, AppState>, tab_id: String, width: u32, height: u32, dpr: f64) {
    let (w, h) = rdp_config::desktop_size(rm_vault::RdpResolution::Fit, width, height, dpr);
    let scale = rdp_config::scale_factor(dpr);
    state.rdp.with(&tab_id, |t| t.conn.as_ref().map(|c| c.resize(w, h, scale)));
}

/// Offer new local clipboard text to the server; see [`AppState::may_share_clipboard`]. Another
/// program may take its time to hand over its text, so this holds up neither a thread of the
/// runtime nor the lock of `rdp`, which every input needs.
#[tauri::command(async)]
pub fn rdp_clipboard_poll(app: AppHandle, window: tauri::Window, tab_id: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        if let Some(conn) = state.rdp.with(&tab_id, |t| t.conn.clone()).flatten() {
            conn.clipboard_poll(|| state.may_share_clipboard(crate::platform::window_focused(&window)));
        }
    });
}

/// Tab closed: end the session, cancel its questions, drop its credentials.
#[tauri::command(async)]
pub fn rdp_close(state: State<'_, AppState>, tab_id: String) {
    state.rdp.close(&tab_id);
}
