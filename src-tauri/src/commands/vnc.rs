//! VNC tabs.

use super::*;

/// Connect over any stream (TCP or SSH tunnel) and start the session.
async fn vnc_open<S, F>(
    factory: F,
    params: &crate::vnc::VncParams,
    ui: Arc<TauriVncUi>,
    frames: Channel<InvokeResponseBody>,
) -> Result<(crate::vnc::client::VncConn, crate::vnc::client::Login, crate::vnc::proto::ServerInit), crate::vnc::client::VncError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    F: FnMut() -> crate::vnc::client::BoxFut<Result<(S, crate::vnc::client::KeepAlive), crate::vnc::client::VncError>>,
{
    let (h, login) = crate::vnc::client::connect(factory, params, ui.as_ref()).await?;
    let init = h.init.clone();
    let clipboard = params
        .clipboard
        .then(|| Box::new(crate::desktop::clipboard::SystemClipboard) as Box<dyn crate::desktop::clipboard::LocalClipboard>);
    let ev = ui.clone();
    let conn = crate::vnc::client::run(
        h,
        Box::new(move |p| {
            let _ = frames.send(InvokeResponseBody::Raw(p));
        }),
        Arc::new(move |e| ev.send(e)),
        crate::vnc::client::VncOpts {
            view_only: params.view_only,
            clipboard,
            frame_high_water: crate::desktop::frames::FRAME_HIGH_WATER,
        },
    );
    Ok((conn, login, init))
}

/// Open (or re-open) the VNC connection of a tab, directly or through the session's SSH
/// tunnel. Questions of the tunnel's SSH login arrive on `tunnel_events` as `SshEvent`s. The
/// tunnel's session is checked as well (M5); `without_stored_secret` as in [`ssh_connect`], for both.
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn vnc_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    frames: Channel<InvokeResponseBody>,
    events: Channel<VncEvent>,
    tunnel_events: Channel<SshEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let without_stored_secret = without_stored_secret.unwrap_or(false);
    let mut params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => svc.vnc_params(id, without_stored_secret)?,
            (None, Some(q)) => svc.quick_vnc_params(&q.host, q.port)?,
            (None, None) => return Err(CommandError::invalid()),
        }
    };
    // Reconnect: reuse the password this tab used, if the target and the route (tunnel) are
    // unchanged. The copy goes with the attempt because starting it closes the tab's old
    // entry. Declined target (M5): nothing of it is used, nor kept.
    let carried = match without_stored_secret {
        true => TabCreds::default(),
        false => state.vnc.with(&tab_id, |t| t.creds.snapshot()).unwrap_or_default(),
    };
    if let Some(pw) = carried_vnc_password(&carried, &params, without_stored_secret) {
        params.password = Some(pw);
    }
    let route = vnc_route(&params);
    let prompts = state.vnc.prompts().clone();
    let ui = Arc::new(TauriVncUi { tab: tab_id.clone(), prompts: prompts.clone(), events });
    let window = window.label().to_string();
    ui.send(VncEvent::Connecting);
    let lock_app = app.clone();
    state.vnc.start_with_hook(
        tab_id.clone(),
        async move {
            let opened = match params.tunnel.clone() {
                None => {
                    vnc_open(crate::vnc::client::tcp_factory(params.host.clone(), params.port), &params, ui.clone(), frames).await
                }
                Some(ssh) => {
                    let ssh_ui = Arc::new(TauriSshUi {
                        app: app.clone(),
                        tab: tab_id.clone(),
                        window,
                        session_id: params.tunnel_session_id.clone(),
                        target: (ssh.host.clone(), ssh.port),
                        prompts,
                        events: tunnel_events,
                        data: None,
                        timed_out: Default::default(),
                    });
                    let known_app = app.clone();
                    let known: crate::vnc::tunnel::KnownHosts =
                        Arc::new(move || known_app.state::<AppState>().svc().known_hosts_raw().unwrap_or_default());
                    let factory = crate::vnc::tunnel::tunnel_factory(
                        ssh,
                        known,
                        ssh_ui,
                        params.host.clone(),
                        params.port,
                        crate::vnc::client::TCP_TIMEOUT,
                    );
                    vnc_open(factory, &params, ui.clone(), frames).await
                }
            };
            let (conn, login, init) = match opened {
                Ok(v) => v,
                Err(e) => {
                    ui.send(VncEvent::Error { code: e.code().to_string() });
                    return Ok::<_, ()>(vnc_tab_after_failure(&e, carried, params.session_id.clone()));
                }
            };
            // Declined target (M5): nothing typed there goes into the vault either.
            if let (true, false, Some(id), Some(pw)) = (login.save, without_stored_secret, &params.session_id, &login.password) {
                let tunnel = params.tunnel_session_id.as_deref();
                save_in_background(&app, |svc| svc.session_store_login(id, &params.host, params.port, tunnel, pw));
            }
            let creds = match login.password {
                Some(pw) => TabCreds::new(&params.host, params.port, &route, pw),
                None => TabCreds::default(),
            };
            ui.send(VncEvent::Connected {
                width: init.width,
                height: init.height,
                name: init.name,
                encrypted: params.tunnel.is_some(),
                tunnel: params.tunnel_name.clone(),
            });
            Ok(VncTab { conn: Some(conn), session_id: params.session_id.clone(), creds })
        },
        |_| {},
        // Under the manager lock, right after storing: a vault lock during connect is caught.
        move |t: &VncTab| {
            if !lock_app.state::<AppState>().svc().vault_status().unlocked {
                t.creds.clear();
            }
        },
    );
    Ok(())
}

/// Synchronous on purpose: inputs keep their order.
#[tauri::command]
pub fn vnc_input(state: State<'_, AppState>, tab_id: String, event: crate::vnc::client::VncInput) {
    state.vnc.with(&tab_id, |t| t.conn.as_ref().map(|c| c.input(event)));
}

#[tauri::command(async)]
pub fn vnc_ack(state: State<'_, AppState>, tab_id: String, bytes: usize) {
    state.vnc.with(&tab_id, |t| t.conn.as_ref().map(|c| c.ack(bytes)));
}

/// Offer new local clipboard text to the server; see [`AppState::may_share_clipboard`].
#[tauri::command(async)]
pub fn vnc_clipboard_poll(window: tauri::Window, state: State<'_, AppState>, tab_id: String) {
    if !state.may_share_clipboard(crate::platform::window_focused(&window)) {
        return;
    }
    // Not under the lock of `vnc`, which every input needs: another program may take its time
    // to hand over its clipboard text.
    if let Some(conn) = state.vnc.with(&tab_id, |t| t.conn.clone()).flatten() {
        conn.clipboard_poll();
    }
}

/// Tab closed: end the session (and its tunnel), cancel questions, drop the password.
#[tauri::command(async)]
pub fn vnc_close(state: State<'_, AppState>, tab_id: String) {
    state.vnc.close(&tab_id);
}
