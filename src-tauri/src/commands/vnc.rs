//! VNC tabs.

use super::*;

/// Connect over any stream (TCP or SSH tunnel), tell the tab and start the session. In this
/// order: a session may end at once, and its end has to be the last thing the tab hears.
async fn vnc_open<S, F>(
    factory: F,
    params: &crate::vnc::VncParams,
    ui: Arc<TauriVncUi>,
    frames: Channel<InvokeResponseBody>,
) -> Result<(crate::vnc::client::VncConn, crate::vnc::client::Login), crate::vnc::client::VncError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    F: FnMut() -> crate::vnc::client::BoxFut<Result<(S, crate::vnc::client::KeepAlive), crate::vnc::client::VncError>>,
{
    let (h, login) = crate::vnc::client::connect(factory, params, ui.as_ref()).await?;
    ui.send(VncEvent::Connected {
        width: h.init.width,
        height: h.init.height,
        name: h.init.name.clone(),
        encrypted: params.tunnel.is_some(),
        tunnel: params.tunnel_name.clone(),
    });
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
    Ok((conn, login))
}

/// Parameters of a stored session for a connect of its tab: like [`telnet_stored`], but through a
/// tunnel nothing is unencrypted and nothing to confirm.
fn vnc_stored(
    svc: &VaultService,
    id: &str,
    without_stored_secret: bool,
    acknowledged: Option<&AddressDto>,
) -> Res<crate::vnc::VncParams> {
    let params = svc.vnc_params(id, without_stored_secret)?;
    if params.tunnel.is_none() {
        svc.check_insecure_ack(id, acknowledged)?;
    }
    Ok(params)
}

/// Open (or re-open) the VNC connection of a tab, directly or through the session's SSH
/// tunnel. Questions of the tunnel's SSH login arrive on `tunnel_events` as `SshEvent`s. The
/// tunnel's session is checked as well (M5); `without_stored_secret` as in [`ssh_connect`], for both.
/// `acknowledged` as in [`telnet_connect`], for a connection without a tunnel.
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
    acknowledged: Option<AddressDto>,
) -> Res<()> {
    let place = state.reserve(&state.vnc, window.label(), &tab_id);
    let without_stored_secret = without_stored_secret.unwrap_or(false);
    let mut params = {
        let svc = state.svc();
        match (&session_id, quick) {
            (Some(id), _) => vnc_stored(&svc, id, without_stored_secret, acknowledged.as_ref())?,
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
    let lock_app = app.clone();
    place.start_with_hook(
        async move {
            ui.send(VncEvent::Connecting {
                address: AddressDto::new(&params.host, params.port, params.username.as_deref()),
                tunnel: params.tunnel.as_ref().map(|t| AddressDto::new(&t.host, t.port, Some(&t.username))),
            });
            let opened = match params.tunnel.clone() {
                None => {
                    vnc_open(crate::vnc::client::tcp_factory(params.host.clone(), params.port), &params, ui.clone(), frames).await
                }
                Some(ssh) => {
                    let ssh_ui = Arc::new(TauriSshUi {
                        app: app.clone(),
                        tab: tab_id,
                        window,
                        session_id: params.tunnel_session_id.clone(),
                        address: AddressDto::new(&ssh.host, ssh.port, Some(&ssh.username)),
                        prompts,
                        events: tunnel_events,
                        data: None,
                        timed_out: Default::default(),
                    });
                    let tunnel_ui = ssh_ui.clone();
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
                    let opened = vnc_open(factory, &params, ui.clone(), frames).await;
                    // Like an SSH tab: which key, and whether a colleague changed it in the vault.
                    if let Err(VncError::TunnelLogin(e @ SshError::HostKeyChanged { .. })) = &opened {
                        let at = &tunnel_ui.address;
                        tunnel_ui.report_error(&at.host, at.port, e);
                    }
                    opened
                }
            };
            let (conn, login) = match opened {
                Ok(v) => v,
                Err(e) => {
                    ui.send(VncEvent::Error { code: e.code().to_string() });
                    return Ok::<_, ()>(vnc_tab_after_failure(&e, carried, params.session_id.clone()));
                }
            };
            // Declined target (M5): nothing typed there goes into the vault either.
            if let (true, false, Some(id), Some(pw)) = (login.save, without_stored_secret, &params.session_id, &login.password) {
                let tunnel = params.tunnel_session_id.as_deref();
                save_in_background(&app, |svc| svc.session_store_login(id, &params.host, params.port, tunnel, None, pw));
            }
            let creds = match login.password {
                Some(pw) => TabCreds::new(&params.host, params.port, &route, pw),
                None => TabCreds::default(),
            };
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

/// Offer new local clipboard text to the server; see [`AppState::may_share_clipboard`]. Another
/// program may take its time to hand over its text, so this holds up neither a thread of the
/// runtime nor the lock of `vnc`, which every input needs.
#[tauri::command(async)]
pub fn vnc_clipboard_poll(app: AppHandle, window: tauri::Window, tab_id: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        if let Some(conn) = state.vnc.with(&tab_id, |t| t.conn.clone()).flatten() {
            conn.clipboard_poll(|| state.may_share_clipboard(crate::platform::window_focused(&window)));
        }
    });
}

/// Tab closed: end the session (and its tunnel), cancel questions, drop the password.
#[tauri::command(async)]
pub fn vnc_close(state: State<'_, AppState>, tab_id: String) {
    state.vnc.close(&tab_id);
}

#[cfg(test)]
mod open_tests {
    use super::*;
    use crate::vnc::client::KeepAlive;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// A server without a password that hangs up right after the handshake.
    fn short_lived_server() -> DuplexStream {
        let (client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let init = [&[0, 8, 0, 8][..], &[0; 16], &4u32.to_be_bytes(), b"test"].concat();
            server.write_all(&[b"RFB 003.008\n", &[1, 1, 0, 0, 0, 0][..], &init].concat()).await.unwrap();
            // version, security type, shared flag
            server.read_exact(&mut [0; 14]).await.unwrap();
        });
        client
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connected_comes_before_the_end() {
        let params = crate::vnc::VncParams {
            host: "h".into(),
            port: 5900,
            session_id: None,
            username: None,
            password: None,
            view_only: true,
            quality: rm_vault::VncQuality::High,
            clipboard: false,
            tunnel: None,
            tunnel_session_id: None,
            tunnel_name: None,
        };
        for _ in 0..1000 {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let events = Channel::new(move |e| {
                let InvokeResponseBody::Json(e) = e else { panic!("events are JSON") };
                let _ = tx.send(serde_json::from_str::<serde_json::Value>(&e).unwrap()["type"].as_str().unwrap().to_string());
                Ok(())
            });
            let ui = Arc::new(TauriVncUi { tab: "t".into(), prompts: Prompts::default(), events });
            let factory = || -> crate::vnc::client::BoxFut<_> { Box::pin(async { Ok((short_lived_server(), None as KeepAlive)) }) };
            let _conn = vnc_open(factory, &params, ui, Channel::new(|_| Ok(()))).await.unwrap();
            assert_eq!([rx.recv().await.unwrap(), rx.recv().await.unwrap()], ["connected", "error"]);
        }
    }
}

#[cfg(test)]
mod warning_tests {
    use super::*;
    use crate::commands::test_support::{session_input, state, unencrypted_session};
    use rm_vault::Protocol;

    #[test]
    fn a_connect_without_a_tunnel_goes_only_where_the_warning_was_confirmed() {
        let (dir, state) = state();
        let (id, shown) = unencrypted_session(&dir, &state, Protocol::Vnc);
        let connect = |id: &str, shown: Option<&AddressDto>| {
            vnc_stored(&state.svc(), id, false, shown).map(|p| (p.host, p.port)).map_err(|e| e.code)
        };
        let refused = Err("session.insecure_unconfirmed".to_string());
        assert_eq!(connect(&id, None), refused);
        assert_eq!(connect(&id, Some(&AddressDto::new("host.example", 5901, None))), refused);
        assert_eq!(connect(&id, Some(&shown)), Ok(("host.example".into(), 5900)));

        let ssh = state.svc().session_save(session_input(Protocol::Ssh)).unwrap();
        let mut tunnelled = session_input(Protocol::Vnc);
        tunnelled.options.vnc_tunnel = Some(ssh);
        let tunnelled = state.svc().session_save(tunnelled).unwrap();
        assert_eq!(connect(&tunnelled, None), Ok(("host.example".into(), 5900)), "nothing to confirm through a tunnel");
    }
}
