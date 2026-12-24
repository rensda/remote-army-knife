//! File tabs (SFTP/SCP).

use super::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    /// Canonical path of the listed directory.
    pub path: String,
    pub entries: Vec<Entry>,
}

fn fs_err(e: FsError) -> CommandError {
    CommandError::new(e.code())
}

fn file_fs(state: &AppState, tab: &str) -> Res<Arc<dyn RemoteFs>> {
    state.files.with(tab, |s| s.fs.clone()).ok_or_else(not_connected)
}

fn file_queue(state: &AppState, tab: &str) -> Res<TransferQueue> {
    state.files.with(tab, |s| s.queue.clone()).ok_or_else(not_connected)
}

/// Every second: has the SSH connection gone away? Then tell the tab.
fn watch_connection(
    handle: Arc<russh::client::Handle<ClientHandler>>,
    net_error: Arc<std::sync::Mutex<Option<String>>>,
    ui: Arc<TauriSshUi>,
) -> tauri::async_runtime::JoinHandle<()> {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            if handle.is_closed() {
                let msg = net_error.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default();
                ui.closed(DisconnectReason::Network(msg));
                return;
            }
        }
    })
}

/// Open (or re-open) the file connection of a tab: SFTP, or SCP if the server has no
/// SFTP. Connection progress and questions arrive on `events` (like a terminal tab),
/// transfer progress and conflict questions on `transfers`. `without_stored_secret` as in
/// [`ssh_connect`].
#[allow(clippy::too_many_arguments)]
#[tauri::command(async)]
pub fn files_connect(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    session_id: Option<String>,
    quick: Option<QuickTargetDto>,
    events: Channel<SshEvent>,
    transfers: Channel<TransferEvent>,
    without_stored_secret: Option<bool>,
) -> Res<()> {
    let place = state.reserve(&state.files, window.label(), &tab_id);
    let (params, known) = {
        let svc = state.svc();
        let params = match (&session_id, quick) {
            (Some(id), _) => svc.connect_params(id, 80, 24, without_stored_secret.unwrap_or(false))?,
            (None, Some(q)) => svc.quick_params(&q.host, q.port, q.user, 80, 24)?,
            (None, None) => return Err(CommandError::invalid()),
        };
        (params, svc.known_hosts_raw()?)
    };
    let prompts = state.files.prompts().clone();
    let ui = Arc::new(TauriSshUi {
        app,
        tab: tab_id.clone(),
        window: window.label().to_string(),
        session_id,
        address: AddressDto::new(&params.host, params.port, Some(&params.username)),
        prompts: prompts.clone(),
        events,
        data: None,
        timed_out: Default::default(),
    });
    let (host, port) = (params.host.clone(), params.port);
    let ui2 = ui.clone();
    let prompts2 = prompts.clone();
    place.start(
        async move {
            ui.send(SshEvent::Connecting { address: ui.address.clone() });
            let conn = establish(&params, known, ui.clone()).await?;
            let fs = open_remote_fs(&conn).await.map_err(|e| SshError::Protocol(e.code().to_string()))?;
            let tui = Arc::new(TauriTransferUi { tab: tab_id, prompts, channel: transfers });
            let queue = TransferQueue::new(fs.clone(), tui);
            // Before the watcher, which reports the end.
            ui.send(SshEvent::Connected { legacy: params.legacy, mode: Some(fs.mode().as_str()) });
            let watcher = watch_connection(conn.handle.clone(), conn.net_error.clone(), ui.clone());
            Ok(FileSession { fs, queue, conn, watcher })
        },
        move |e| {
            prompts2.cancel_tab(&ui2.tab);
            ui2.report_error(&host, port, &e);
        },
    );
    Ok(())
}

#[tauri::command]
pub async fn files_list(state: State<'_, AppState>, tab_id: String, path: String) -> Res<Listing> {
    let fs = file_fs(&state, &tab_id)?;
    let p = if path.trim().is_empty() { "." } else { path.as_str() };
    let canonical = fs.canonicalize(p).await.map_err(fs_err)?;
    let entries = fs.list(&canonical).await.map_err(fs_err)?;
    Ok(Listing { path: canonical, entries })
}

#[tauri::command]
pub async fn files_mkdir(state: State<'_, AppState>, tab_id: String, dir: String, name: String) -> Res<()> {
    let target = child_path(&dir, &name)?;
    file_fs(&state, &tab_id)?.mkdir(&target).await.map_err(fs_err)
}

#[tauri::command]
pub async fn files_rename(state: State<'_, AppState>, tab_id: String, dir: String, from: String, to: String) -> Res<()> {
    let (a, b) = (child_path(&dir, &from)?, child_path(&dir, &to)?);
    file_fs(&state, &tab_id)?.rename(&a, &b).await.map_err(fs_err)
}

/// Recursive delete; returns the number of removed entries (over SCP a folder counts as one).
#[tauri::command]
pub async fn files_delete(state: State<'_, AppState>, tab_id: String, paths: Vec<String>) -> Res<u64> {
    check_delete_paths(&paths)?;
    let fs = file_fs(&state, &tab_id)?;
    let mut n = 0;
    for p in &paths {
        n += remove_recursive(fs.as_ref(), p).await.map_err(fs_err)?;
    }
    Ok(n)
}

/// The core shows the file/folder dialog itself; the UI only learns the transfer id.
#[tauri::command]
pub async fn files_upload_pick(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    remote_dir: String,
    folders: bool,
) -> Res<Option<u64>> {
    if !remote_dir.starts_with('/') {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file();
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    if folders {
        dialog.pick_folders(move |r| {
            native_dialog_closed();
            let _ = tx.send(r);
        });
    } else {
        dialog.pick_files(move |r| {
            native_dialog_closed();
            let _ = tx.send(r);
        });
    }
    let picked = rx.await.ok().flatten().unwrap_or_default();
    let sources: Vec<PathBuf> = picked.into_iter().filter_map(|p| p.into_path().ok()).collect();
    if sources.is_empty() {
        return Ok(None);
    }
    Ok(Some(queue.enqueue(Job::Upload { sources, remote_dir })))
}

#[tauri::command]
pub async fn files_upload_drop(
    window: tauri::Window,
    state: State<'_, AppState>,
    tab_id: String,
    drop_id: u64,
    remote_dir: String,
) -> Res<u64> {
    if !remote_dir.starts_with('/') {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let sources = state.drops.take(window.label(), drop_id).ok_or_else(|| CommandError::new("files.drop_expired"))?;
    Ok(queue.enqueue(Job::Upload { sources, remote_dir }))
}

/// The core asks for the target folder (starting in Downloads).
#[tauri::command]
pub async fn files_download(app: AppHandle, state: State<'_, AppState>, tab_id: String, paths: Vec<String>) -> Res<Option<u64>> {
    if paths.is_empty() || !paths.iter().all(|p| p.starts_with('/')) {
        return Err(CommandError::invalid());
    }
    let queue = file_queue(&state, &tab_id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut dialog = app.dialog().file();
    if let Ok(d) = app.path().download_dir() {
        dialog = dialog.set_directory(d);
    }
    if let Some(w) = main_window(&app) {
        dialog = dialog.set_parent(&w);
    }
    dialog.pick_folder(move |r| {
        native_dialog_closed();
        let _ = tx.send(r);
    });
    let Some(local_dir) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else { return Ok(None) };
    Ok(Some(queue.enqueue(Job::Download { sources: paths, local_dir })))
}

#[tauri::command(async)]
pub fn files_cancel(state: State<'_, AppState>, tab_id: String, transfer_id: u64) {
    if let Ok(q) = file_queue(&state, &tab_id) {
        q.cancel(transfer_id);
    }
}

#[tauri::command(async)]
pub fn files_close(state: State<'_, AppState>, tab_id: String) {
    state.files.close(&tab_id);
}
