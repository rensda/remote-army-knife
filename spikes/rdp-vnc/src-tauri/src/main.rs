//! Plan 0 spike: RDP/VNC image in a Tauri window. Throwaway, never shipped.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod frames;
mod rdp;
mod vnc;

use std::sync::Mutex;

use rdp::InputEvent;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::State;
use tokio::sync::mpsc;

#[derive(Default)]
struct Sessions {
    input: Mutex<Option<mpsc::UnboundedSender<InputEvent>>>,
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn rdp_connect(
    state: State<'_, Sessions>,
    host: String,
    port: u16,
    user: String,
    password: String,
    domain: Option<String>,
    width: u16,
    height: u16,
    frames: Channel<InvokeResponseBody>,
    status: Channel<String>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    *state.input.lock().unwrap() = Some(tx);
    let domain = domain.filter(|d| !d.is_empty());
    tauri::async_runtime::spawn(async move {
        let r = rdp::run(host, port, user, password, domain, width, height, frames, status.clone(), rx).await;
        let _ = status.send(match r {
            Ok(()) => "rdp: session ended".to_string(),
            Err(e) => format!("rdp error: {e:#}"),
        });
    });
}

#[tauri::command]
fn vnc_connect(state: State<'_, Sessions>, host: String, port: u16, frames: Channel<InvokeResponseBody>, status: Channel<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    *state.input.lock().unwrap() = Some(tx);
    tauri::async_runtime::spawn(async move {
        let r = vnc::run(host, port, frames, status.clone(), rx).await;
        let _ = status.send(match r {
            Ok(()) => "vnc: session ended".to_string(),
            Err(e) => format!("vnc error: {e:#}"),
        });
    });
}

#[tauri::command]
fn input(state: State<'_, Sessions>, event: InputEvent) {
    if let Some(tx) = state.input.lock().unwrap().as_ref() {
        let _ = tx.send(event);
    }
}

#[tauri::command]
fn disconnect(state: State<'_, Sessions>) {
    state.input.lock().unwrap().take();
}

fn main() {
    tauri::Builder::default()
        .manage(Sessions::default())
        .invoke_handler(tauri::generate_handler![rdp_connect, vnc_connect, input, disconnect])
        .run(tauri::generate_context!())
        .expect("error while running spike");
}
