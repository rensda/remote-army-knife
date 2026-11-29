//! Windows: a hidden message-only window receives session-lock and power notifications.
//!
//! Message-only windows get no broadcasts, so `WM_POWERBROADCAST` has to be requested
//! explicitly with `RegisterSuspendResumeNotification`.

use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
    TranslateMessage, DEVICE_NOTIFY_WINDOW_HANDLE, HWND_MESSAGE, MSG, PBT_APMRESUMEAUTOMATIC,
    PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
};

use super::PlatformEvent;

static SENDER: OnceLock<Mutex<Sender<PlatformEvent>>> = OnceLock::new();

fn send(e: PlatformEvent) {
    if let Some(tx) = SENDER.get() {
        if let Ok(tx) = tx.lock() {
            let _ = tx.send(e);
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK as WPARAM => {
            send(PlatformEvent::SessionLocked)
        }
        // Resume is a fallback in case the suspend notice was missed.
        WM_POWERBROADCAST
            if wparam == PBT_APMSUSPEND as WPARAM || wparam == PBT_APMRESUMEAUTOMATIC as WPARAM =>
        {
            send(PlatformEvent::Suspending)
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    if SENDER.set(Mutex::new(tx)).is_err() {
        return; // already running
    }
    std::thread::spawn(|| unsafe {
        let class = wide("RemoteManagerSessionWatcher");
        let hinstance = GetModuleHandleW(std::ptr::null());
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinstance;
        wc.lpszClassName = class.as_ptr();
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }
        if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
            eprintln!("RemoteManager: session lock notifications unavailable");
        }
        if RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) == 0 {
            eprintln!("RemoteManager: suspend notifications unavailable");
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

/// KLID of the active keyboard layout of the calling thread, e.g. "00000407".
pub fn keyboard_layout_name() -> Option<String> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyboardLayoutNameW;
    let mut buf = [0u16; 9]; // KL_NAMELENGTH
    // SAFETY: the buffer has room for KL_NAMELENGTH (9) UTF-16 units, as the API requires.
    let ok = unsafe { GetKeyboardLayoutNameW(buf.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}
