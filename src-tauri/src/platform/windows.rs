//! Windows: a hidden message-only window receives session-lock and power notifications.
//!
//! Message-only windows get no broadcasts, so `WM_POWERBROADCAST` has to be requested
//! explicitly with `RegisterSuspendResumeNotification`.

use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW, TranslateMessage, DEVICE_NOTIFY_WINDOW_HANDLE,
    HWND_MESSAGE, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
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
        WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK as WPARAM => send(PlatformEvent::SessionLocked),
        // Resume is a fallback in case the suspend notice was missed.
        WM_POWERBROADCAST if wparam == PBT_APMSUSPEND as WPARAM || wparam == PBT_APMRESUMEAUTOMATIC as WPARAM => {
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
        let class = wide("RAKSessionWatcher");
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
            eprintln!("RAK: session lock notifications unavailable");
        }
        if RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) == 0 {
            eprintln!("RAK: suspend notifications unavailable");
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}

/// Whether the top-level window `hwnd` is the one the user works with.
pub fn is_foreground(hwnd: *mut std::ffi::c_void) -> bool {
    // SAFETY: GetForegroundWindow takes no arguments; the handles are only compared.
    !hwnd.is_null() && unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() } == hwnd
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

/// The string value `pv` under `key` in `hive`, as WebView2's installer writes it.
pub fn read_registry_string(hive: super::webview2::Hive, key: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let root = match hive {
        super::webview2::Hive::LocalMachine => HKEY_LOCAL_MACHINE,
        super::webview2::Hive::CurrentUser => HKEY_CURRENT_USER,
    };
    let key = wide(key);
    let value = wide("pv");
    let mut buf = [0u16; 64];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: key and value are NUL-terminated UTF-16; `bytes` is the buffer size in bytes
    // and RegGetValueW never writes past it (RRF_RT_REG_SZ also NUL-terminates).
    let rc = unsafe {
        RegGetValueW(root, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut bytes)
    };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// The runtime version the WebView2 loader would use (the same lookup WebView creation does).
pub fn loader_version() -> Option<String> {
    use webview2_com::Microsoft::Web::WebView2::Win32::GetAvailableCoreWebView2BrowserVersionString;
    let mut version = windows_core::PWSTR::null();
    // SAFETY: a null folder means "the default lookup"; on success the loader allocates the
    // string with CoTaskMemAlloc and take_pwstr frees it.
    unsafe { GetAvailableCoreWebView2BrowserVersionString(windows_core::PCWSTR::null(), &mut version) }.ok()?;
    (!version.is_null()).then(|| webview2_com::take_pwstr(version))
}

/// The user's display language (LANGID).
pub fn ui_langid() -> u16 {
    // SAFETY: no arguments, returns a LANGID.
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() }
}

/// Missing WebView2 Runtime: explain it in the user's language, offer the download page,
/// and quit with exit code 1 instead of crashing or showing an empty window.
pub fn require_webview2() {
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONERROR, MB_YESNO, SW_SHOWNORMAL};
    // Debug builds only: pretend the runtime is missing, to see this message.
    let simulated = cfg!(debug_assertions) && std::env::var_os("RAK_SIMULATE_NO_WEBVIEW2").is_some();
    if !simulated && super::webview2::webview2_present(super::webview2::webview2_version(read_registry_string), loader_version) {
        return;
    }
    // SAFETY: no arguments, returns a LANGID.
    let lang = unsafe { GetUserDefaultUILanguage() };
    let (title, text) = super::webview2::missing_message(lang);
    let (title, text) = (wide(title), wide(text));
    // SAFETY: NUL-terminated UTF-16 strings; no owner window.
    let answer = unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONERROR) };
    if answer == IDYES {
        let (open, url) = (wide("open"), wide(super::webview2::DOWNLOAD_URL));
        // SAFETY: NUL-terminated UTF-16 strings; null parameters and directory are allowed.
        unsafe {
            ShellExecuteW(std::ptr::null_mut(), open.as_ptr(), url.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
        }
    }
    std::process::exit(1);
}

/// Local time from the OS.
pub fn local_time() -> crate::terminal_log::LocalTime {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    // SAFETY: GetLocalTime fills the SYSTEMTIME it is given; all-zero is a valid start value.
    let st = unsafe {
        let mut st = std::mem::zeroed();
        GetLocalTime(&mut st);
        st
    };
    crate::terminal_log::LocalTime {
        year: st.wYear,
        month: st.wMonth as u8,
        day: st.wDay as u8,
        hour: st.wHour as u8,
        minute: st.wMinute as u8,
        second: st.wSecond as u8,
    }
}

/// A Known Folder path (not derived from environment variables).
fn known_folder(id: &windows_sys::core::GUID) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: on success raw points to a NUL-terminated UTF-16 string we free with
    // CoTaskMemFree; on failure it is freed as well (documented to be NULL or freeable).
    let rc = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT as u32, std::ptr::null_mut(), &mut raw) };
    let path = if rc == 0 && !raw.is_null() {
        // SAFETY: raw is a valid NUL-terminated wide string here.
        let len = unsafe { (0..).take_while(|&i| *raw.add(i) != 0).count() };
        // SAFETY: len elements were just checked to be readable.
        let wide = unsafe { std::slice::from_raw_parts(raw, len) };
        Some(std::path::PathBuf::from(String::from_utf16_lossy(wide)))
    } else {
        None
    };
    // SAFETY: freeing the buffer the shell allocated (NULL is allowed).
    unsafe { CoTaskMemFree(raw as *const core::ffi::c_void) };
    path
}

/// The user's Documents folder (also when redirected, e.g. to OneDrive).
pub fn documents_dir() -> Option<std::path::PathBuf> {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Documents)
}

/// Admin-protected roots, from Known Folders: a per-user `ProgramFiles` variable cannot move them.
/// Program Files and Program Files (x86) only: below the Windows folder users may write
/// (`Temp`, `Tasks`, …), and Fixed Version runtimes are installed under Program Files.
pub fn protected_roots() -> Vec<std::path::PathBuf> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86};
    [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86].into_iter().filter_map(known_folder).collect()
}

/// Open the process for a query: no handle means it is gone, unless access was denied
/// (then it exists). With a handle, it runs while its exit code is `STILL_ACTIVE`.
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: the handle is checked for null and closed before returning.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        CloseHandle(h);
        !ok || code == STILL_ACTIVE as u32
    }
}

#[cfg(test)]
mod root_tests {
    #[test]
    fn protected_roots_do_not_follow_the_environment() {
        let tmp = std::env::temp_dir();
        let old = std::env::var_os("ProgramFiles");
        std::env::set_var("ProgramFiles", &tmp);
        let roots = super::protected_roots();
        match old {
            Some(v) => std::env::set_var("ProgramFiles", v),
            None => std::env::remove_var("ProgramFiles"),
        }
        assert!(!roots.is_empty());
        assert!(!roots.iter().any(|r| r == &tmp));
    }

    #[test]
    fn protected_roots_are_program_files_only() {
        use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Windows};
        let roots = super::protected_roots();
        // `C:\Windows\Temp`, `C:\Windows\Tasks` and others are writable by users.
        let windows = super::known_folder(&FOLDERID_Windows).unwrap();
        assert!(!roots.iter().any(|r| r.starts_with(&windows)), "{roots:?}");
        let program_files: Vec<_> =
            [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86].into_iter().filter_map(super::known_folder).collect();
        assert_eq!(roots, program_files);
    }
}
