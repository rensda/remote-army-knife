//! Linux: systemd-logind over D-Bus for screen lock and sleep, libc for time, account and
//! host name, and the XDG conventions for folders and the keyboard layout.

use std::path::{Path, PathBuf};
use std::sync::{mpsc::Sender, OnceLock};
use std::time::Duration;

use futures_lite::StreamExt;
use zbus::zvariant::{OwnedFd, OwnedObjectPath};

use super::PlatformEvent;

/// How long RAK keeps the system from sleeping after it asked the vault to lock. logind
/// waits at most `InhibitDelayMaxSec` (5 s by default), whatever is asked for.
const SLEEP_GRACE: Duration = Duration::from_secs(2);
/// Waits between attempts to (re)connect to logind: from 5 s up to 5 min.
const RETRY_MIN: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait Manager {
    fn get_session(&self, session_id: &str) -> zbus::Result<OwnedObjectPath>;
    fn get_session_by_pid(&self, pid: u32) -> zbus::Result<OwnedObjectPath>;
    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::Result<OwnedFd>;
    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

#[zbus::proxy(interface = "org.freedesktop.login1.Session", default_service = "org.freedesktop.login1")]
trait Session {
    #[zbus(signal)]
    fn lock(&self) -> zbus::Result<()>;
    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn active(&self) -> zbus::Result<bool>;
}

/// `PrepareForSleep(start)`: `true` comes before the system sleeps, `false` after it woke up.
pub fn event_for_sleep(start: bool) -> Option<PlatformEvent> {
    start.then_some(PlatformEvent::Suspending)
}

/// The session's `LockedHint` changed from `before` to `now`. GNOME, KDE and other lock
/// screens set it when they lock; becoming `true` locks the vault.
pub fn event_for_locked_hint(before: Option<bool>, now: bool) -> Option<PlatformEvent> {
    (now && before != Some(true)).then_some(PlatformEvent::SessionLocked)
}

/// The session's `Active` changed from `before` to `now`. It turns `false` when another
/// user (or another session) takes the screen: like a fast user switch on macOS and
/// Windows, that locks the vault.
pub fn event_for_active(before: Option<bool>, now: bool) -> Option<PlatformEvent> {
    (!now && before != Some(false)).then_some(PlatformEvent::SessionLocked)
}

/// Observe logind on the system bus and report lock, user switch and sleep on `tx`. Runs on
/// Tauri's tokio runtime; without logind (no systemd/elogind, no system bus) it logs once
/// and retries now and then, and only the idle timer locks the vault.
pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    tauri::async_runtime::spawn(async move {
        let mut wait = RETRY_MIN;
        let mut warned = false;
        loop {
            let result = match zbus::Connection::system().await {
                Ok(conn) => watch(&conn, &tx, std::env::var("XDG_SESSION_ID").ok()).await,
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                if !warned {
                    tracing::warn!(target: "remote_manager_lib::platform", "no screen lock events from logind: {e}");
                    warned = true;
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(RETRY_MAX);
        }
    });
}

/// The logind session this process belongs to: the caller's session or the user's display
/// session (`auto`), else `XDG_SESSION_ID`, else the session of this process id.
async fn find_session(manager: &ManagerProxy<'_>, session_id: Option<String>) -> zbus::Result<OwnedObjectPath> {
    if let Ok(p) = manager.get_session("auto").await {
        return Ok(p);
    }
    if let Some(id) = session_id.filter(|s| !s.is_empty()) {
        if let Ok(p) = manager.get_session(&id).await {
            return Ok(p);
        }
    }
    manager.get_session_by_pid(std::process::id()).await
}

/// A delay inhibitor: logind waits for RAK (at most `InhibitDelayMaxSec`) before the system
/// sleeps. `None` when logind refuses one; the vault still locks, only without the head start.
async fn sleep_inhibitor(manager: &ManagerProxy<'_>) -> Option<OwnedFd> {
    manager.inhibit("sleep", "RAK", "Lock the vault before the system sleeps", "delay").await.ok()
}

/// Watch one connection until it ends or a call fails. `session_id` is the `XDG_SESSION_ID`
/// fallback (tests pass their own).
pub async fn watch(conn: &zbus::Connection, tx: &Sender<PlatformEvent>, session_id: Option<String>) -> zbus::Result<()> {
    let manager = ManagerProxy::new(conn).await?;
    let path = find_session(&manager, session_id).await?;
    let session = SessionProxy::builder(conn).path(path)?.build().await?;
    let mut sleep = manager.receive_prepare_for_sleep().await?;
    let mut lock = session.receive_lock().await?;
    let mut hint = session.receive_locked_hint_changed().await;
    let mut active = session.receive_active_changed().await;
    let mut hint_now = session.locked_hint().await.ok();
    let mut active_now = session.active().await.ok();
    let mut inhibitor = sleep_inhibitor(&manager).await;
    let send = |e: Option<PlatformEvent>| {
        if let Some(e) = e {
            let _ = tx.send(e);
        }
    };
    loop {
        tokio::select! {
            // In this order, so that what came in before the connection ended still counts.
            biased;
            Some(signal) = sleep.next() => {
                let start = signal.args()?.start;
                send(event_for_sleep(start));
                if start {
                    // Give the vault lock its moment, then let the system go to sleep.
                    tokio::time::sleep(SLEEP_GRACE).await;
                    drop(inhibitor.take());
                } else if inhibitor.is_none() {
                    inhibitor = sleep_inhibitor(&manager).await;
                }
            }
            Some(_) = lock.next() => send(Some(PlatformEvent::SessionLocked)),
            Some(change) = hint.next() => {
                if let Ok(now) = change.get().await {
                    send(event_for_locked_hint(hint_now, now));
                    hint_now = Some(now);
                }
            }
            Some(change) = active.next() => {
                if let Ok(now) = change.get().await {
                    send(event_for_active(active_now, now));
                    active_now = Some(now);
                }
            }
            // The streams of the two properties do not end with the connection.
            () = conn.closed() => return Err(zbus::Error::Failure("the connection to the system bus ended".into())),
        }
    }
}

/// GTK builds a dialog, and draws it, only when nothing more urgent waits. A flood of small requests
/// from the page keeps it from that for seconds, but not from running what `run_on_main_thread`
/// brings. So `f` gets the lowest priority: it runs when GTK has nothing else to do.
pub fn when_idle(f: impl FnOnce() + Send + 'static) {
    use gtk::glib::{idle_add_full, ControlFlow, Priority};
    let mut f = Some(f);
    idle_add_full(Priority::LOW, move || {
        if let Some(f) = f.take() {
            f();
        }
        ControlFlow::Break
    });
}

/// Refuse the two dialogs of WebKitGTK that [`uncover_questions`] cannot deal with: RAK's page needs
/// neither. The file dialog looks like one of RAK's own. The print dialog keeps the main thread to
/// itself, so that nothing RAK asks for runs while it is open. And with a desktop portal
/// (`GTK_USE_PORTAL`) both belong to another process.
pub fn refuse_web_dialogs(window: &tauri::WebviewWindow) -> tauri::Result<()> {
    use webkit2gtk::{FileChooserRequestExt, WebViewExt};
    window.with_webview(|webview| {
        let webview = webview.inner();
        webview.connect_run_file_chooser(|_, request| {
            request.cancel();
            true
        });
        webview.connect_print(|_, _| true);
    })
}

/// What a toplevel window of GTK is for a native question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A question, or the menu to copy its text.
    Question,
    /// A window of RAK or one of its file dialogs. RAK hears by itself when one of them closes.
    Rak,
    /// Anything else, so a window of the web engine: a tooltip, a menu, the list of a field, a dialog
    /// or the image of a drag. The page has a say in when it opens and in what it shows.
    Other,
}

/// A toplevel window on the screen.
#[derive(Debug, Clone, Copy)]
struct Shown {
    kind: Kind,
    frame: gtk::gdk::Rectangle,
    /// Whether `frame` tells the place too: on Wayland it is only the size.
    placed: bool,
}

impl Shown {
    fn new(window: &gtk::Window) -> Option<Self> {
        use gtk::prelude::*;
        let is_question = |w: &gtk::Window| w.is::<gtk::MessageDialog>();
        let is_menu = || window.child().is_some_and(|c| c.is::<gtk::Menu>());
        let kind = if is_question(window) || is_menu() && window.transient_for().is_some_and(|w| is_question(&w)) {
            Kind::Question
        } else if window.is::<gtk::ApplicationWindow>() || window.is::<gtk::FileChooserDialog>() {
            Kind::Rak
        } else {
            Kind::Other
        };
        let on_screen = window.window()?;
        Some(Self { kind, frame: on_screen.frame_extents(), placed: on_screen.display().backend().is_x11() })
    }

    /// Whether this window may hide something of `question`. GTK keeps invisible helpers of one pixel
    /// on the screen, for drags: they hide nothing, and a drag ends without its helper.
    fn covers(&self, question: &Self) -> bool {
        let visible = self.frame.width() > 1 && self.frame.height() > 1;
        let apart = self.placed && self.frame.intersect(&question.frame).is_none();
        self.kind == Kind::Other && question.kind == Kind::Question && visible && !apart
    }
}

/// Every toplevel window of this process that is on the screen.
fn shown_windows() -> Vec<(gtk::Window, Shown)> {
    use gtk::prelude::*;
    let all = gtk::Window::list_toplevels().into_iter().filter_map(|w| w.downcast::<gtk::Window>().ok());
    all.filter(|w| w.is_mapped()).filter_map(|w| Shown::new(&w).map(|shown| (w, shown))).collect()
}

/// What to call when a question is no longer covered.
static UNCOVERED: OnceLock<fn()> = OnceLock::new();

/// See [`super::uncover_questions`].
pub fn uncover_questions(uncovered: fn()) {
    use gtk::{gdk, prelude::*};
    if UNCOVERED.set(uncovered).is_ok() {
        watch_windows();
    }
    let windows = shown_windows();
    for (window, _) in windows.iter().filter(|(_, w)| windows.iter().any(|(_, question)| w.covers(question))) {
        // The list of a field takes every click, also once it is hidden, until one lands next to it.
        // This is such a click; no other window listens to it.
        window.emit_by_name::<bool>("button-press-event", &[&gdk::Event::new(gdk::EventType::ButtonPress)]);
        if window.is_mapped() {
            window.hide();
        }
    }
}

/// Call [`UNCOVERED`] whenever a window goes that lay over a question, or a question goes that lay
/// under one. GTK tells it for each window, so none is there too short, or at a moment when the main
/// thread is too busy, to be noticed.
fn watch_windows() {
    use gtk::glib::{ffi, gobject_ffi, prelude::*, subclass::SignalId, translate::*, Value};
    use std::ffi::c_uint;

    unsafe extern "C" fn unmapped(
        _: *mut gobject_ffi::GSignalInvocationHint,
        _: c_uint,
        args: *const gobject_ffi::GValue,
        _: ffi::gpointer,
    ) -> ffi::gboolean {
        // SAFETY: the first argument of every signal is the object it is about.
        let widget = unsafe { Value::from_glib_none(args) };
        if let Some(gone) = widget.get::<gtk::Window>().ok().and_then(|w| Shown::new(&w)) {
            if shown_windows().iter().any(|(_, other)| gone.covers(other) || other.covers(&gone)) {
                if let Some(uncovered) = UNCOVERED.get() {
                    uncovered();
                }
            }
        }
        ffi::GTRUE
    }

    let signal = SignalId::lookup("unmap", gtk::Widget::static_type()).expect("every widget has it");
    // SAFETY: `unmapped` is a hook of the right type and needs no data. GTK calls it on its own thread.
    unsafe { gobject_ffi::g_signal_add_emission_hook(signal.into_glib(), 0, Some(unmapped), std::ptr::null_mut(), None) };
}

/// Local wall-clock time from `localtime_r`, so the user's time zone and DST apply.
pub fn local_time() -> crate::terminal_log::LocalTime {
    // SAFETY: time(NULL) only returns the current time; localtime_r writes into `tm`,
    // which is zeroed and lives for the whole call.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return crate::terminal_log::LocalTime { year: 1970, month: 1, day: 1, hour: 0, minute: 0, second: 0 };
        }
        tm
    };
    crate::terminal_log::LocalTime {
        year: (tm.tm_year + 1900) as u16,
        month: (tm.tm_mon + 1) as u8,
        day: tm.tm_mday as u8,
        hour: tm.tm_hour as u8,
        minute: tm.tm_min as u8,
        second: tm.tm_sec as u8,
    }
}

/// `kill(pid, 0)` sends nothing and only checks: success, or `EPERM` (the process exists but
/// belongs to someone else), means it runs.
pub fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 performs only the existence and permission check.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The login name: `env` (the `USER` variable) if set, else the account of this process.
pub fn user_name_from(env: Option<String>) -> Option<String> {
    super::non_empty(env).or_else(account_name)
}

/// Login name of the current uid from the account database (`getpwuid_r`).
fn account_name() -> Option<String> {
    // SAFETY: `pwd` and `buf` live for the whole call; on success `pw_name` points into `buf`
    // and is copied before `buf` goes away.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(libc::getuid(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
            return None;
        }
        super::non_empty(std::ffi::CStr::from_ptr(pwd.pw_name).to_str().ok().map(str::to_string))
    }
}

/// The host name up to the first dot ("pc.example.local" → "pc").
pub fn computer_name() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is writable for its whole length.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let full = String::from_utf8_lossy(&buf[..end]);
    super::non_empty(full.split('.').next().map(str::to_string))
}

/// `$XDG_CONFIG_HOME` if it is an absolute path (the XDG rule: a relative one is ignored),
/// else `$HOME/.config`.
pub fn config_home(xdg: Option<PathBuf>, home: Option<&Path>) -> Option<PathBuf> {
    xdg.filter(|p| p.is_absolute()).or_else(|| home.map(|h| h.join(".config")))
}

/// `XDG_DOCUMENTS_DIR` from the text of `user-dirs.dirs` (`XDG_DOCUMENTS_DIR="$HOME/Dokumente"`).
/// `None` when the line is missing, not of that form, or names the home folder itself (which
/// xdg-user-dirs uses for "no such folder").
pub fn documents_from_user_dirs(text: &str, home: &Path) -> Option<PathBuf> {
    let value = text.lines().find_map(|l| {
        let l = l.trim();
        let v = l.strip_prefix("XDG_DOCUMENTS_DIR=")?;
        v.strip_prefix('"')?.strip_suffix('"').map(str::to_string)
    })?;
    let path = if let Some(rest) = value.strip_prefix("$HOME") {
        let rest = rest.trim_start_matches('/');
        if rest.is_empty() {
            return None;
        }
        home.join(rest)
    } else if value.starts_with('/') {
        PathBuf::from(value)
    } else {
        return None;
    };
    (path != home && !path.components().any(|c| c == std::path::Component::ParentDir)).then_some(path)
}

/// The user's documents folder: the XDG user directory (localized, e.g. `~/Dokumente`),
/// else `~/Documents`.
pub fn documents_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute())?;
    let config = config_home(std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from), Some(&home));
    let from_file =
        config.and_then(|c| std::fs::read_to_string(c.join("user-dirs.dirs")).ok()).and_then(|t| documents_from_user_dirs(&t, &home));
    Some(from_file.unwrap_or_else(|| home.join("Documents")))
}

/// Create `path` and its missing parents with mode 0700, so other accounts on this computer
/// cannot read settings or recordings (the XDG rule for new folders). An existing folder
/// keeps its mode.
pub fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// The UI language from the POSIX locale variables, in the order gettext reads them
/// (`LANGUAGE` first entry, `LC_ALL`, `LC_MESSAGES`, `LANG`): `de_AT.UTF-8` → `de`.
pub fn lang_for_locale(vars: &[Option<String>]) -> &'static str {
    let tag = vars.iter().flatten().map(|v| v.split(':').next().unwrap_or("").trim()).find(|v| !v.is_empty());
    match tag.map(|t| t.split(['_', '.', '@', '-']).next().unwrap_or("").to_ascii_lowercase()).as_deref() {
        Some("de") => "de",
        Some("fr") => "fr",
        Some("es") => "es",
        Some("it") => "it",
        _ => "en",
    }
}

pub fn os_language() -> &'static str {
    let var = |n: &str| std::env::var(n).ok();
    lang_for_locale(&[var("LANGUAGE"), var("LC_ALL"), var("LC_MESSAGES"), var("LANG")])
}

/// An XKB layout with its variant, e.g. `de` + `nodeadkeys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XkbLayout {
    pub layout: String,
    pub variant: String,
}

impl XkbLayout {
    fn new(layout: &str, variant: &str) -> Option<XkbLayout> {
        let layout = layout.trim();
        (!layout.is_empty()).then(|| XkbLayout { layout: layout.to_string(), variant: variant.trim().to_string() })
    }
}

/// The first entries of comma-separated XKB lists (`de,us` + `nodeadkeys,`).
fn first_of_lists(layouts: &str, variants: &str) -> Option<XkbLayout> {
    XkbLayout::new(layouts.split(',').next()?, variants.split(',').next().unwrap_or(""))
}

/// GNOME: `gsettings get org.gnome.desktop.input-sources mru-sources` (or `sources`), e.g.
/// `[('xkb', 'de+nodeadkeys'), ('ibus', 'mozc-jp')]`. The first XKB entry (the most recently
/// used one for `mru-sources`).
pub fn layout_from_gnome_sources(text: &str) -> Option<XkbLayout> {
    let mut rest = text;
    while let Some(i) = rest.find("('xkb', '") {
        rest = &rest[i + "('xkb', '".len()..];
        let id = rest.split('\'').next()?;
        let (layout, variant) = id.split_once('+').unwrap_or((id, ""));
        if let Some(l) = XkbLayout::new(layout, variant) {
            return Some(l);
        }
    }
    None
}

/// KDE Plasma: `~/.config/kxkbrc`, section `[Layout]`, `LayoutList=de,us` and
/// `VariantList=nodeadkeys,`. Only when Plasma manages the layouts (`Use=true`).
pub fn layout_from_kxkbrc(text: &str) -> Option<XkbLayout> {
    let mut in_layout = false;
    let (mut use_it, mut layouts, mut variants) = (false, None, String::new());
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_layout = line == "[Layout]";
            continue;
        }
        if !in_layout {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Use" => use_it = v.trim() == "true",
                "LayoutList" => layouts = Some(v.trim().to_string()),
                "VariantList" => variants = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if !use_it {
        return None;
    }
    first_of_lists(&layouts?, &variants)
}

/// Shell-style `KEY=value` / `KEY="value"` files: `/etc/vconsole.conf` (`XKBLAYOUT`,
/// `XKBVARIANT`, systemd 255 and newer) and `/etc/default/keyboard` (Debian, Ubuntu).
pub fn layout_from_shell_vars(text: &str) -> Option<XkbLayout> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let v = l.trim().strip_prefix(key)?.strip_prefix('=')?.trim();
            Some(v.trim_matches(|c| c == '"' || c == '\'').to_string())
        })
    };
    first_of_lists(&value("XKBLAYOUT")?, &value("XKBVARIANT").unwrap_or_default())
}

/// `/etc/X11/xorg.conf.d/00-keyboard.conf` as systemd-localed writes it:
/// `Option "XkbLayout" "de"` and `Option "XkbVariant" "nodeadkeys"`.
pub fn layout_from_xorg_conf(text: &str) -> Option<XkbLayout> {
    let option = |name: &str| {
        text.lines().find_map(|l| {
            let parts: Vec<&str> = l.split('"').collect();
            (l.trim_start().starts_with("Option") && parts.len() >= 4 && parts[1] == name).then(|| parts[3].to_string())
        })
    };
    first_of_lists(&option("XkbLayout")?, &option("XkbVariant").unwrap_or_default())
}

/// The keyboard layout the user types with, as far as it can be told without a display
/// server API: `XKB_DEFAULT_LAYOUT` (wlroots compositors such as sway), the GNOME and KDE
/// settings when that desktop runs, then the system layout that systemd-localed or the
/// Debian installer wrote. `None` when nothing is known (the RDP server then uses its own).
pub fn current_layout() -> Option<XkbLayout> {
    if let Some(l) = std::env::var("XKB_DEFAULT_LAYOUT")
        .ok()
        .and_then(|l| first_of_lists(&l, &std::env::var("XKB_DEFAULT_VARIANT").unwrap_or_default()))
    {
        return Some(l);
    }
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_ascii_uppercase();
    if desktop.split(':').any(|d| d == "GNOME" || d == "UNITY") {
        for key in ["mru-sources", "sources"] {
            let out = std::process::Command::new("gsettings")
                .args(["get", "org.gnome.desktop.input-sources", key])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output();
            if let Some(l) =
                out.ok().filter(|o| o.status.success()).and_then(|o| layout_from_gnome_sources(&String::from_utf8_lossy(&o.stdout)))
            {
                return Some(l);
            }
        }
    }
    if desktop.split(':').any(|d| d == "KDE") {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let kxkbrc = config_home(std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from), home.as_deref()).map(|c| c.join("kxkbrc"));
        if let Some(l) = kxkbrc.and_then(|p| std::fs::read_to_string(p).ok()).and_then(|t| layout_from_kxkbrc(&t)) {
            return Some(l);
        }
    }
    let read = |p: &str| std::fs::read_to_string(p).ok();
    read("/etc/vconsole.conf")
        .and_then(|t| layout_from_shell_vars(&t))
        .or_else(|| read("/etc/X11/xorg.conf.d/00-keyboard.conf").and_then(|t| layout_from_xorg_conf(&t)))
        .or_else(|| read("/etc/default/keyboard").and_then(|t| layout_from_shell_vars(&t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logind_changes_map_to_platform_events() {
        assert_eq!(event_for_sleep(true), Some(PlatformEvent::Suspending));
        assert_eq!(event_for_sleep(false), None);
        assert_eq!(event_for_locked_hint(Some(false), true), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_locked_hint(None, true), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_locked_hint(Some(true), true), None, "no second lock for a repeated value");
        assert_eq!(event_for_locked_hint(Some(true), false), None, "unlocking does nothing");
        assert_eq!(event_for_active(Some(true), false), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_active(None, false), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_active(Some(false), false), None);
        assert_eq!(event_for_active(Some(false), true), None);
    }

    #[test]
    fn only_a_window_of_the_web_engine_over_a_question_covers_it() {
        use Kind::{Other, Question, Rak};
        let shown = |kind, x, y, w, h, placed| Shown { kind, frame: gtk::gdk::Rectangle::new(x, y, w, h), placed };
        let question = shown(Question, 296, 241, 688, 317, true);
        assert!(shown(Other, 345, 249, 520, 266, true).covers(&question), "a tooltip");
        assert!(shown(Other, 190, 100, 900, 600, true).covers(&question), "the image of a drag");
        assert!(shown(Other, 983, 557, 200, 100, true).covers(&question), "a corner is enough");
        // RAK's own windows, with a question, another one and a file dialog on top or not.
        assert!(!shown(Rak, 0, 0, 1280, 800, true).covers(&question));
        assert!(!shown(Question, 296, 241, 688, 317, true).covers(&question));
        // Next to it, off the screen, or a helper of GTK that shows nothing.
        assert!(!shown(Other, 984, 241, 200, 100, true).covers(&question));
        assert!(!shown(Other, -900, 300, 900, 100, true).covers(&question));
        assert!(!shown(Other, 400, 300, 1, 1, true).covers(&question));
        // What covers a window of RAK alone is no matter.
        assert!(!shown(Other, 0, 0, 200, 100, true).covers(&shown(Rak, 0, 0, 1280, 800, true)));
        // Wayland does not tell the place: anything that shows something may cover it.
        assert!(shown(Other, 0, 0, 200, 100, false).covers(&question));
        assert!(!shown(Other, 0, 0, 1, 1, false).covers(&question));
        assert!(!shown(Rak, 0, 0, 1280, 800, false).covers(&question));
    }

    /// With real windows of GTK and the hook on their signal. On a display without a window manager,
    /// which puts windows where it likes, and alone, because GTK keeps the main loop to one thread:
    /// `xvfb-run cargo test -p remote-manager --lib covers -- --ignored`.
    #[test]
    #[ignore = "needs a display"]
    fn a_window_that_covers_a_question_goes_and_the_time_starts_anew() {
        use gtk::prelude::*;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        static UNCOVERED: AtomicUsize = AtomicUsize::new(0);
        fn settle() {
            for _ in 0..20 {
                while gtk::events_pending() {
                    gtk::main_iteration();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn show(window: &(impl IsA<gtk::Window> + IsA<gtk::Widget>), x: i32, y: i32, w: i32, h: i32) {
            window.set_default_size(w, h);
            window.move_(x, y);
            window.show_all();
            settle();
            window.move_(x, y);
            settle();
        }
        // How often the time started anew, after `f` and a look at the windows.
        let restarts = |f: &dyn Fn()| {
            let before = UNCOVERED.load(SeqCst);
            f();
            uncover_questions(|| _ = UNCOVERED.fetch_add(1, SeqCst));
            settle();
            UNCOVERED.load(SeqCst) - before
        };
        let popup = || gtk::Window::new(gtk::WindowType::Popup);

        gtk::init().unwrap();
        let question = || {
            gtk::MessageDialog::new(
                gtk::Window::NONE,
                gtk::DialogFlags::MODAL,
                gtk::MessageType::Warning,
                gtk::ButtonsType::Ok,
                "RAK",
            )
        };
        let asked = question();
        assert_eq!(restarts(&|| show(&asked, 200, 200, 400, 200)), 0, "nothing covers it");

        // It hides what covers it.
        let list = popup();
        assert_eq!(restarts(&|| show(&list, 250, 250, 300, 100)), 1);
        assert!(!list.is_mapped() && asked.is_mapped());
        assert_eq!(restarts(&|| ()), 0, "once");
        let chooser = gtk::ColorChooserDialog::new(None, gtk::Window::NONE);
        assert_eq!(restarts(&|| show(&chooser, 250, 250, 300, 100)), 1);
        assert!(!chooser.is_mapped());
        // One that came and went in between.
        let short = popup();
        let come_and_go = || {
            show(&short, 250, 250, 300, 100);
            short.hide();
        };
        assert_eq!(restarts(&come_and_go), 1);

        // It leaves alone what does not cover it, and RAK's own windows.
        let (far, helper) = (popup(), popup());
        assert_eq!(restarts(&|| show(&far, 700, 500, 100, 50)), 0);
        assert_eq!(restarts(&|| show(&helper, 300, 300, 1, 1)), 0);
        let rak = gtk::ApplicationWindow::builder().build();
        let file = gtk::FileChooserDialog::new(None, gtk::Window::NONE, gtk::FileChooserAction::Open);
        let another = question();
        for own in [rak.upcast_ref::<gtk::Window>(), file.upcast_ref(), another.upcast_ref()] {
            assert_eq!(restarts(&|| show(own, 200, 200, 300, 150)), 0, "{}", own.type_());
            assert!(own.is_mapped(), "{}", own.type_());
            assert_eq!(restarts(&|| own.hide()), 0, "{}", own.type_());
        }
        assert!(far.is_mapped() && helper.is_mapped());

        // A question that is answered while something covers it.
        show(&list, 250, 250, 300, 100);
        assert_eq!(restarts(&|| asked.hide()), 1);
        assert!(list.is_mapped(), "no question is left under it");
        assert_eq!(restarts(&|| list.hide()), 0);
    }

    #[test]
    fn when_idle_waits_until_gtk_has_nothing_to_do() {
        use gtk::glib::{idle_add_full, ControlFlow, MainContext, Priority};
        let main = MainContext::default();
        let _owner = main.acquire().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let beat = tx.clone();
        crate::platform::when_idle(move || beat.send("beat").unwrap());
        // GTK builds and draws the question at these priorities, asked for later or not.
        for (what, priority) in [("built", Priority::DEFAULT_IDLE), ("drawn", Priority::HIGH_IDLE)] {
            let tx = tx.clone();
            idle_add_full(priority, move || {
                tx.send(what).unwrap();
                ControlFlow::Break
            });
        }
        while main.iteration(false) {}
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["drawn", "built", "beat"]);
    }

    #[test]
    fn account_and_host_name_are_known() {
        let account = account_name().expect("the test process has an account");
        assert_eq!(user_name_from(None).as_deref(), Some(account.as_str()));
        assert_eq!(user_name_from(Some("  ".into())).as_deref(), Some(account.as_str()));
        assert_eq!(user_name_from(Some("jdoe".into())).as_deref(), Some("jdoe"));
        let h = computer_name();
        assert!(h.as_deref().is_some_and(|h| !h.is_empty() && !h.contains('.')), "{h:?}");
    }

    #[test]
    fn xdg_config_home_must_be_absolute() {
        let home = Path::new("/home/a");
        assert_eq!(config_home(Some("/x/conf".into()), Some(home)), Some(PathBuf::from("/x/conf")));
        assert_eq!(config_home(Some("rel/conf".into()), Some(home)), Some(PathBuf::from("/home/a/.config")));
        assert_eq!(config_home(None, Some(home)), Some(PathBuf::from("/home/a/.config")));
        assert_eq!(config_home(None, None), None);
    }

    #[test]
    fn documents_folder_comes_from_user_dirs() {
        let home = Path::new("/home/a");
        let text = "# comment\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOCUMENTS_DIR=\"$HOME/Dokumente\"\n";
        assert_eq!(documents_from_user_dirs(text, home), Some(PathBuf::from("/home/a/Dokumente")));
        assert_eq!(documents_from_user_dirs("XDG_DOCUMENTS_DIR=\"/data/docs\"", home), Some(PathBuf::from("/data/docs")));
        assert_eq!(documents_from_user_dirs("XDG_DOCUMENTS_DIR=\"$HOME/\"", home), None, "home itself: no folder");
        assert_eq!(documents_from_user_dirs("XDG_DOCUMENTS_DIR=\"$HOME/../b\"", home), None);
        assert_eq!(documents_from_user_dirs("XDG_DOCUMENTS_DIR=docs", home), None);
        assert_eq!(documents_from_user_dirs("", home), None);
    }

    #[test]
    fn private_dirs_are_created_for_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a").join("RAK");
        create_private_dir_all(&dir).unwrap();
        for d in [tmp.path().join("a"), dir.clone()] {
            assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700, "{}", d.display());
        }
        create_private_dir_all(&dir).unwrap();
    }

    #[test]
    fn locale_variables_give_the_ui_language() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(lang_for_locale(&[None, None, None, s("de_AT.UTF-8")]), "de");
        assert_eq!(lang_for_locale(&[s("fr_CH:de"), None, None, s("de_DE.UTF-8")]), "fr");
        assert_eq!(lang_for_locale(&[s(""), s("es_ES@euro"), None, None]), "es");
        assert_eq!(lang_for_locale(&[None, None, s("it_IT"), None]), "it");
        assert_eq!(lang_for_locale(&[None, None, None, s("C.UTF-8")]), "en");
        assert_eq!(lang_for_locale(&[None, None, None, None]), "en");
    }

    #[test]
    fn layouts_are_read_from_desktop_and_system_settings() {
        let l = |a: &str, b: &str| Some(XkbLayout { layout: a.into(), variant: b.into() });
        assert_eq!(layout_from_gnome_sources("[('xkb', 'de+nodeadkeys'), ('xkb', 'us')]\n"), l("de", "nodeadkeys"));
        assert_eq!(layout_from_gnome_sources("[('ibus', 'mozc-jp'), ('xkb', 'ch+fr')]"), l("ch", "fr"));
        assert_eq!(layout_from_gnome_sources("@a(ss) []"), None);
        let kde = "[Layout]\nDisplayNames=,\nLayoutList=de,us\nUse=true\nVariantList=nodeadkeys,\n";
        assert_eq!(layout_from_kxkbrc(kde), l("de", "nodeadkeys"));
        assert_eq!(layout_from_kxkbrc(&kde.replace("Use=true", "Use=false")), None);
        assert_eq!(layout_from_kxkbrc("[Other]\nLayoutList=fr\nUse=true\n"), None);
        assert_eq!(layout_from_shell_vars("XKBMODEL=\"pc105\"\nXKBLAYOUT=\"at\"\nXKBVARIANT=\"\"\n"), l("at", ""));
        assert_eq!(layout_from_shell_vars("KEYMAP=de\nXKBLAYOUT=gb,us\n"), l("gb", ""));
        assert_eq!(layout_from_shell_vars("KEYMAP=de\n"), None);
        let xorg = "Section \"InputClass\"\n        Identifier \"system-keyboard\"\n        MatchIsKeyboard \"on\"\n        Option \"XkbLayout\" \"it\"\n        Option \"XkbVariant\" \"nodeadkeys\"\nEndSection\n";
        assert_eq!(layout_from_xorg_conf(xorg), l("it", "nodeadkeys"));
        assert_eq!(layout_from_xorg_conf("Section \"InputClass\"\nEndSection\n"), None);
    }

    /// A private `dbus-daemon` for one test, stopped on drop.
    struct PrivateBus {
        child: std::process::Child,
        address: String,
        dir: tempfile::TempDir,
    }

    impl PrivateBus {
        fn start() -> Option<PrivateBus> {
            use std::io::BufRead;
            let dir = tempfile::tempdir().ok()?;
            let mut child = std::process::Command::new("dbus-daemon")
                .args(["--session", "--nofork", "--print-address=1"])
                .arg(format!("--address=unix:path={}", dir.path().join("bus").display()))
                .stdout(std::process::Stdio::piped())
                .spawn()
                .ok()?;
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take()?).read_line(&mut line).ok()?;
            Some(PrivateBus { child, address: line.trim().to_string(), dir })
        }
    }

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[derive(Default)]
    struct FakeManager {
        inhibits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    const SESSION_PATH: &str = "/org/freedesktop/login1/session/_31";

    #[zbus::interface(name = "org.freedesktop.login1.Manager")]
    impl FakeManager {
        fn get_session(&self, id: &str) -> zbus::fdo::Result<OwnedObjectPath> {
            if id != "auto" {
                return Err(zbus::fdo::Error::Failed("only auto".into()));
            }
            Ok(OwnedObjectPath::try_from(SESSION_PATH).unwrap())
        }
        fn inhibit(&self, what: &str, _who: &str, _why: &str, mode: &str) -> zbus::fdo::Result<OwnedFd> {
            assert_eq!((what, mode), ("sleep", "delay"));
            self.inhibits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let file = std::fs::File::open("/dev/null").map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?;
            Ok(OwnedFd::from(std::os::fd::OwnedFd::from(file)))
        }
        #[zbus(signal)]
        async fn prepare_for_sleep(emitter: &zbus::object_server::SignalEmitter<'_>, start: bool) -> zbus::Result<()>;
    }

    struct FakeSession {
        locked: bool,
        active: bool,
    }

    #[zbus::interface(name = "org.freedesktop.login1.Session")]
    impl FakeSession {
        #[zbus(property)]
        fn locked_hint(&self) -> bool {
            self.locked
        }
        #[zbus(property)]
        fn active(&self) -> bool {
            self.active
        }
        #[zbus(signal)]
        async fn lock(emitter: &zbus::object_server::SignalEmitter<'_>) -> zbus::Result<()>;
    }

    /// The next event within 5 s.
    async fn next_event(rx: &std::sync::mpsc::Receiver<PlatformEvent>) -> Option<PlatformEvent> {
        for _ in 0..500 {
            if let Ok(e) = rx.try_recv() {
                return Some(e);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    /// A fake logind on `bus` and a watcher that has subscribed to it.
    struct Watched {
        server: zbus::Connection,
        /// The bus name of the watcher's connection.
        client: String,
        inhibits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        rx: std::sync::mpsc::Receiver<PlatformEvent>,
        task: tokio::task::JoinHandle<zbus::Result<()>>,
    }

    async fn start_watcher(bus: &PrivateBus) -> Watched {
        let manager = FakeManager::default();
        let inhibits = manager.inhibits.clone();
        let server = zbus::connection::Builder::address(bus.address.as_str())
            .unwrap()
            .name("org.freedesktop.login1")
            .unwrap()
            .serve_at("/org/freedesktop/login1", manager)
            .unwrap()
            .serve_at(SESSION_PATH, FakeSession { locked: false, active: true })
            .unwrap()
            .build()
            .await
            .unwrap();
        let client = zbus::connection::Builder::address(bus.address.as_str()).unwrap().build().await.unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let name = client.unique_name().unwrap().to_string();
        let task = tokio::spawn(async move { watch(&client, &tx, None).await });
        // The inhibitor is taken after every subscription is in place.
        for _ in 0..500 {
            if inhibits.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(inhibits.load(std::sync::atomic::Ordering::SeqCst), 1, "a sleep delay inhibitor is taken");
        Watched { server, client: name, inhibits, rx, task }
    }

    /// The whole watcher against a fake logind on a private bus: lock signal, lock screen
    /// (`LockedHint`), user switch (`Active`), sleep. Skipped without `dbus-daemon`.
    #[tokio::test(flavor = "multi_thread")]
    async fn watcher_reports_lock_switch_and_sleep_from_logind() {
        let Some(bus) = PrivateBus::start() else {
            println!("skipped: no dbus-daemon on this machine");
            return;
        };
        let Watched { server, inhibits, rx, task, .. } = start_watcher(&bus).await;

        let objects = server.object_server();
        let session = objects.interface::<_, FakeSession>(SESSION_PATH).await.unwrap();
        FakeSession::lock(session.signal_emitter()).await.unwrap();
        assert_eq!(next_event(&rx).await, Some(PlatformEvent::SessionLocked), "Lock signal");

        session.get_mut().await.locked = true;
        session.get().await.locked_hint_changed(session.signal_emitter()).await.unwrap();
        assert_eq!(next_event(&rx).await, Some(PlatformEvent::SessionLocked), "LockedHint true");

        session.get_mut().await.locked = false;
        session.get().await.locked_hint_changed(session.signal_emitter()).await.unwrap();
        session.get_mut().await.active = false;
        session.get().await.active_changed(session.signal_emitter()).await.unwrap();
        assert_eq!(next_event(&rx).await, Some(PlatformEvent::SessionLocked), "Active false, unlock ignored");

        let mgr = objects.interface::<_, FakeManager>("/org/freedesktop/login1").await.unwrap();
        FakeManager::prepare_for_sleep(mgr.signal_emitter(), true).await.unwrap();
        assert_eq!(next_event(&rx).await, Some(PlatformEvent::Suspending), "PrepareForSleep(true)");
        FakeManager::prepare_for_sleep(mgr.signal_emitter(), false).await.unwrap();
        for _ in 0..500 {
            if inhibits.load(std::sync::atomic::Ordering::SeqCst) > 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(inhibits.load(std::sync::atomic::Ordering::SeqCst), 2, "a new inhibitor after waking up");
        assert_eq!(rx.try_recv().ok(), None, "waking up locks nothing");
        task.abort();
    }

    /// Any program on the bus may send RAK a message with a header flag that no version of
    /// D-Bus defines, and dbus-daemon passes it on. zbus 5.19.0 stopped reading at it, so a
    /// screen lock after that did not lock the vault (RUSTSEC-2026-0724).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_strange_message_from_another_program_does_not_end_the_watch() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::{fs::MetadataExt, net::UnixStream};
        let Some(bus) = PrivateBus::start() else {
            println!("skipped: no dbus-daemon on this machine");
            return;
        };
        let Watched { server, client, rx, task, .. } = start_watcher(&bus).await;

        // zbus cannot send such a message, so this program speaks to the bus by itself.
        let to_bus = |method: &str| {
            let call = zbus::Message::method_call("/org/freedesktop/DBus", method).unwrap();
            let call = call.destination("org.freedesktop.DBus").unwrap().interface("org.freedesktop.DBus").unwrap();
            call.build(&()).unwrap().data().bytes().to_vec()
        };
        let signal = zbus::Message::signal("/strange", "strange.Program", "Hello").unwrap();
        let mut strange = signal.destination(client.as_str()).unwrap().build(&()).unwrap().data().bytes().to_vec();
        strange[2] |= 0x80; // the flags are the third byte of the header
        let uid: String = std::fs::metadata(bus.dir.path()).unwrap().uid().to_string().bytes().map(|b| format!("{b:02x}")).collect();
        let mut stream = UnixStream::connect(bus.dir.path().join("bus")).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut answers = BufReader::new(stream.try_clone().unwrap());
        write!(stream, "\0AUTH EXTERNAL {uid}\r\n").unwrap();
        let mut line = String::new();
        answers.read_line(&mut line).unwrap();
        assert!(line.starts_with("OK "), "the bus accepts the login: {line}");
        stream.write_all(b"BEGIN\r\n").unwrap();
        // The bus answers in order: once it refuses the last call, it has passed the message on.
        stream.write_all(&[to_bus("Hello"), strange, to_bus("NoSuchMethod")].concat()).unwrap();
        let mut seen = Vec::new();
        let last = b"Error.UnknownMethod";
        while !seen.windows(last.len()).any(|w| w == last) {
            let part = answers.fill_buf().unwrap();
            assert!(!part.is_empty(), "the bus closed the connection");
            let n = part.len();
            seen.extend_from_slice(part);
            answers.consume(n);
        }

        let session = server.object_server().interface::<_, FakeSession>(SESSION_PATH).await.unwrap();
        FakeSession::lock(session.signal_emitter()).await.unwrap();
        assert_eq!(next_event(&rx).await, Some(PlatformEvent::SessionLocked), "Lock signal after the strange message");
        assert!(!task.is_finished());
        task.abort();
    }

    /// Without an end, RAK would never connect again and the vault no longer lock with the screen.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_watch_ends_with_its_connection() {
        let Some(bus) = PrivateBus::start() else {
            println!("skipped: no dbus-daemon on this machine");
            return;
        };
        let Watched { server: _server, task, .. } = start_watcher(&bus).await;
        assert!(!task.is_finished());
        drop(bus);
        let end = tokio::time::timeout(Duration::from_secs(5), task).await.expect("the watch ends");
        assert!(end.unwrap().is_err());
    }

    #[test]
    fn current_layout_does_not_crash() {
        let _ = current_layout();
        let _ = super::super::keyboard_layout();
    }
}
