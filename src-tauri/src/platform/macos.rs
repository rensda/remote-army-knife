//! macOS: operating-system calls through libc and the Objective-C runtime (objc2).

use std::ffi::c_void;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::sync::mpsc::Sender;

use block2::RcBlock;
use core_foundation::base::{CFRelease, TCFType};
use core_foundation::string::{CFString, CFStringRef};
use objc2::rc::Retained;
use objc2::runtime::NSObject;
use objc2::{define_class, msg_send, sel, AllocAnyThread, DefinedClass};
use objc2_app_kit::{NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationSuspensionBehavior, NSOperationQueue,
    NSString,
};

use super::PlatformEvent;

/// Posted to the distributed notification center when the screen locks (⌃⌘Q, lock from menu).
const SCREEN_IS_LOCKED: &str = "com.apple.screenIsLocked";

/// Which notification locks the vault. The NSWorkspace names are the string values of
/// `NSWorkspaceSessionDidResignActiveNotification` (fast user switch) and
/// `NSWorkspaceWillSleepNotification`.
pub fn event_for_notification(name: &str) -> Option<PlatformEvent> {
    match name {
        SCREEN_IS_LOCKED | "NSWorkspaceSessionDidResignActiveNotification" => Some(PlatformEvent::SessionLocked),
        "NSWorkspaceWillSleepNotification" => Some(PlatformEvent::Suspending),
        _ => None,
    }
}

/// Observe screen lock, fast user switch and sleep, and report them on `tx`.
/// Delivery happens on the main thread; call this from the main thread (Tauri `setup`).
pub fn spawn_session_watcher(tx: Sender<PlatformEvent>) {
    observe_screen_lock(tx.clone());
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: the statics are NSString constants exported by AppKit, valid for the whole process.
    let (resign, sleep) = unsafe { (NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification) };
    observe(&workspace, resign, tx.clone());
    observe(&workspace, sleep, tx);
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; ScreenLockObserver does not implement Drop.
    #[unsafe(super(NSObject))]
    #[name = "RAKScreenLockObserver"]
    #[ivars = Sender<PlatformEvent>]
    struct ScreenLockObserver;

    impl ScreenLockObserver {
        #[unsafe(method(screenLocked:))]
        fn screen_locked(&self, note: &NSNotification) {
            if let Some(event) = event_for_notification(&note.name().to_string()) {
                let _ = self.ivars().send(event);
            }
        }
    }
);

/// The screen lock comes from the distributed center, which AppKit suspends while the app is
/// inactive; the block API only offers the default "coalesce" behaviour, which would hold the
/// lock until RAK is activated again (after the Mac is already unlocked). Hence a selector
/// observer with `DeliverImmediately`.
fn observe_screen_lock(tx: Sender<PlatformEvent>) {
    let observer: Retained<ScreenLockObserver> = {
        let this = ScreenLockObserver::alloc().set_ivars(tx);
        // SAFETY: plain NSObject init on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    };
    // SAFETY: `observer` implements `screenLocked:` taking one NSNotification; no sender filter.
    unsafe {
        NSDistributedNotificationCenter::defaultCenter().addObserver_selector_name_object_suspensionBehavior(
            &observer,
            sel!(screenLocked:),
            Some(&NSString::from_str(SCREEN_IS_LOCKED)),
            None,
            NSNotificationSuspensionBehavior::DeliverImmediately,
        );
    }
    // The center does not retain its observers: leak it so it (and its Sender) lives for the
    // whole app and is never deallocated while still registered.
    std::mem::forget(observer);
}

fn observe(center: &NSNotificationCenter, name: &NSString, tx: Sender<PlatformEvent>) {
    let block = RcBlock::new(move |note: NonNull<NSNotification>| {
        // SAFETY: the notification center passes a valid notification for the duration of the call.
        let name = unsafe { note.as_ref() }.name().to_string();
        if let Some(event) = event_for_notification(&name) {
            let _ = tx.send(event);
        }
    });
    // SAFETY: no sender object filter; the main queue is always valid; the block only
    // captures a `Sender`, which is `Send`, so running it on the main thread is fine.
    let token =
        unsafe { center.addObserverForName_object_queue_usingBlock(Some(name), None, Some(&NSOperationQueue::mainQueue()), &block) };
    // The observer must live for the whole app: dropping the token would let the center
    // forget the block and the vault would no longer lock on these events.
    std::mem::forget(token);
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

// <sys/acl.h>, part of libSystem; not in the libc crate.
unsafe extern "C" {
    fn acl_init(count: libc::c_int) -> *mut c_void;
    fn acl_set_fd(fd: libc::c_int, acl: *mut c_void) -> libc::c_int;
    fn acl_free(obj: *mut c_void) -> libc::c_int;
}

/// Take away the access list `file` got from its folder (inherited entries), so that its mode
/// alone says who may open it.
pub fn clear_access_list(file: &std::fs::File) {
    // SAFETY: `acl_init` returns an empty list or NULL; it is freed once, after its last use.
    // The descriptor stays open for the whole call.
    unsafe {
        let empty = acl_init(1);
        if !empty.is_null() {
            // Fails on a file system without access lists: then there is none to clear.
            acl_set_fd(file.as_raw_fd(), empty);
            acl_free(empty);
        }
    }
}

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    static kTISPropertyInputSourceID: CFStringRef;
    fn TISCopyCurrentKeyboardLayoutInputSource() -> *const c_void;
    fn TISGetInputSourceProperty(source: *const c_void, key: CFStringRef) -> *const c_void;
}

/// Id of the current keyboard layout input source, e.g. "com.apple.keylayout.German".
/// Main thread only: HIToolbox (TIS/TSM) asserts its queue on recent macOS.
pub fn current_input_source_id() -> Option<String> {
    // SAFETY: Text Input Sources API. The copy is a +1 reference released below; the property
    // is a CFString owned by the source (Get rule), so it is retained before the release.
    unsafe {
        let source = TISCopyCurrentKeyboardLayoutInputSource();
        if source.is_null() {
            return None;
        }
        let value = TISGetInputSourceProperty(source, kTISPropertyInputSourceID);
        let id = if value.is_null() { None } else { Some(CFString::wrap_under_get_rule(value as CFStringRef).to_string()) };
        CFRelease(source);
        id
    }
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyComputerName(store: *const c_void, encoding: *mut u32) -> CFStringRef;
}

/// The computer name from System Settings → General → Sharing (e.g. "MacBook Air René"),
/// what colleagues see in the Finder; else the host name without its domain.
pub fn computer_name() -> Option<String> {
    // SAFETY: a NULL store asks a temporary session; NULL encoding is allowed. The result is
    // a +1 CFString (Create rule) or NULL.
    let name = unsafe {
        let s = SCDynamicStoreCopyComputerName(std::ptr::null(), std::ptr::null_mut());
        (!s.is_null()).then(|| CFString::wrap_under_create_rule(s).to_string())
    };
    super::non_empty(name).or_else(short_host_name)
}

/// `gethostname` up to the first dot ("Mac.example.local" → "Mac").
fn short_host_name() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is writable for its whole length.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let full = String::from_utf8_lossy(&buf[..end]);
    super::non_empty(full.split('.').next().map(str::to_string))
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

/// `kill(pid, 0)` sends nothing and only checks: success, or `EPERM` (the process exists but
/// belongs to someone else), means it runs.
pub fn process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 performs only the existence and permission check.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_name_is_known() {
        let n = computer_name();
        assert!(n.as_deref().is_some_and(|n| !n.is_empty() && !n.contains('\n')), "{n:?}");
        let h = short_host_name();
        assert!(h.as_deref().is_some_and(|h| !h.is_empty() && !h.contains('.')), "{h:?}");
    }

    #[test]
    fn user_name_falls_back_to_the_account() {
        let account = account_name().expect("the test process has an account");
        assert_eq!(user_name_from(None).as_deref(), Some(account.as_str()));
        assert_eq!(user_name_from(Some("  ".into())).as_deref(), Some(account.as_str()));
        assert_eq!(user_name_from(Some("jdoe".into())).as_deref(), Some("jdoe"));
    }

    #[test]
    fn notifications_map_to_platform_events() {
        assert_eq!(event_for_notification("com.apple.screenIsLocked"), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_notification("NSWorkspaceSessionDidResignActiveNotification"), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_notification("NSWorkspaceWillSleepNotification"), Some(PlatformEvent::Suspending));
        assert_eq!(event_for_notification("com.apple.screenIsUnlocked"), None);
    }

    #[test]
    fn appkit_names_match_the_mapped_strings() {
        // SAFETY: AppKit NSString constants, valid for the whole process.
        let (resign, sleep) = unsafe { (NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification) };
        assert_eq!(event_for_notification(&resign.to_string()), Some(PlatformEvent::SessionLocked));
        assert_eq!(event_for_notification(&sleep.to_string()), Some(PlatformEvent::Suspending));
    }
}
