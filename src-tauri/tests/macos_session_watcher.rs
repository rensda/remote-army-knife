//! macOS: the session watcher really delivers a screen-lock notification (plan 9, task 3).
//! The observers run on the main queue, which only the main thread's run loop drains, and
//! libtest runs tests on worker threads; hence `harness = false` and a plain `main`.
//! Opt-in, because it posts `com.apple.screenIsLocked` to every app of this user session
//! (other apps listening for it, e.g. password managers, may lock too):
//!   cargo test --release --test macos_session_watcher -- --ignored
//! The real check (⌃⌘Q with an unlocked vault) stays manual.

#[cfg(target_os = "macos")]
fn main() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use objc2_foundation::{NSDate, NSDistributedNotificationCenter, NSRunLoop, NSString};
    use remote_manager_lib::platform::{self, PlatformEvent};

    if !std::env::args().any(|a| a == "--ignored") {
        println!("test session_watcher_reports_screen_lock ... ignored (run with -- --ignored)");
        return;
    }
    // SAFETY: pthread_main_np only reads thread state.
    assert_eq!(unsafe { libc::pthread_main_np() }, 1, "must run on the main thread");

    let (tx, rx) = mpsc::channel();
    platform::spawn_session_watcher(tx);
    // SAFETY: no object and no user info; the name is a valid NSString.
    unsafe {
        NSDistributedNotificationCenter::defaultCenter().postNotificationName_object_userInfo_deliverImmediately(
            &NSString::from_str("com.apple.screenIsLocked"),
            None,
            None,
            true,
        );
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let run_loop = NSRunLoop::mainRunLoop();
    let event = loop {
        if let Ok(event) = rx.try_recv() {
            break Some(event);
        }
        if Instant::now() >= deadline {
            break None;
        }
        run_loop.runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.1));
    };
    assert_eq!(event, Some(PlatformEvent::SessionLocked), "no SessionLocked within 5 s");
    println!("test session_watcher_reports_screen_lock ... ok");
}

#[cfg(not(target_os = "macos"))]
fn main() {}
