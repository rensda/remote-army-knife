//! The local (system) clipboard, shared by RDP and VNC. Text only.
//!
//! The program that owns the clipboard has a part in every access: it hands over the text only
//! when somebody reads it (delayed rendering), and Windows tells it when somebody writes. If it
//! hangs, so does the access. A thread of the runtime must never wait there: it can hold up all
//! tabs. Hence [`ClipboardThread`] for the sessions and [`off_runtime`] for the commands.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::{oneshot, Semaphore};

/// The machine's clipboard (text only).
pub trait LocalClipboard: Send {
    fn get_text(&mut self) -> Option<String>;
    fn set_text(&mut self, t: &str);
}

impl<L: LocalClipboard + ?Sized> LocalClipboard for Box<L> {
    fn get_text(&mut self) -> Option<String> {
        (**self).get_text()
    }
    fn set_text(&mut self, t: &str) {
        (**self).set_text(t)
    }
}

/// Linux: the clipboard that wrote the last text of a server. On X11 (and XWayland) the program that
/// copied a text serves it to whoever pastes, so without this the text would be gone at once, unless
/// a clipboard manager takes it over.
#[cfg(target_os = "linux")]
static SERVING: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);

/// Linux, on exit: give the text of a server to the clipboard manager, if there is one.
#[cfg(target_os = "linux")]
pub fn hand_over() {
    drop(SERVING.lock().unwrap_or_else(|e| e.into_inner()).take());
}

/// The system clipboard through `arboard`; opened per operation.
pub struct SystemClipboard;

impl LocalClipboard for SystemClipboard {
    fn get_text(&mut self) -> Option<String> {
        let mut c = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "clipboard: cannot open the local clipboard");
                return None;
            }
        };
        match c.get_text() {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::debug!(error = %e, "clipboard: no local text");
                None
            }
        }
    }
    fn set_text(&mut self, t: &str) {
        let result = arboard::Clipboard::new().and_then(|mut c| {
            c.set_text(t.to_string())?;
            #[cfg(target_os = "linux")]
            {
                *SERVING.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
            }
            Ok(())
        });
        match result {
            Ok(()) => tracing::debug!(chars = t.chars().count(), "clipboard: local clipboard set"),
            Err(e) => tracing::warn!(error = %e, "clipboard: cannot write the local clipboard"),
        }
    }
}

type Job = Box<dyn FnOnce(&mut dyn LocalClipboard) + Send>;

/// The clipboard of a session. The jobs run one after the other on a thread of their own, which
/// ends with the last one. So there is one thread at most, however long a program hangs; the
/// callers see to it that jobs do not pile up behind it.
#[derive(Clone)]
pub struct ClipboardThread(Arc<Mutex<Jobs>>);

struct Jobs {
    /// `None` while it is in use.
    local: Option<Box<dyn LocalClipboard>>,
    waiting: VecDeque<Job>,
    /// The text that [`ClipboardThread::set_text`] has waiting, and whether it is still wanted.
    text: Option<(String, Box<dyn Fn() -> bool + Send>)>,
}

impl ClipboardThread {
    pub fn new(local: impl LocalClipboard + 'static) -> Self {
        ClipboardThread(Arc::new(Mutex::new(Jobs { local: Some(Box::new(local)), waiting: VecDeque::new(), text: None })))
    }

    fn lock(&self) -> MutexGuard<'_, Jobs> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `job` on the clipboard thread, after those that wait already.
    pub fn run(&self, job: impl FnOnce(&mut dyn LocalClipboard) + Send + 'static) {
        let mut jobs = self.lock();
        jobs.waiting.push_back(Box::new(job));
        if let Some(local) = jobs.local.take() {
            let this = self.clone();
            std::thread::spawn(move || this.work_off(local));
        }
    }

    /// Run `job` at once on this thread, which must not be one of the runtime. Not if the
    /// clipboard is in use.
    pub fn run_here(&self, job: impl FnOnce(&mut dyn LocalClipboard)) {
        let Some(mut local) = self.lock().local.take() else { return };
        job(&mut *local);
        self.work_off(local);
    }

    fn work_off(&self, mut local: Box<dyn LocalClipboard>) {
        loop {
            let job = {
                let mut jobs = self.lock();
                let Some(job) = jobs.waiting.pop_front() else {
                    jobs.local = Some(local);
                    return;
                };
                job
            };
            job(&mut *local);
        }
    }

    /// Write `text`. At most one text waits, the latest. `wanted` is asked right before: a session
    /// closed meanwhile must not touch the clipboard.
    pub fn set_text(&self, text: String, wanted: impl Fn() -> bool + Send + 'static) {
        if self.lock().text.replace((text, Box::new(wanted))).is_some() {
            return;
        }
        let this = self.clone();
        self.run(move |local| {
            let text = this.lock().text.take();
            if let Some((t, _)) = text.filter(|(_, wanted)| wanted()) {
                local.set_text(&t);
            }
        });
    }

    /// Wait until all jobs are done.
    #[cfg(test)]
    pub fn wait(&self) {
        while self.lock().local.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// How long a command waits for the clipboard.
pub const COMMAND_LIMIT: Duration = Duration::from_secs(10);

/// Run `job`, which uses the clipboard, off the runtime and wait for it, at most for `limit`.
/// Jobs with the same `turn` (a semaphore of one) run one after the other, so those of an
/// impatient user do not each block a thread. `None`: not done in time. A job that has started
/// goes on nevertheless, and `late` runs after it, still before the next job: it must not undo
/// what that one does.
pub async fn off_runtime<T: Send + 'static>(
    turn: &'static Semaphore,
    limit: Duration,
    job: impl FnOnce() -> T + Send + 'static,
    late: impl FnOnce() + Send + 'static,
) -> Option<T> {
    let run = async {
        let turn = turn.acquire().await.ok()?;
        let (done, result) = oneshot::channel();
        tokio::task::spawn_blocking(move || {
            if done.send(job()).is_err() {
                late();
            }
            drop(turn);
        });
        result.await.ok()
    };
    tokio::time::timeout(limit, run).await.ok().flatten()
}

/// The clipboard text for a paste, if `may_read` says so right before.
pub async fn read_text(may_read: impl FnOnce() -> bool + Send + 'static) -> Option<String> {
    static TURN: Semaphore = Semaphore::const_new(1);
    paste(&TURN, COMMAND_LIMIT, may_read, || SystemClipboard.get_text()).await
}

/// Unlike in [`off_runtime`], the turn ends when the command gives up and not with `read`. On
/// Wayland a program that hangs can hold its reader for ever, and what the user copies in another
/// program meanwhile must still be pasted. `may_read` runs off the runtime too: on Linux and macOS
/// a window has to ask the main thread for its focus.
async fn paste(
    turn: &'static Semaphore,
    limit: Duration,
    may_read: impl FnOnce() -> bool + Send + 'static,
    read: impl FnOnce() -> Option<String> + Send + 'static,
) -> Option<String> {
    let run = async {
        let _turn = turn.acquire().await.ok()?;
        tokio::task::spawn_blocking(|| if may_read() { read() } else { None }).await.ok().flatten()
    };
    tokio::time::timeout(limit, run).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::channel;

    /// The texts written so far.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<String>>>);

    impl LocalClipboard for Written {
        fn get_text(&mut self) -> Option<String> {
            self.0.lock().unwrap().last().cloned()
        }
        fn set_text(&mut self, t: &str) {
            self.0.lock().unwrap().push(t.into());
        }
    }

    /// A clipboard thread whose first job hangs until the returned end is dropped.
    fn hung() -> (ClipboardThread, Written, std::sync::mpsc::Sender<()>) {
        let written = Written::default();
        let thread = ClipboardThread::new(written.clone());
        let (release, hang) = channel::<()>();
        thread.run(move |_| {
            let _ = hang.recv();
        });
        (thread, written, release)
    }

    #[test]
    fn jobs_run_one_after_the_other() {
        let (thread, written, release) = hung();
        for i in 0..3 {
            thread.run(move |local| local.set_text(&i.to_string()));
        }
        assert!(written.0.lock().unwrap().is_empty());
        drop(release);
        thread.wait();
        assert_eq!(*written.0.lock().unwrap(), ["0", "1", "2"]);
    }

    #[test]
    fn only_the_latest_text_waits_for_a_hanging_program() {
        let (thread, written, release) = hung();
        for i in 0..50 {
            thread.set_text(i.to_string(), || true);
        }
        drop(release);
        thread.wait();
        assert_eq!(*written.0.lock().unwrap(), ["49"]);
        thread.set_text("not wanted any more".into(), || false);
        thread.set_text("next".into(), || true);
        thread.wait();
        assert_eq!(written.0.lock().unwrap().last().unwrap(), "next");
    }

    #[test]
    fn a_job_on_the_own_thread_does_not_wait_for_the_clipboard() {
        let (thread, _, release) = hung();
        thread.run_here(|_| panic!("the clipboard is in use"));
        drop(release);
        thread.wait();
        let mut ran = false;
        thread.run_here(|_| {
            ran = true;
            // Queued meanwhile, so it runs right after.
            thread.set_text("queued".into(), || true);
        });
        assert!(ran);
        assert_eq!(thread.0.lock().unwrap().local.as_mut().unwrap().get_text().as_deref(), Some("queued"));
    }

    #[tokio::test]
    async fn a_command_gives_up_on_a_hanging_clipboard() {
        static TURN: Semaphore = Semaphore::const_new(1);
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        let limit = Duration::from_millis(50);
        let (release, hang) = channel::<()>();
        let (told, late) = channel();
        let job = move || {
            STARTED.fetch_add(1, Ordering::SeqCst);
            let _ = hang.recv();
        };
        assert_eq!(off_runtime(&TURN, limit, job, move || told.send(()).unwrap()).await, None);
        while STARTED.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await; // The thread may be slow to start.
        }
        // An impatient user: these wait for their turn, not on a thread each.
        for _ in 0..3 {
            let job = || STARTED.fetch_add(1, Ordering::SeqCst);
            assert_eq!(off_runtime(&TURN, limit, job, || panic!("never started")).await, None);
        }
        assert_eq!(STARTED.load(Ordering::SeqCst), 1);
        assert!(late.try_recv().is_err(), "still hanging");
        drop(release);
        late.recv_timeout(Duration::from_secs(10)).expect("told that nobody waited any more");
        let done = off_runtime(&TURN, COMMAND_LIMIT, || 7, || panic!("in time")).await;
        assert_eq!(done, Some(7));
    }

    /// "Copy password" clears a password that came too late. It must not clear the next one.
    #[tokio::test]
    async fn the_next_command_waits_for_the_end_of_a_late_one() {
        static TURN: Semaphore = Semaphore::const_new(1);
        let order = Arc::new(Mutex::new(Vec::new()));
        let (cleared, copied) = (order.clone(), order.clone());
        let (release, hang) = channel::<()>();
        let job = move || {
            let _ = hang.recv();
        };
        let late = move || {
            std::thread::sleep(Duration::from_millis(50));
            cleared.lock().unwrap().push("late one cleared");
        };
        assert_eq!(off_runtime(&TURN, Duration::from_millis(20), job, late).await, None);
        drop(release);
        off_runtime(&TURN, COMMAND_LIMIT, move || copied.lock().unwrap().push("next one copied"), || {}).await.unwrap();
        assert_eq!(*order.lock().unwrap(), ["late one cleared", "next one copied"]);
    }

    /// The program that owned the clipboard still hangs, but the user has copied something else.
    #[tokio::test]
    async fn a_paste_that_gave_up_does_not_stop_the_next_one() {
        static TURN: Semaphore = Semaphore::const_new(1);
        let (_release, hang) = channel::<()>();
        let hung = move || {
            let _ = hang.recv();
            None
        };
        assert_eq!(paste(&TURN, Duration::from_millis(20), || true, hung).await, None);
        assert_eq!(paste(&TURN, COMMAND_LIMIT, || true, || Some("copied since".into())).await.as_deref(), Some("copied since"));
    }

    #[tokio::test]
    async fn a_paste_that_may_not_read_leaves_the_clipboard_alone() {
        static TURN: Semaphore = Semaphore::const_new(1);
        let (read, was_read) = channel();
        let clipboard = move || {
            read.send(()).unwrap();
            Some("copied in another program".into())
        };
        assert_eq!(paste(&TURN, COMMAND_LIMIT, || false, clipboard).await, None);
        assert!(was_read.try_recv().is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    /// Needs a display (X11 or XWayland, e.g. `xvfb-run`); touches the real clipboard.
    /// Run manually: `cargo test -p remote-manager clipboard -- --ignored --test-threads=1`.
    #[test]
    #[ignore]
    fn a_text_from_a_server_can_be_pasted() {
        SystemClipboard.set_text("rak-test-server-text");
        assert_eq!(SystemClipboard.get_text().as_deref(), Some("rak-test-server-text"));
    }
}
