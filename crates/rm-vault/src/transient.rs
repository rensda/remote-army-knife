//! Brief retries for file errors that pass by themselves: a virus scanner or a sync client
//! (OneDrive) that opened a file just written, or the vault about to be replaced, holds it for
//! a moment. On Windows that is a sharing violation (32) or a lock violation (33), and access
//! denied (5) on a rename. Such an operation is tried again with growing pauses for up to
//! [`BUDGET`]; any other error is reported at once.

use std::io;
use std::thread;
use std::time::{Duration, Instant};

/// How long one operation is tried again at most.
pub(crate) const BUDGET: Duration = Duration::from_secs(2);
/// The first pause; each further one doubles, up to [`MAX_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(10);
const MAX_PAUSE: Duration = Duration::from_millis(400);

/// The kind of file operation, for [`is_transient`] (access denied counts on a rename only)
/// and for the faults tests inject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Read,
    Rename,
}

/// Whether `e` from `op` is one of the errors a scanner or sync client causes for a moment.
pub(crate) fn is_transient(op: Op, e: &io::Error) -> bool {
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_LOCK_VIOLATION: i32 = 33;
        match e.raw_os_error() {
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION) => true,
            // A rename over a file another process holds open without FILE_SHARE_DELETE.
            Some(ERROR_ACCESS_DENIED) => op == Op::Rename,
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        // EBUSY: what a network mount reports for a file another client holds for a moment.
        // EWOULDBLOCK: a Samba server on this PC still has to give up its lease on the file.
        let _ = op;
        matches!(e.kind(), io::ErrorKind::ResourceBusy | io::ErrorKind::WouldBlock)
    }
}

/// Pauses between attempts of one operation: 10 ms, doubling up to 400 ms, for at most
/// [`BUDGET`] in total.
pub(crate) struct Patience {
    start: Instant,
    pause: Duration,
}

impl Patience {
    pub(crate) fn new() -> Patience {
        Patience { start: Instant::now(), pause: FIRST_PAUSE }
    }

    /// After an attempt failed with `e`: `true` once the next pause is over, if `e` is
    /// transient and the budget allows another attempt; `false` to report `e` now.
    pub(crate) fn again(&mut self, op: Op, e: &io::Error) -> bool {
        if !is_transient(op, e) || self.start.elapsed() + self.pause > BUDGET {
            return false;
        }
        thread::sleep(self.pause);
        self.pause = (self.pause * 2).min(MAX_PAUSE);
        true
    }
}

/// `f`, tried again while it fails transiently (see [`Patience`]).
pub(crate) fn retry<T>(op: Op, mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut patience = Patience::new();
    loop {
        match injected(op).and_then(|()| f()) {
            Err(e) if patience.again(op, &e) => continue,
            other => return other,
        }
    }
}

#[cfg(test)]
type Fault = Box<dyn FnOnce() -> Option<io::Error>>;

#[cfg(test)]
thread_local! {
    /// Tests: faults for the next file operations on this thread, see [`fault_next`].
    static FAULTS: std::cell::RefCell<Vec<(Op, Fault)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Tests: runs `fault` before the next attempt of `op` on this thread. It may act first, e.g.
/// let a colleague save meanwhile; the error it returns fails the attempt, `None` lets the
/// real operation go ahead. Faults queued for one `op` are used in order.
#[cfg(test)]
pub(crate) fn fault_next(op: Op, fault: impl FnOnce() -> Option<io::Error> + 'static) {
    FAULTS.with(|f| f.borrow_mut().push((op, Box::new(fault))));
}

/// Tests: the next attempt of `op` fails with what `fault` returns.
#[cfg(test)]
pub(crate) fn fail_next(op: Op, fault: impl FnOnce() -> io::Error + 'static) {
    fault_next(op, move || Some(fault()));
}

/// Tests: the next attempt of `op` goes through (e.g. the rename of the `.bak`, before the
/// one a test is about).
#[cfg(test)]
pub(crate) fn pass_next(op: Op) {
    fault_next(op, || None);
}

/// Tests: drop the faults not used.
#[cfg(test)]
pub(crate) fn clear_faults() {
    FAULTS.with(|f| f.borrow_mut().clear());
}

/// Tests: an error [`is_transient`] takes for one, on this platform.
#[cfg(test)]
pub(crate) fn transient_error() -> io::Error {
    if cfg!(windows) {
        io::Error::from_raw_os_error(32)
    } else {
        io::Error::from(io::ErrorKind::ResourceBusy)
    }
}

/// Before each real attempt of `op`: the fault a test queued for it, if any. Nothing in a
/// build without tests.
#[cfg(test)]
pub(crate) fn injected(op: Op) -> io::Result<()> {
    let fault = FAULTS.with(|f| {
        let mut f = f.borrow_mut();
        let i = f.iter().position(|(o, _)| *o == op)?;
        Some(f.remove(i).1)
    });
    match fault.and_then(|f| f()) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(not(test))]
#[inline(always)]
pub(crate) fn injected(_op: Op) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_errors_are_tried_again_others_not() {
        let mut calls = 0;
        let r = retry(Op::Read, || {
            calls += 1;
            if calls <= 3 {
                Err(transient_error())
            } else {
                Ok(calls)
            }
        });
        assert_eq!(r.unwrap(), 4);

        let mut calls = 0;
        let r: io::Result<()> = retry(Op::Read, || {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::NotFound))
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(calls, 1, "a lasting error is reported at once");
    }

    #[test]
    fn a_lasting_transient_error_is_given_up_after_the_budget() {
        let start = Instant::now();
        let mut calls = 0;
        let r: io::Result<()> = retry(Op::Rename, || {
            calls += 1;
            Err(transient_error())
        });
        assert!(r.is_err());
        let took = start.elapsed();
        assert!(took >= BUDGET - Duration::from_millis(500) && took <= BUDGET + Duration::from_millis(500), "{took:?}");
        assert!((5..=15).contains(&calls), "{calls} attempts");
    }

    /// A Samba server on this PC can hold a lease on the vault file; the first open without
    /// waiting (as `store` opens it) makes it give the lease up.
    #[cfg(unix)]
    #[test]
    fn an_open_that_would_wait_is_tried_again() {
        assert!(is_transient(Op::Read, &io::Error::from(io::ErrorKind::WouldBlock)));
    }

    #[cfg(windows)]
    #[test]
    fn access_denied_counts_on_a_rename_only() {
        let denied = io::Error::from_raw_os_error(5);
        assert!(is_transient(Op::Rename, &denied));
        assert!(!is_transient(Op::Read, &denied));
        assert!(is_transient(Op::Read, &io::Error::from_raw_os_error(33)));
    }

    #[test]
    fn injected_faults_are_used_in_order_and_per_operation() {
        pass_next(Op::Rename);
        fail_next(Op::Rename, || io::Error::from(io::ErrorKind::NotFound));
        fail_next(Op::Read, transient_error);
        assert!(injected(Op::Read).is_err());
        assert!(injected(Op::Rename).is_ok(), "passed");
        assert_eq!(injected(Op::Rename).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(injected(Op::Rename).is_ok() && injected(Op::Read).is_ok());
    }
}
