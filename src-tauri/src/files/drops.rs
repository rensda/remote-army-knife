//! Files dropped from the OS file manager: the core keeps the paths, the UI only gets an
//! id it can redeem once for an upload (the WebView never names a local path). A drop belongs
//! to the window it landed on: no other window can redeem it.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const KEEP_FOR: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 16;

#[derive(Default)]
struct Inner {
    next: u64,
    entries: VecDeque<Dropped>,
}

struct Dropped {
    id: u64,
    /// Label of the window the files were dropped on.
    window: String,
    at: Instant,
    paths: Vec<PathBuf>,
}

#[derive(Default)]
pub struct DropStore {
    inner: Mutex<Inner>,
}

impl DropStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn put(&self, window: &str, paths: Vec<PathBuf>) -> u64 {
        self.put_at(window, paths, Instant::now())
    }

    pub fn put_at(&self, window: &str, paths: Vec<PathBuf>, now: Instant) -> u64 {
        let mut g = self.lock();
        g.next += 1;
        let id = g.next;
        g.entries.push_back(Dropped { id, window: window.to_string(), at: now, paths });
        while g.entries.len() > MAX_ENTRIES {
            g.entries.pop_front();
        }
        id
    }

    /// The paths of drop `id`, once; `None` if unknown, used, older than 60 s or dropped on
    /// another window (which can still redeem it).
    pub fn take(&self, window: &str, id: u64) -> Option<Vec<PathBuf>> {
        self.take_at(window, id, Instant::now())
    }

    pub fn take_at(&self, window: &str, id: u64, now: Instant) -> Option<Vec<PathBuf>> {
        let mut g = self.lock();
        g.entries.retain(|d| now.duration_since(d.at) <= KEEP_FOR);
        let i = g.entries.iter().position(|d| d.id == id && d.window == window)?;
        g.entries.remove(i).map(|d| d.paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn p(s: &str) -> Vec<PathBuf> {
        vec![PathBuf::from(s)]
    }

    #[test]
    fn take_is_single_use() {
        let d = DropStore::default();
        let id = d.put("main", p("a"));
        assert_eq!(d.take("main", id), Some(p("a")));
        assert_eq!(d.take("main", id), None);
        assert_eq!(d.take("main", 999), None);
    }

    #[test]
    fn only_the_window_it_landed_on_can_take_a_drop() {
        let d = DropStore::default();
        let id = d.put("main", p("a"));
        assert_eq!(d.take("tab-1", id), None);
        assert_eq!(d.take("main", id), Some(p("a")), "the refused call must not use the drop up");
    }

    #[test]
    fn entries_expire_after_60s() {
        let d = DropStore::default();
        let t0 = Instant::now();
        let id = d.put_at("main", p("a"), t0);
        assert_eq!(d.take_at("main", id, t0 + Duration::from_secs(61)), None);
        let id = d.put_at("main", p("b"), t0);
        assert_eq!(d.take_at("main", id, t0 + Duration::from_secs(59)), Some(p("b")));
    }

    #[test]
    fn store_keeps_at_most_16() {
        let d = DropStore::default();
        let first = d.put("main", p("0"));
        let ids: Vec<u64> = (1..=16).map(|i| d.put("main", p(&i.to_string()))).collect();
        assert_eq!(d.take("main", first), None, "oldest evicted");
        assert_eq!(d.take("main", ids[0]), Some(p("1")));
        assert_eq!(d.take("main", ids[15]), Some(p("16")));
    }
}
