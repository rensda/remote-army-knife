//! Files dropped from the OS file manager: the core keeps the paths, the UI only gets an
//! id it can redeem once for an upload (the WebView never names a local path).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const KEEP_FOR: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 16;

#[derive(Default)]
struct Inner {
    next: u64,
    entries: VecDeque<(u64, Instant, Vec<PathBuf>)>,
}

#[derive(Default)]
pub struct DropStore {
    inner: Mutex<Inner>,
}

impl DropStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn put(&self, paths: Vec<PathBuf>) -> u64 {
        self.put_at(paths, Instant::now())
    }

    pub fn put_at(&self, paths: Vec<PathBuf>, now: Instant) -> u64 {
        let mut g = self.lock();
        g.next += 1;
        let id = g.next;
        g.entries.push_back((id, now, paths));
        while g.entries.len() > MAX_ENTRIES {
            g.entries.pop_front();
        }
        id
    }

    /// The paths of drop `id`, once; `None` if unknown, used or older than 60 s.
    pub fn take(&self, id: u64) -> Option<Vec<PathBuf>> {
        self.take_at(id, Instant::now())
    }

    pub fn take_at(&self, id: u64, now: Instant) -> Option<Vec<PathBuf>> {
        let mut g = self.lock();
        g.entries.retain(|(_, t, _)| now.duration_since(*t) <= KEEP_FOR);
        let i = g.entries.iter().position(|(i, _, _)| *i == id)?;
        g.entries.remove(i).map(|(_, _, p)| p)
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
        let id = d.put(p("a"));
        assert_eq!(d.take(id), Some(p("a")));
        assert_eq!(d.take(id), None);
        assert_eq!(d.take(999), None);
    }

    #[test]
    fn entries_expire_after_60s() {
        let d = DropStore::default();
        let t0 = Instant::now();
        let id = d.put_at(p("a"), t0);
        assert_eq!(d.take_at(id, t0 + Duration::from_secs(61)), None);
        let id = d.put_at(p("b"), t0);
        assert_eq!(d.take_at(id, t0 + Duration::from_secs(59)), Some(p("b")));
    }

    #[test]
    fn store_keeps_at_most_16() {
        let d = DropStore::default();
        let first = d.put(p("0"));
        let ids: Vec<u64> = (1..=16).map(|i| d.put(p(&i.to_string()))).collect();
        assert_eq!(d.take(first), None, "oldest evicted");
        assert_eq!(d.take(ids[0]), Some(p("1")));
        assert_eq!(d.take(ids[15]), Some(p("16")));
    }
}
