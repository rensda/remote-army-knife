//! One connection per tab: connecting (a task that can be aborted) or connected.
//! Generic over the connection type (terminal, file session).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::task::JoinHandle;

use super::client::SshConnection;
use crate::prompts::Prompts;

/// A connection a tab can own.
pub trait Closeable: Send + 'static {
    fn close(&self);
}

impl Closeable for SshConnection {
    fn close(&self) {
        SshConnection::close(self);
    }
}

enum Entry<C> {
    Connecting { id: ConnId, task: JoinHandle<()> },
    Connected { id: ConnId, conn: C },
}

/// What tells one connection of a tab from the next, and whose tab it is.
#[derive(Clone, PartialEq)]
struct ConnId {
    generation: u64,
    /// Label of the window the connect command came from.
    window: String,
}

impl<C: Closeable> Entry<C> {
    fn id(&self) -> &ConnId {
        match self {
            Entry::Connecting { id, .. } | Entry::Connected { id, .. } => id,
        }
    }
    fn shut_down(self) {
        match self {
            Entry::Connecting { task, .. } => task.abort(),
            Entry::Connected { conn, .. } => conn.close(),
        }
    }
}

struct Inner<C> {
    next_generation: u64,
    tabs: HashMap<String, Entry<C>>,
    /// The tabs whose connect command has not started the connection yet
    /// ([`ConnManager::reserve`]).
    reserved: HashMap<String, ConnId>,
}

impl<C> Inner<C> {
    /// Take the reservation of `tab` out, if it is still `id`.
    fn take_reserved(&mut self, tab: &str, id: &ConnId) -> bool {
        let ours = self.reserved.get(tab) == Some(id);
        if ours {
            self.reserved.remove(tab);
        }
        ours
    }
}

pub struct ConnManager<C> {
    inner: Arc<Mutex<Inner<C>>>,
    prompts: Prompts,
}

impl<C> Clone for ConnManager<C> {
    fn clone(&self) -> Self {
        ConnManager { inner: self.inner.clone(), prompts: self.prompts.clone() }
    }
}

/// Terminal connections.
pub type SshManager = ConnManager<SshConnection>;

/// The right to start the next connection of a tab. Dropped without a start (the connect command
/// failed), it leaves everything as it was.
pub struct Reservation<C: Closeable> {
    conns: ConnManager<C>,
    tab: String,
    id: ConnId,
}

impl<C: Closeable> Drop for Reservation<C> {
    fn drop(&mut self) {
        self.conns.lock().take_reserved(&self.tab, &self.id);
    }
}

impl<C: Closeable> ConnManager<C> {
    pub fn new(prompts: Prompts) -> Self {
        ConnManager {
            inner: Arc::new(Mutex::new(Inner { next_generation: 0, tabs: HashMap::new(), reserved: HashMap::new() })),
            prompts,
        }
    }

    pub fn prompts(&self) -> &Prompts {
        &self.prompts
    }

    fn lock(&self) -> MutexGuard<'_, Inner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// To be called first in a connect command (`window`: the label of the window it came from):
    /// it can wait long for the service lock (a save to a slow share), and a tab closed meanwhile
    /// has no entry yet that [`Self::close`] could remove. It removes the reservation, and
    /// nothing starts then. An entry the tab has stays until the start: a reconnect takes its
    /// password from there.
    #[must_use]
    pub fn reserve(&self, window: &str, tab: &str) -> Reservation<C> {
        let mut g = self.lock();
        g.next_generation += 1;
        let id = ConnId { generation: g.next_generation, window: window.to_string() };
        g.reserved.insert(tab.to_string(), id.clone());
        Reservation { conns: self.clone(), tab: tab.to_string(), id }
    }

    /// Run `f` on the tab's connection, if it is connected.
    pub fn with<R>(&self, tab: &str, f: impl FnOnce(&C) -> R) -> Option<R> {
        match self.lock().tabs.get(tab) {
            Some(Entry::Connected { conn, .. }) => Some(f(conn)),
            _ => None,
        }
    }

    /// Close the tab's connection (or abort connecting, also a connect command that has not come
    /// to the start) and cancel its open questions.
    pub fn close(&self, tab: &str) {
        self.prompts.cancel_tab(tab);
        let entry = {
            let mut g = self.lock();
            g.reserved.remove(tab);
            g.tabs.remove(tab)
        };
        if let Some(e) = entry {
            e.shut_down();
        }
    }

    pub fn close_all(&self) {
        self.close_where(|_| true);
    }

    /// The window `label` is gone (closed without its tabs unmounting): close all its tabs.
    pub fn close_window(&self, label: &str) {
        self.close_where(|id| id.window == label);
    }

    fn close_where(&self, which: impl Fn(&ConnId) -> bool) {
        let tabs: Vec<String> = {
            let g = self.lock();
            let all = g.tabs.iter().map(|(t, e)| (t, e.id())).chain(&g.reserved);
            all.filter(|(_, id)| which(id)).map(|(t, _)| t.clone()).collect()
        };
        for t in tabs {
            self.close(&t);
        }
    }

    /// Run `f` on every connected tab's connection.
    pub fn each(&self, mut f: impl FnMut(&C)) {
        for e in self.lock().tabs.values() {
            if let Entry::Connected { conn, .. } = e {
                f(conn);
            }
        }
    }

    pub fn active(&self) -> usize {
        self.lock().tabs.len()
    }
}

impl<C: Closeable> Reservation<C> {
    /// Run `connect` for the tab (replacing any previous connection of that tab). On success
    /// the connection is kept; on failure `on_error` is called. Nothing at all happens if the
    /// tab or its window was closed since [`ConnManager::reserve`], or the tab connects again.
    pub fn start<F, Er, E>(self, connect: F, on_error: E)
    where
        F: Future<Output = Result<C, Er>> + Send + 'static,
        Er: Send + 'static,
        E: FnOnce(Er) + Send + 'static,
    {
        self.start_with_hook(connect, on_error, |_| {});
    }

    /// Like [`Self::start`]; `on_connected` runs right after the connection was stored, while
    /// the manager is still locked, so nothing (e.g. `each`) can slip in between storing and
    /// the hook.
    pub fn start_with_hook<F, Er, E, H>(self, connect: F, on_error: E, on_connected: H)
    where
        F: Future<Output = Result<C, Er>> + Send + 'static,
        Er: Send + 'static,
        E: FnOnce(Er) + Send + 'static,
        H: FnOnce(&C) + Send + 'static,
    {
        let id = self.id.clone();
        // One lock from here to the new entry: a close comes before or after, never in between.
        let mut g = self.conns.lock();
        if !g.take_reserved(&self.tab, &id) {
            return;
        }
        self.conns.prompts.cancel_tab(&self.tab);
        if let Some(old) = g.tabs.remove(&self.tab) {
            old.shut_down();
        }
        let me = self.conns.clone();
        let (key, mine) = (self.tab.clone(), id.clone());
        // Spawned while holding the lock: the task's first lock waits until the entry exists.
        let task = tokio::spawn(async move {
            let result = connect.await;
            let mut g = me.lock();
            let ours = g.tabs.get(&key).is_some_and(|e| *e.id() == mine);
            match result {
                Ok(conn) if ours => {
                    g.tabs.insert(key.clone(), Entry::Connected { id: mine, conn });
                    if let Some(Entry::Connected { conn, .. }) = g.tabs.get(&key) {
                        on_connected(conn);
                    }
                }
                Ok(conn) => conn.close(),
                Err(e) => {
                    if ours {
                        g.tabs.remove(&key);
                    }
                    drop(g);
                    on_error(e);
                }
            }
        });
        g.tabs.insert(self.tab.clone(), Entry::Connecting { id, task });
    }
}

/// For tests: a connect command of the main window that has nothing to wait for.
#[cfg(test)]
impl<C: Closeable> ConnManager<C> {
    pub fn start<F, Er, E>(&self, tab: String, connect: F, on_error: E)
    where
        F: Future<Output = Result<C, Er>> + Send + 'static,
        Er: Send + 'static,
        E: FnOnce(Er) + Send + 'static,
    {
        self.reserve("main", &tab).start(connect, on_error);
    }
}

impl SshManager {
    pub fn input(&self, tab: &str, bytes: Vec<u8>) {
        self.with(tab, |c| c.input(bytes));
    }

    pub fn ack(&self, tab: &str, bytes: usize) {
        self.with(tab, |c| c.ack(bytes));
    }

    pub fn resize(&self, tab: &str, cols: u16, rows: u16) {
        self.with(tab, |c| c.resize(cols, rows));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::PromptAnswer;
    use crate::ssh::client::SshError;
    use std::time::Duration;

    #[tokio::test]
    async fn manager_close_cancels_pending_prompts() {
        let prompts = Prompts::default();
        let m = SshManager::new(prompts.clone());
        let (id_tx, id_rx) = tokio::sync::oneshot::channel();
        let p2 = prompts.clone();
        m.start(
            "t1".into(),
            async move {
                let (id, answer) = p2.ask("t1");
                let _ = id_tx.send(id);
                let _ = answer.await;
                std::future::pending::<Result<SshConnection, SshError>>().await
            },
            |_| {},
        );
        let id = tokio::time::timeout(Duration::from_secs(1), id_rx).await.unwrap().unwrap();
        assert_eq!(m.active(), 1);
        m.close("t1");
        assert_eq!(m.active(), 0);
        assert!(!prompts.answer(id, PromptAnswer::Cancelled), "prompt still pending after close");
    }

    #[tokio::test]
    async fn failed_connect_reports_error_and_is_removed() {
        let m = SshManager::new(Prompts::default());
        let (tx, rx) = tokio::sync::oneshot::channel();
        m.start("t1".into(), async { Err(SshError::AuthFailed) }, move |e| {
            let _ = tx.send(e.code());
        });
        let code = tokio::time::timeout(Duration::from_secs(1), rx).await.unwrap().unwrap();
        assert_eq!(code, "ssh.auth_failed");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(m.active(), 0);
    }

    #[tokio::test]
    async fn starting_again_replaces_the_old_connection() {
        let m = SshManager::new(Prompts::default());
        m.start("t1".into(), std::future::pending(), |_: SshError| {});
        m.start("t1".into(), std::future::pending(), |_: SshError| {});
        assert_eq!(m.active(), 1);
        m.close_all();
        assert_eq!(m.active(), 0);
    }

    struct Dummy;
    impl Closeable for Dummy {
        fn close(&self) {}
    }

    #[tokio::test]
    async fn with_reaches_connected_entry_only() {
        let m: ConnManager<Dummy> = ConnManager::new(Prompts::default());
        m.start("slow".into(), std::future::pending(), |_: SshError| {});
        assert_eq!(m.with("slow", |_| 1), None, "still connecting");
        m.start("t1".into(), async { Ok::<_, SshError>(Dummy) }, |_| {});
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while m.with("t1", |_| 1).is_none() {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(m.with("t1", |_| 1), Some(1));
        m.close("t1");
        assert_eq!(m.with("t1", |_| 1), None);
        m.close_all();
    }

    #[tokio::test]
    async fn nothing_starts_for_a_tab_closed_while_its_connect_command_waited() {
        let m: ConnManager<Dummy> = ConnManager::new(Prompts::default());
        for close in [|m: &ConnManager<Dummy>| m.close("t1"), |m: &ConnManager<Dummy>| m.close_all()] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let place = m.reserve("main", "t1");
            close(&m);
            let connect = async move {
                let _ = tx.send(());
                Ok::<_, SshError>(Dummy)
            };
            place.start(connect, |_| {});
            assert_eq!(m.active(), 0);
            assert!(rx.await.is_err(), "the connect ran");
        }
    }

    #[tokio::test]
    async fn a_closed_window_closes_its_tabs_and_no_others() {
        let prompts = Prompts::default();
        let m: ConnManager<Dummy> = ConnManager::new(prompts.clone());
        for (window, tab) in [("tab-1", "a"), ("tab-1", "b"), ("tab-2", "c")] {
            m.reserve(window, tab).start(async { Ok::<_, SshError>(Dummy) }, |_| {});
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Still connecting, and in a connect command that waits.
        m.reserve("tab-1", "d").start(std::future::pending(), |_: SshError| {});
        let place = m.reserve("tab-1", "e");
        let (id, _answer) = prompts.ask("d");
        m.close_window("tab-1");
        place.start(std::future::pending(), |_: SshError| {});
        assert_eq!(m.active(), 1);
        assert_eq!(m.with("c", |_| 1), Some(1));
        assert!(!prompts.answer(id, PromptAnswer::Cancelled), "question still open");
    }

    #[tokio::test]
    async fn a_connect_command_that_fails_leaves_the_tab_as_it_was() {
        let m: ConnManager<Dummy> = ConnManager::new(Prompts::default());
        m.start("t1".into(), async { Ok::<_, SshError>(Dummy) }, |_| {});
        tokio::time::sleep(Duration::from_millis(20)).await;
        let place = m.reserve("main", "t1");
        assert_eq!(m.with("t1", |_| 1), Some(1), "a reconnect takes its password from the old entry");
        drop(place);
        assert_eq!(m.with("t1", |_| 1), Some(1));
        assert!(m.lock().reserved.is_empty());
    }

    #[tokio::test]
    async fn the_last_connect_command_of_a_tab_wins() {
        let m: ConnManager<Dummy> = ConnManager::new(Prompts::default());
        let (first, second, third) = (m.reserve("main", "t1"), m.reserve("main", "t1"), m.reserve("main", "t1"));
        drop(first);
        second.start(async { Ok::<_, SshError>(Dummy) }, |_| {});
        assert_eq!(m.active(), 0);
        third.start(std::future::pending(), |_: SshError| {});
        assert_eq!(m.active(), 1);
        m.close_all();
    }
}

#[cfg(test)]
mod each_tests {
    use super::*;

    struct Dummy(u32);
    impl Closeable for Dummy {
        fn close(&self) {}
    }

    #[tokio::test]
    async fn each_visits_connected_entries_only() {
        let m: ConnManager<Dummy> = ConnManager::new(Prompts::default());
        m.start("a".into(), async { Ok::<_, ()>(Dummy(1)) }, |_| {});
        m.start("b".into(), std::future::pending::<Result<Dummy, ()>>(), |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut seen = Vec::new();
        m.each(|d| seen.push(d.0));
        assert_eq!(seen, vec![1]);
    }
}
