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
    Connecting { generation: u64, task: JoinHandle<()> },
    Connected { generation: u64, conn: C },
}

impl<C: Closeable> Entry<C> {
    fn generation(&self) -> u64 {
        match self {
            Entry::Connecting { generation, .. } | Entry::Connected { generation, .. } => *generation,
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

impl<C: Closeable> ConnManager<C> {
    pub fn new(prompts: Prompts) -> Self {
        ConnManager { inner: Arc::new(Mutex::new(Inner { next_generation: 0, tabs: HashMap::new() })), prompts }
    }

    pub fn prompts(&self) -> &Prompts {
        &self.prompts
    }

    fn lock(&self) -> MutexGuard<'_, Inner<C>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `connect` for `tab` (replacing any previous connection of that tab). On
    /// success the connection is kept; on failure `on_error` is called.
    pub fn start<F, Er, E>(&self, tab: String, connect: F, on_error: E)
    where
        F: Future<Output = Result<C, Er>> + Send + 'static,
        Er: Send + 'static,
        E: FnOnce(Er) + Send + 'static,
    {
        self.start_with_hook(tab, connect, on_error, |_| {});
    }

    /// Like [`ConnManager::start`]; `on_connected` runs right after the connection was
    /// stored, while the manager is still locked, so nothing (e.g. `each`) can slip in
    /// between storing and the hook.
    pub fn start_with_hook<F, Er, E, H>(&self, tab: String, connect: F, on_error: E, on_connected: H)
    where
        F: Future<Output = Result<C, Er>> + Send + 'static,
        Er: Send + 'static,
        E: FnOnce(Er) + Send + 'static,
        H: FnOnce(&C) + Send + 'static,
    {
        self.close(&tab);
        let mut g = self.lock();
        g.next_generation += 1;
        let generation = g.next_generation;
        let me = self.clone();
        let key = tab.clone();
        // Spawned while holding the lock: the task's first lock waits until the entry exists.
        let task = tokio::spawn(async move {
            let result = connect.await;
            let mut g = me.lock();
            let ours = g.tabs.get(&key).is_some_and(|e| e.generation() == generation);
            match result {
                Ok(conn) if ours => {
                    g.tabs.insert(key.clone(), Entry::Connected { generation, conn });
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
        g.tabs.insert(tab, Entry::Connecting { generation, task });
    }

    /// Run `f` on the tab's connection, if it is connected.
    pub fn with<R>(&self, tab: &str, f: impl FnOnce(&C) -> R) -> Option<R> {
        match self.lock().tabs.get(tab) {
            Some(Entry::Connected { conn, .. }) => Some(f(conn)),
            _ => None,
        }
    }

    /// Close the tab's connection (or abort connecting) and cancel its open questions.
    pub fn close(&self, tab: &str) {
        self.prompts.cancel_tab(tab);
        let entry = self.lock().tabs.remove(tab);
        if let Some(e) = entry {
            e.shut_down();
        }
    }

    pub fn close_all(&self) {
        let tabs: Vec<String> = self.lock().tabs.keys().cloned().collect();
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
