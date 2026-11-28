//! One SSH connection per tab: connecting (a task that can be aborted) or connected.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::task::JoinHandle;

use super::client::{SshConnection, SshError};
use crate::prompts::Prompts;

enum Entry {
    Connecting { generation: u64, task: JoinHandle<()> },
    Connected { generation: u64, conn: SshConnection },
}

impl Entry {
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

#[derive(Default)]
struct Inner {
    next_generation: u64,
    tabs: HashMap<String, Entry>,
}

#[derive(Clone)]
pub struct SshManager {
    inner: Arc<Mutex<Inner>>,
    prompts: Prompts,
}

impl SshManager {
    pub fn new(prompts: Prompts) -> Self {
        SshManager { inner: Arc::default(), prompts }
    }

    pub fn prompts(&self) -> &Prompts {
        &self.prompts
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Run `connect` for `tab` (replacing any previous connection of that tab). On
    /// success the connection is kept; on failure `on_error` is called.
    pub fn start<F, E>(&self, tab: String, connect: F, on_error: E)
    where
        F: Future<Output = Result<SshConnection, SshError>> + Send + 'static,
        E: FnOnce(SshError) + Send + 'static,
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
                    g.tabs.insert(key, Entry::Connected { generation, conn });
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

    pub fn input(&self, tab: &str, bytes: Vec<u8>) {
        if let Some(Entry::Connected { conn, .. }) = self.lock().tabs.get(tab) {
            conn.input(bytes);
        }
    }

    pub fn ack(&self, tab: &str, bytes: usize) {
        if let Some(Entry::Connected { conn, .. }) = self.lock().tabs.get(tab) {
            conn.ack(bytes);
        }
    }

    pub fn resize(&self, tab: &str, cols: u16, rows: u16) {
        if let Some(Entry::Connected { conn, .. }) = self.lock().tabs.get(tab) {
            conn.resize(cols, rows);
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

    pub fn active(&self) -> usize {
        self.lock().tabs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::PromptAnswer;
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
        m.start("t1".into(), std::future::pending(), |_| {});
        m.start("t1".into(), std::future::pending(), |_| {});
        assert_eq!(m.active(), 1);
        m.close_all();
        assert_eq!(m.active(), 0);
    }
}
