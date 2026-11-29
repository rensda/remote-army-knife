//! Tauri side of an RDP tab: questions through the prompt broker, events to the UI, trust
//! and passwords through the vault.

use async_trait::async_trait;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use super::connect::RdpUi;
use super::creds::TabCreds;
use super::session::{RdpConn, RdpEvent};
use crate::commands::AppState;
use crate::prompts::{PromptAnswer, Prompts, PROMPT_TIMEOUT};
use crate::ssh::manager::{Closeable, ConnManager};

/// What an RDP tab owns while connected.
pub struct RdpTab {
    pub conn: RdpConn,
    pub session_id: Option<String>,
    pub creds: TabCreds,
}

impl Closeable for RdpTab {
    fn close(&self) {
        self.creds.clear();
        self.conn.close();
    }
}

/// Vault locked: no RDP tab may keep a password.
pub fn forget_credentials(m: &ConnManager<RdpTab>) {
    m.each(|t| t.creds.clear());
}

pub struct TauriRdpUi {
    pub app: AppHandle,
    pub tab: String,
    pub prompts: Prompts,
    pub events: Channel<RdpEvent>,
}

impl TauriRdpUi {
    pub fn send(&self, e: RdpEvent) {
        let _ = self.events.send(e);
    }

    /// Ask the user and wait (max. [`PROMPT_TIMEOUT`]); `None` on timeout or cancel.
    async fn ask(&self, make: impl FnOnce(u64) -> RdpEvent) -> Option<PromptAnswer> {
        let (id, rx) = self.prompts.ask(&self.tab);
        self.send(make(id));
        match tokio::time::timeout(PROMPT_TIMEOUT, rx).await {
            Ok(Ok(a)) => Some(a),
            _ => {
                self.prompts.forget(id);
                None
            }
        }
    }
}

#[async_trait]
impl RdpUi for TauriRdpUi {
    async fn confirm_cert(&self, host: &str, port: u16, fingerprint: &str, old: Option<&str>) -> bool {
        let a = self
            .ask(|prompt_id| RdpEvent::CertQuestion {
                prompt_id,
                host: host.to_string(),
                port,
                fingerprint: fingerprint.to_string(),
                old_fingerprint: old.map(str::to_string),
            })
            .await;
        matches!(a, Some(PromptAnswer::HostKey { trust: true }))
    }

    async fn ask_password(&self, username: &str, failed: u32) -> Option<(Zeroizing<String>, bool)> {
        let a = self
            .ask(|prompt_id| RdpEvent::Credentials { prompt_id, username: username.to_string(), failed })
            .await;
        match a {
            Some(PromptAnswer::Credentials { mut values, save }) if !values.is_empty() => {
                Some((values.swap_remove(0), save))
            }
            _ => None,
        }
    }

    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) {
        let _ = self.app.state::<AppState>().svc().rdp_cert_trust(host, port, fingerprint);
    }

    fn known_cert(&self, host: &str, port: u16) -> Option<String> {
        self.app.state::<AppState>().svc().rdp_known_cert(host, port).ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::{PromptAnswer, Prompts};
    use crate::ssh::manager::ConnManager;
    use zeroize::Zeroizing;

    fn tab_with_creds() -> RdpTab {
        RdpTab {
            conn: crate::rdp::session::RdpConn::detached(),
            session_id: None,
            creds: TabCreds::new("dc", 3389, "alice", Zeroizing::new("pw".into())),
        }
    }

    #[tokio::test]
    async fn lock_clears_credentials_of_every_tab() {
        let m: ConnManager<RdpTab> = ConnManager::new(Prompts::default());
        m.start("a".into(), async { Ok::<_, ()>(tab_with_creds()) }, |_| {});
        m.start("b".into(), async { Ok::<_, ()>(tab_with_creds()) }, |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        forget_credentials(&m);
        let mut empty = Vec::new();
        m.each(|t| empty.push(t.creds.is_empty()));
        assert_eq!(empty, vec![true, true]);
    }

    #[tokio::test]
    async fn close_during_prompt_cancels_and_drops_the_tab() {
        let prompts = Prompts::default();
        let m: ConnManager<RdpTab> = ConnManager::new(prompts.clone());
        m.start("a".into(), async { Ok::<_, ()>(tab_with_creds()) }, |_| {});
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (_id, rx) = prompts.ask("a");
        m.close("a");
        assert!(matches!(rx.await, Ok(PromptAnswer::Cancelled)));
        assert!(m.with("a", |_| ()).is_none(), "entry (and its credentials) gone");
        assert_eq!(m.active(), 0);
    }
}
