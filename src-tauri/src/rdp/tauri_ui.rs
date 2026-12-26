//! Tauri side of an RDP tab: questions through the prompt broker, events to the UI, trust
//! and passwords through the vault.

use async_trait::async_trait;
use rm_vault::TrustKind;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use super::cert::{trust_check, CertAsk};
use super::connect::{KnownCert, LoginAnswer, RdpError, RdpUi};
use super::creds::TabCreds;
use super::session::{RdpConn, RdpEvent};
use crate::commands::{save_in_background, AppState};
use crate::hostkeys::ask_trust_in_core;
use crate::prompts::{PromptAnswer, Prompts, PROMPT_TIMEOUT};
use crate::ssh::manager::{Closeable, ConnManager};

/// What an RDP tab owns. After a failed connect the tab keeps an entry without a
/// connection, so its credentials survive until the next reconnect (spec 6).
pub struct RdpTab {
    pub conn: Option<RdpConn>,
    pub session_id: Option<String>,
    pub creds: TabCreds,
}

impl Closeable for RdpTab {
    fn close(&self) {
        self.creds.clear();
        if let Some(c) = &self.conn {
            c.close();
        }
    }
}

/// The entry a tab keeps after a failed connect: the carried credentials stay unless the
/// login itself was refused (then they are wrong or unwanted).
pub fn tab_after_failure(e: &RdpError, carried: TabCreds, session_id: Option<String>) -> RdpTab {
    let keep = !matches!(
        e,
        RdpError::AuthFailed
            | RdpError::HyperVAuthFailed
            | RdpError::NoPassword
            | RdpError::AccountRestricted
            | RdpError::CertRejected
    );
    if !keep {
        carried.clear();
    }
    RdpTab { conn: None, session_id, creds: carried }
}
/// Vault locked: no RDP tab may keep a password.
pub fn forget_credentials(m: &ConnManager<RdpTab>) {
    m.each(|t| t.creds.clear());
}

/// The prompt's values: `[password]`, or `[user name, password]` when `username` was empty.
pub fn login_answer(username: &str, mut values: Vec<Zeroizing<String>>, save: bool) -> Option<LoginAnswer> {
    if username.is_empty() {
        if values.len() < 2 {
            return None;
        }
        let password = values.swap_remove(1);
        let user = values.swap_remove(0);
        Some(LoginAnswer { username: user.trim().to_string(), password, save: false })
    } else {
        let password = values.into_iter().next()?;
        Some(LoginAnswer { username: username.to_string(), password, save })
    }
}

pub struct TauriRdpUi {
    pub app: AppHandle,
    pub tab: String,
    /// Label of the window `rdp_connect` came from: the certificate question attaches to it.
    pub window: String,
    /// The stored session connected (M5: its confirmed certificate), `None` for a quick connect.
    pub session_id: Option<String>,
    pub prompts: Prompts,
    pub events: Channel<RdpEvent>,
    /// What the last question about a certificate went by.
    pub asked: std::sync::Mutex<KnownCert>,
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
    async fn confirm_cert(&self, host: &str, port: u16, ask: &CertAsk) -> bool {
        // New or changed: only the core asks, in a native dialog of its own, so a script in
        // the page cannot trust a certificate for the whole team.
        let check = || {
            let known = self.known_cert(host, port);
            *self.asked.lock().unwrap_or_else(|e| e.into_inner()) = known.clone();
            trust_check(host, port, ask, &known)
        };
        ask_trust_in_core(&self.app, &self.window, &self.prompts, &self.tab, check).await
    }

    async fn ask_login(&self, username: &str, failed: u32) -> Option<LoginAnswer> {
        let a = self.ask(|prompt_id| RdpEvent::Credentials { prompt_id, username: username.to_string(), failed }).await;
        match a {
            Some(PromptAnswer::Credentials { values, save }) => login_answer(username, values, save),
            _ => None,
        }
    }

    fn trust_cert(&self, host: &str, port: u16, fingerprint: &str) -> bool {
        let shown = self.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut refused = false;
        save_in_background(&self.app, |svc| {
            let saved = svc.rdp_cert_answered(self.session_id.as_deref(), host, port, fingerprint, &shown);
            refused = saved.as_ref().is_err_and(|e| e.code == "input.invalid");
            saved
        });
        !refused
    }

    fn known_cert(&self, host: &str, port: u16) -> KnownCert {
        let state = self.app.state::<AppState>();
        let known = state.svc().rdp_cert_known(self.session_id.as_deref(), host, port);
        known.unwrap_or_default()
    }

    fn cert_accepted(&self, host: &str, port: u16, fingerprint: &str) {
        // M5: the certificate this PC trusts at the session's target (local settings only).
        if let Some(id) = &self.session_id {
            let _ = self.app.state::<AppState>().svc().session_key_seen(id, TrustKind::RdpCert, host, port, fingerprint);
        }
    }

    fn cert_from_ca(&self, host: &str, port: u16, fingerprint: &str) {
        if let Some(id) = &self.session_id {
            let _ = self.app.state::<AppState>().svc().session_ca_cert_seen(id, host, port, fingerprint);
        }
    }

    fn kerberos_kdc(&self) -> Option<String> {
        let kdc = self.app.state::<AppState>().svc().settings_get().kerberos_kdc;
        kdc.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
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
            conn: Some(crate::rdp::session::RdpConn::detached()),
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

#[cfg(test)]
mod login_answer_tests {
    use super::*;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.into())
    }

    #[test]
    fn password_only_when_user_known() {
        let a = login_answer("alice", vec![z("pw")], true).unwrap();
        assert_eq!((a.username.as_str(), a.password.as_str(), a.save), ("alice", "pw", true));
        assert!(login_answer("alice", vec![], true).is_none());
    }

    #[test]
    fn user_and_password_when_user_unknown() {
        let a = login_answer("", vec![z(" bob "), z("pw")], true).unwrap();
        assert_eq!((a.username.as_str(), a.password.as_str(), a.save), ("bob", "pw", false));
        assert!(login_answer("", vec![z("pw")], true).is_none());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::prompts::Prompts;
    use crate::rdp::connect::RdpError;
    use crate::ssh::manager::ConnManager;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn creds() -> TabCreds {
        TabCreds::with_user("dc", 3389, "alice", "alice", Zeroizing::new("pw".into()))
    }

    #[test]
    fn failure_keeps_credentials_unless_login_was_rejected() {
        for e in [RdpError::Unreachable, RdpError::Timeout, RdpError::Disconnected, RdpError::Protocol("x".into())] {
            let t = tab_after_failure(&e, creds(), None);
            assert!(t.conn.is_none());
            assert!(!t.creds.is_empty(), "{e:?} keeps the password for the next reconnect");
        }
        for e in [RdpError::AuthFailed, RdpError::NoPassword, RdpError::AccountRestricted, RdpError::CertRejected] {
            assert!(tab_after_failure(&e, creds(), None).creds.is_empty(), "{e:?} drops it");
        }
    }

    #[tokio::test]
    async fn credentials_arriving_after_a_lock_are_cleared() {
        let m: ConnManager<RdpTab> = ConnManager::new(Prompts::default());
        let unlocked = Arc::new(AtomicBool::new(false));
        let u = unlocked.clone();
        m.reserve("main", "a").start_with_hook(
            async { Ok::<_, ()>(RdpTab { conn: None, session_id: None, creds: creds() }) },
            |_| {},
            move |t: &RdpTab| {
                if !u.load(Ordering::SeqCst) {
                    t.creds.clear();
                }
            },
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut empty = Vec::new();
        m.each(|t| empty.push(t.creds.is_empty()));
        assert_eq!(empty, vec![true]);
    }
}
