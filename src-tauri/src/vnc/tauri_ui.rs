//! Tauri side of a VNC tab: password question through the prompt broker, events to the UI,
//! the tab's copy of the password for "reconnect".

use async_trait::async_trait;
use tauri::ipc::Channel;
use zeroize::Zeroizing;

use super::client::{PasswordAnswer, VncConn, VncError, VncEvent, VncUi};
use crate::prompts::{PromptAnswer, Prompts, PROMPT_TIMEOUT};
use crate::rdp::creds::TabCreds;
use crate::ssh::manager::{Closeable, ConnManager};

/// What a VNC tab owns. After a failed connect the tab keeps an entry without a connection,
/// so its password survives until the next reconnect (spec 6).
pub struct VncTab {
    pub conn: Option<VncConn>,
    pub session_id: Option<String>,
    pub creds: TabCreds,
}

impl Closeable for VncTab {
    fn close(&self) {
        self.creds.clear();
        if let Some(c) = &self.conn {
            c.close();
        }
    }
}

/// Vault locked: no VNC tab may keep a password.
pub fn forget_vnc_credentials(m: &ConnManager<VncTab>) {
    m.each(|t| t.creds.clear());
}

/// The entry after a failed connect: the carried password stays unless it was refused.
pub fn vnc_tab_after_failure(e: &VncError, carried: TabCreds, session_id: Option<String>) -> VncTab {
    if matches!(e, VncError::AuthFailed | VncError::NoPassword) {
        carried.clear();
    }
    VncTab { conn: None, session_id, creds: carried }
}

/// The answer of the prompt: `[password]`, or `[user, password]` when the user was asked for.
pub fn password_answer(values: Vec<Zeroizing<String>>, save: bool, with_user: bool) -> Option<PasswordAnswer> {
    let mut it = values.into_iter();
    let user = if with_user { Some(it.next()?.to_string()) } else { None };
    it.next().map(|password| PasswordAnswer { user, password, save })
}

pub struct TauriVncUi {
    pub tab: String,
    pub prompts: Prompts,
    pub events: Channel<VncEvent>,
}

impl TauriVncUi {
    pub fn send(&self, e: VncEvent) {
        let _ = self.events.send(e);
    }
}

#[async_trait]
impl VncUi for TauriVncUi {
    async fn ask_password(&self, failed: u32, user: Option<&str>) -> Option<PasswordAnswer> {
        let (id, rx) = self.prompts.ask(&self.tab);
        self.send(VncEvent::Credentials { prompt_id: id, failed, username: user.map(str::to_string) });
        match tokio::time::timeout(PROMPT_TIMEOUT, rx).await {
            Ok(Ok(PromptAnswer::Credentials { values, save })) => password_answer(values, save, user.is_some()),
            Ok(Ok(_)) => None,
            _ => {
                self.prompts.forget(id);
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::Prompts;
    use crate::ssh::manager::ConnManager;

    fn creds() -> TabCreds {
        TabCreds::new("unraid", 5900, "", Zeroizing::new("pw".into()))
    }

    #[tokio::test]
    async fn lock_clears_credentials_of_every_vnc_tab() {
        let m: ConnManager<VncTab> = ConnManager::new(Prompts::default());
        for t in ["a", "b"] {
            m.start(
                t.into(),
                async { Ok::<_, ()>(VncTab { conn: Some(VncConn::detached()), session_id: None, creds: creds() }) },
                |_| {},
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        forget_vnc_credentials(&m);
        let mut empty = Vec::new();
        m.each(|t| empty.push(t.creds.is_empty()));
        assert_eq!(empty, vec![true, true]);
    }

    #[test]
    fn failure_keeps_password_unless_auth_failed() {
        for e in [VncError::Unreachable, VncError::Timeout, VncError::Disconnected, VncError::Tunnel("vnc.tunnel_failed")] {
            let t = vnc_tab_after_failure(&e, creds(), None);
            assert!(t.conn.is_none());
            assert!(!t.creds.is_empty(), "{e:?} keeps it");
        }
        for e in [VncError::AuthFailed, VncError::NoPassword] {
            assert!(vnc_tab_after_failure(&e, creds(), None).creds.is_empty(), "{e:?} drops it");
        }
    }

    #[test]
    fn password_answer_takes_the_first_value() {
        let a = password_answer(vec![Zeroizing::new("pw".into())], true, false).unwrap();
        assert_eq!((a.password.as_str(), a.save, a.user), ("pw", true, None));
        assert!(password_answer(Vec::new(), true, false).is_none());
    }

    #[test]
    fn password_answer_with_user_takes_user_then_password() {
        let v = || vec![Zeroizing::new("rene".to_string()), Zeroizing::new("pw".to_string())];
        let a = password_answer(v(), false, true).unwrap();
        assert_eq!((a.user.as_deref(), a.password.as_str()), (Some("rene"), "pw"));
        assert!(password_answer(vec![Zeroizing::new("pw".to_string())], false, true).is_none(), "user missing");
    }
}
