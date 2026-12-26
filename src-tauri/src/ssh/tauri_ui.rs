//! `SshUi` for the real app: output and events go to the tab through two IPC channels,
//! questions wait for `prompt_answer`.

use async_trait::async_trait;
use rm_vault::TrustKind;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use super::client::{
    ConnectionInfo, CredentialKind, CredentialReply, CredentialRequest, DisconnectReason, HostKeyQuestion, SshError, SshUi,
};
use crate::commands::{save_in_background, AppState};
use crate::dto::AddressDto;
use crate::hostkeys::{ask_trust_in_core, first_key_question, HostKeyStatus, TrustCheck};
use crate::prompts::{PromptAnswer, Prompts, PROMPT_TIMEOUT};
use crate::service::VaultService;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PromptDto {
    pub text: String,
    pub echo: bool,
}

/// Events for one terminal tab (JSON, `type` tag, camelCase fields).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SshEvent {
    /// The first event of every attempt: `address` is where this one goes.
    Connecting {
        address: AddressDto,
    },
    HostKeyChanged {
        host: String,
        port: u16,
        old_fingerprint: String,
        new_fingerprint: String,
        /// The vault trusts the new key: this colleague put it there in place of the one
        /// this PC trusted (M5, `modified_by` of the entry). `None`: the server changed.
        changed_by: Option<String>,
    },
    Credentials {
        prompt_id: u64,
        kind: &'static str,
        name: Option<String>,
        instructions: Option<String>,
        prompts: Vec<PromptDto>,
        attempt: u8,
        can_save: bool,
        /// Where the answer goes: not the tab's own address for the tunnel of a VNC tab.
        address: AddressDto,
    },
    Connected {
        legacy: bool,
        /// File tabs: `"sftp"` or `"scp"`.
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'static str>,
    },
    Closed {
        reason: &'static str,
        exit_status: Option<u32>,
        message: Option<String>,
    },
    Error {
        code: String,
    },
}

pub struct TauriSshUi {
    pub app: AppHandle,
    pub tab: String,
    /// Label of the window the connect came from: the host-key question attaches to it.
    pub window: String,
    pub session_id: Option<String>,
    /// Where this connection goes (a password typed for it is saved only to a session still
    /// pointing there).
    pub address: AddressDto,
    pub prompts: Prompts,
    pub events: Channel<SshEvent>,
    /// Terminal output; `None` for file tabs.
    pub data: Option<Channel<InvokeResponseBody>>,
    /// A question went unanswered for [`PROMPT_TIMEOUT`]: the resulting "cancelled" is
    /// reported as `ssh.prompt_timeout`.
    pub timed_out: std::sync::atomic::AtomicBool,
}

/// Output for the terminal. Empty output is not sent, that would be [`send_end`].
pub fn send_output(data: &Channel<InvokeResponseBody>, utf8: Vec<u8>) {
    if !utf8.is_empty() {
        let _ = data.send(InvokeResponseBody::Raw(utf8));
    }
}

/// The end of the output, an empty message: a recording stops there. The `Closed` event does not
/// tell it, because Tauri keeps the order only within a channel, and larger output takes longer.
pub fn send_end(data: &Channel<InvokeResponseBody>) {
    let _ = data.send(InvokeResponseBody::Raw(Vec::new()));
}

/// What the tab hears when the connection to `at` has ended.
fn end_event(reason: DisconnectReason, at: &AddressDto) -> SshEvent {
    let (reason, exit_status, message) = match reason {
        DisconnectReason::ServerClosed { exit_status } => ("server", exit_status, None),
        DisconnectReason::Network(m) => ("network", None, Some(m)),
        // The same as if the key had changed before the login.
        DisconnectReason::HostKeyChanged { old: old_fingerprint, new: new_fingerprint } => {
            let (host, port) = (at.host.clone(), at.port);
            return SshEvent::HostKeyChanged { host, port, old_fingerprint, new_fingerprint, changed_by: None };
        }
        DisconnectReason::UserClosed => ("user", None, None),
    };
    SshEvent::Closed { reason, exit_status, message }
}

/// The error code for the UI; a cancel caused by an unanswered question says so.
pub fn error_code(e: &SshError, timed_out: bool) -> &'static str {
    match e {
        SshError::Cancelled if timed_out => "ssh.prompt_timeout",
        other => other.code(),
    }
}

impl TauriSshUi {
    pub fn send(&self, e: SshEvent) {
        let _ = self.events.send(e);
    }

    /// Ask the user and wait (max. [`PROMPT_TIMEOUT`]); `None` on timeout or cancel.
    async fn ask(&self, make: impl FnOnce(u64) -> SshEvent) -> Option<PromptAnswer> {
        let (id, rx) = self.prompts.ask(&self.tab);
        self.send(make(id));
        match tokio::time::timeout(PROMPT_TIMEOUT, rx).await {
            Ok(Ok(a)) => Some(a),
            Ok(Err(_)) => {
                self.prompts.forget(id);
                None
            }
            Err(_) => {
                self.prompts.forget(id);
                self.timed_out.store(true, std::sync::atomic::Ordering::SeqCst);
                None
            }
        }
    }

    /// Event for a failed connect.
    pub fn report_error(&self, host: &str, port: u16, e: &SshError) {
        match e {
            SshError::HostKeyChanged { old, new, changed_by } => self.send(SshEvent::HostKeyChanged {
                host: host.to_string(),
                port,
                old_fingerprint: old.clone(),
                new_fingerprint: new.clone(),
                changed_by: changed_by.clone(),
            }),
            other => {
                let timed_out = self.timed_out.load(std::sync::atomic::Ordering::SeqCst);
                self.send(SshEvent::Error { code: error_code(other, timed_out).to_string() })
            }
        }
    }
}

/// What there is to ask about the key of `q`, by what the vault and this PC know now (`q` holds what
/// they knew when the connection began). `Err`: it is refused, for it differs from the known one.
fn key_check(svc: &VaultService, session_id: Option<&str>, q: &HostKeyQuestion) -> Result<TrustCheck, SshError> {
    let Ok((status, ask_again)) = svc.host_key_known(session_id, &q.host, q.port, &q.algorithm, &q.fingerprint) else {
        return Ok(TrustCheck::Refused); // locked
    };
    match status {
        HostKeyStatus::Trusted => Ok(TrustCheck::Trusted),
        HostKeyStatus::Unknown { other_algorithms_known } => {
            let text = first_key_question(&q.host, q.port, &q.algorithm, &q.fingerprint, other_algorithms_known, ask_again);
            Ok(TrustCheck::Ask(text))
        }
        HostKeyStatus::Changed { old_fingerprint, changed_by } => {
            Err(SshError::HostKeyChanged { old: old_fingerprint, new: q.fingerprint.clone(), changed_by })
        }
    }
}

#[async_trait]
impl SshUi for TauriSshUi {
    async fn host_key(&self, q: HostKeyQuestion) -> Result<(), SshError> {
        // First contact: only the core asks, in a native dialog of its own, so a script in
        // the page cannot trust a key for the whole team.
        let refused = std::sync::Mutex::new(SshError::HostKeyRejected);
        let check = || {
            key_check(&self.app.state::<AppState>().svc(), self.session_id.as_deref(), &q).unwrap_or_else(|changed| {
                *refused.lock().unwrap_or_else(|e| e.into_inner()) = changed;
                TrustCheck::Refused
            })
        };
        match ask_trust_in_core(&self.app, &self.window, &self.prompts, &self.tab, check).await {
            true => Ok(()),
            false => Err(refused.into_inner().unwrap_or_else(|e| e.into_inner())),
        }
    }

    async fn credentials(&self, r: CredentialRequest) -> Option<CredentialReply> {
        let (kind, name, instructions, prompts) = match &r.kind {
            CredentialKind::Password => ("password", None, None, vec![PromptDto { text: String::new(), echo: false }]),
            CredentialKind::Passphrase => ("passphrase", None, None, vec![PromptDto { text: String::new(), echo: false }]),
            CredentialKind::Interactive { name, instructions, prompts } => (
                "interactive",
                Some(name.clone()),
                Some(instructions.clone()),
                prompts.iter().map(|(t, e)| PromptDto { text: t.clone(), echo: *e }).collect(),
            ),
        };
        let a = self
            .ask(|prompt_id| SshEvent::Credentials {
                prompt_id,
                kind,
                name,
                instructions,
                prompts,
                attempt: r.attempt,
                can_save: r.can_save,
                address: self.address.clone(),
            })
            .await;
        match a {
            Some(PromptAnswer::Credentials { values, save }) => Some(CredentialReply { values, save }),
            _ => None,
        }
    }

    fn connected(&self, info: ConnectionInfo) {
        self.send(SshEvent::Connected { legacy: info.legacy, mode: None });
    }

    fn output(&self, utf8: Vec<u8>) {
        if let Some(d) = &self.data {
            send_output(d, utf8);
        }
    }

    fn closed(&self, reason: DisconnectReason) {
        if let Some(d) = &self.data {
            send_end(d);
        }
        self.send(end_event(reason, &self.address));
    }

    fn host_key_trusted(&self, host: &str, port: u16, algorithm: &str, fingerprint: &str) -> Result<(), SshError> {
        // Vault locked meanwhile: the connection proceeds, the key is just not remembered.
        let mut now = HostKeyStatus::Trusted;
        save_in_background(&self.app, |svc| {
            now = svc.known_host_answered(self.session_id.as_deref(), host, port, algorithm, fingerprint)?;
            Ok(())
        });
        match now {
            HostKeyStatus::Changed { old_fingerprint, changed_by } => {
                Err(SshError::HostKeyChanged { old: old_fingerprint, new: fingerprint.to_string(), changed_by })
            }
            _ => Ok(()),
        }
    }

    fn password_to_save(&self, password: Zeroizing<String>) {
        if let Some(id) = &self.session_id {
            let (host, port) = (&self.address.host, self.address.port);
            save_in_background(&self.app, |svc| svc.session_store_login(id, host, port, None, None, &password));
        }
    }

    fn host_key_accepted(&self, host: &str, port: u16, fingerprint: &str) {
        // M5: the key this PC trusts at the session's target (only the local settings change).
        if let Some(id) = &self.session_id {
            let _ = self.app.state::<AppState>().svc().session_key_seen(id, TrustKind::SshHostKey, host, port, fingerprint);
        }
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn events_tell_the_address_of_the_connection() {
        let address = AddressDto::new("web01", 22, Some("admin"));
        let web01 = serde_json::json!({ "host": "web01", "port": 22, "username": "admin" });
        let j = serde_json::to_value(SshEvent::Connecting { address: address.clone() }).unwrap();
        assert_eq!(j, serde_json::json!({ "type": "connecting", "address": web01 }));
        let j = serde_json::to_value(SshEvent::Credentials {
            prompt_id: 1,
            kind: "password",
            name: None,
            instructions: None,
            prompts: Vec::new(),
            attempt: 1,
            can_save: false,
            address,
        })
        .unwrap();
        assert_eq!(j["address"], web01);
        // A session that ends because of another host key says so, not only that it is over.
        let at = AddressDto::new("web01", 22, Some("admin"));
        let changed = DisconnectReason::HostKeyChanged { old: "SHA256:a".into(), new: "SHA256:b".into() };
        assert_eq!(
            serde_json::to_value(end_event(changed, &at)).unwrap(),
            serde_json::json!({
                "type": "hostKeyChanged", "host": "web01", "port": 22,
                "oldFingerprint": "SHA256:a", "newFingerprint": "SHA256:b", "changedBy": null,
            })
        );
        // Telnet logs nobody in, a serial port has no network port.
        let j = serde_json::to_value(SshEvent::Connecting { address: AddressDto::new("COM3", 0, None) }).unwrap();
        assert_eq!(j["address"], serde_json::json!({ "host": "COM3", "port": 0 }));
    }
}

#[cfg(test)]
mod host_key_tests {
    use super::*;

    #[test]
    fn a_host_key_question_goes_by_what_is_known_when_it_is_shown() {
        let dir = tempfile::tempdir().unwrap();
        let mut svc = VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN));
        svc.vault_create(&dir.path().join("main.rmvault"), "master").unwrap();
        let q = |fingerprint: &str| HostKeyQuestion {
            host: "web01.example".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: fingerprint.into(),
            other_algorithms_known: false,
            ask_again: false,
        };
        let text = first_key_question("web01.example", 22, "ssh-ed25519", "SHA256:evil", false, false);
        assert_eq!(key_check(&svc, None, &q("SHA256:evil")), Ok(TrustCheck::Ask(text)));
        // Meanwhile the user trusts the real key in another tab: no question about that one, and the
        // other one is refused like any changed key.
        svc.known_host_trust("web01.example", 22, "ssh-ed25519", "SHA256:real").unwrap();
        assert_eq!(key_check(&svc, None, &q("SHA256:real")), Ok(TrustCheck::Trusted));
        let changed = SshError::HostKeyChanged { old: "SHA256:real".into(), new: "SHA256:evil".into(), changed_by: None };
        assert_eq!(key_check(&svc, None, &q("SHA256:evil")), Err(changed));
        // Or deletes it: the question says so.
        let id = svc.known_hosts_list().unwrap()[0].id.clone();
        let shown = svc.known_host_question(&id).unwrap();
        svc.known_host_delete(&shown).unwrap();
        let text = first_key_question("web01.example", 22, "ssh-ed25519", "SHA256:real", false, true);
        assert_eq!(key_check(&svc, None, &q("SHA256:real")), Ok(TrustCheck::Ask(text)));
        svc.vault_lock();
        assert_eq!(key_check(&svc, None, &q("SHA256:real")), Ok(TrustCheck::Refused));
    }
}

#[cfg(test)]
mod error_code_tests {
    use super::*;

    #[test]
    fn a_prompt_that_timed_out_has_its_own_code() {
        assert_eq!(error_code(&SshError::Cancelled, true), "ssh.prompt_timeout");
        assert_eq!(error_code(&SshError::Cancelled, false), "ssh.cancelled");
        assert_eq!(error_code(&SshError::AuthFailed, true), "ssh.auth_failed");
    }
}
