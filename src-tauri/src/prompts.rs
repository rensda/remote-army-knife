//! Questions the core asks the UI while connecting (credentials, transfer conflicts) and the
//! answers coming back through the `prompt_answer` command. Trusting a host key or certificate
//! is never asked here: the core asks in a native dialog of its own (`hostkeys::ask_trust`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::files::transfer::ConflictChoice;

/// Unanswered questions are given up after this long.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);

/// The user's answer. No `Debug`: it may carry passwords.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PromptAnswer {
    Credentials {
        values: Vec<Zeroizing<String>>,
        save: bool,
    },
    /// A transfer target exists (no time limit; cancelled with the tab).
    Conflict {
        choice: ConflictChoice,
        #[serde(default)]
        all: bool,
    },
    Cancelled,
}

#[derive(Default)]
struct Inner {
    next: u64,
    pending: HashMap<u64, (String, oneshot::Sender<PromptAnswer>)>,
}

/// Pending questions, keyed by id and remembered per tab so closing a tab can cancel them.
#[derive(Clone, Default)]
pub struct Prompts {
    inner: Arc<Mutex<Inner>>,
}

impl Prompts {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a question for `tab`; the receiver resolves when it is answered or cancelled.
    pub fn ask(&self, tab: &str) -> (u64, oneshot::Receiver<PromptAnswer>) {
        let (tx, rx) = oneshot::channel();
        let mut g = self.lock();
        g.next += 1;
        let id = g.next;
        g.pending.insert(id, (tab.to_string(), tx));
        (id, rx)
    }

    /// Deliver an answer. `false` if the question is unknown or already answered.
    pub fn answer(&self, id: u64, a: PromptAnswer) -> bool {
        match self.lock().pending.remove(&id) {
            Some((_, tx)) => tx.send(a).is_ok(),
            None => false,
        }
    }

    /// Cancel every open question of a tab (tab closed).
    pub fn cancel_tab(&self, tab: &str) {
        let mut g = self.lock();
        let ids: Vec<u64> = g.pending.iter().filter(|(_, (t, _))| t == tab).map(|(id, _)| *id).collect();
        for id in ids {
            if let Some((_, tx)) = g.pending.remove(&id) {
                let _ = tx.send(PromptAnswer::Cancelled);
            }
        }
    }

    /// Forget a question without answering (timeout).
    pub fn forget(&self, id: u64) {
        self.lock().pending.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn answer_resolves_pending_prompt() {
        let p = Prompts::default();
        let (id, rx) = p.ask("t1");
        assert!(p.answer(id, PromptAnswer::Conflict { choice: ConflictChoice::Skip, all: false }));
        assert!(matches!(rx.await.unwrap(), PromptAnswer::Conflict { choice: ConflictChoice::Skip, all: false }));
    }

    #[tokio::test]
    async fn cancel_resolves_pending_prompt() {
        let p = Prompts::default();
        let (_, rx1) = p.ask("t1");
        let (id2, rx2) = p.ask("t2");
        p.cancel_tab("t1");
        assert!(matches!(rx1.await.unwrap(), PromptAnswer::Cancelled));
        assert!(p.answer(id2, PromptAnswer::Cancelled));
        assert!(matches!(rx2.await.unwrap(), PromptAnswer::Cancelled));
    }

    #[tokio::test]
    async fn answering_unknown_id_returns_false() {
        let p = Prompts::default();
        assert!(!p.answer(42, PromptAnswer::Cancelled));
        let (id, _rx) = p.ask("t");
        assert!(p.answer(id, PromptAnswer::Cancelled));
        assert!(!p.answer(id, PromptAnswer::Cancelled), "answered twice");
    }

    #[test]
    fn answer_json_shapes() {
        let a: PromptAnswer = serde_json::from_str(r#"{"kind":"credentials","values":["pw"],"save":true}"#).unwrap();
        match a {
            PromptAnswer::Credentials { values, save } => {
                assert_eq!(values[0].as_str(), "pw");
                assert!(save);
            }
            _ => panic!(),
        }
        let a: PromptAnswer = serde_json::from_str(r#"{"kind":"cancelled"}"#).unwrap();
        assert!(matches!(a, PromptAnswer::Cancelled));
    }

    #[test]
    fn the_page_cannot_answer_a_host_key_question() {
        // Trust is asked in the core's own dialog only; the page has no answer for it.
        for json in [r#"{"kind":"hostKey","trust":true}"#, r#"{"kind":"hostKey","trust":false}"#] {
            assert!(serde_json::from_str::<PromptAnswer>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn conflict_answer_deserializes() {
        let a: PromptAnswer = serde_json::from_str(r#"{"kind":"conflict","choice":"keepboth","all":true}"#).unwrap();
        assert!(matches!(a, PromptAnswer::Conflict { choice: ConflictChoice::KeepBoth, all: true }));
        let a: PromptAnswer = serde_json::from_str(r#"{"kind":"conflict","choice":"skip"}"#).unwrap();
        assert!(matches!(a, PromptAnswer::Conflict { choice: ConflictChoice::Skip, all: false }));
    }
}
