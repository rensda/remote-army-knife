//! `TransferUi` for the app: events go to the tab's channel, conflicts are asked through
//! the shared prompt broker (answered with `prompt_answer`).

use async_trait::async_trait;
use tauri::ipc::Channel;

use super::transfer::{ConflictAnswer, ConflictChoice, TransferEvent, TransferUi};
use crate::prompts::{PromptAnswer, Prompts};

pub struct TauriTransferUi {
    pub tab: String,
    pub prompts: Prompts,
    pub channel: Channel<TransferEvent>,
}

#[async_trait]
impl TransferUi for TauriTransferUi {
    fn event(&self, e: TransferEvent) {
        let _ = self.channel.send(e);
    }

    /// No time limit: a big upload may wait until the user comes back. Closing the tab
    /// cancels the question (`Prompts::cancel_tab`).
    async fn conflict(&self, transfer: u64, name: &str, is_dir: bool) -> ConflictAnswer {
        let (prompt_id, rx) = self.prompts.ask(&self.tab);
        self.event(TransferEvent::Conflict { prompt_id, id: transfer, name: name.to_string(), is_dir });
        match rx.await {
            Ok(PromptAnswer::Conflict { choice, all }) => ConflictAnswer { choice, all },
            _ => ConflictAnswer { choice: ConflictChoice::Cancel, all: false },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn ui() -> (TauriTransferUi, Arc<Mutex<Vec<String>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let s2 = sent.clone();
        let channel = Channel::new(move |body| {
            if let tauri::ipc::InvokeResponseBody::Json(j) = body {
                s2.lock().unwrap().push(j);
            }
            Ok(())
        });
        (TauriTransferUi { tab: "t1".into(), prompts: Prompts::default(), channel }, sent)
    }

    #[tokio::test]
    async fn conflict_is_asked_and_answered() {
        let (ui, sent) = ui();
        let prompts = ui.prompts.clone();
        let task = tokio::spawn(async move { ui.conflict(4, "a.txt", false).await });
        let pid = loop {
            if let Some(j) = sent.lock().unwrap().first() {
                let v: serde_json::Value = serde_json::from_str(j).unwrap();
                assert_eq!(v["type"], "conflict");
                assert_eq!(v["id"], 4);
                assert_eq!(v["name"], "a.txt");
                break v["promptId"].as_u64().unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        let answer: PromptAnswer = serde_json::from_str(r#"{"kind":"conflict","choice":"keepboth","all":true}"#).unwrap();
        assert!(prompts.answer(pid, answer));
        let a = task.await.unwrap();
        assert_eq!((a.choice, a.all), (ConflictChoice::KeepBoth, true));
    }

    #[tokio::test]
    async fn cancel_tab_answers_conflict_with_cancel() {
        let (ui, sent) = ui();
        let prompts = ui.prompts.clone();
        let task = tokio::spawn(async move { ui.conflict(1, "x", true).await });
        while sent.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        prompts.cancel_tab("t1");
        assert_eq!(task.await.unwrap().choice, ConflictChoice::Cancel);
    }
}
