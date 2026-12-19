//! XML export and import of sessions.

use super::*;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// The token of an import preview: the file's SHA-256, the vault revision, mode and scope,
/// hashed. Nothing of the vault's content goes into it (it reaches the page).
fn import_token(file_hash: &[u8; 32], revision: u64, mode: ImportMode, scope: Option<Uuid>) -> String {
    let mode = match mode {
        ImportMode::Merge => "merge",
        ImportMode::Sync => "sync",
    };
    let scope = scope.map(|s| s.to_string()).unwrap_or_default();
    let mut input = b"rak-import-1\0".to_vec();
    input.extend_from_slice(file_hash);
    input.extend_from_slice(format!("\0{revision}\0{mode}\0{scope}").as_bytes());
    sha256(&input).iter().map(|x| format!("{x:02x}")).collect()
}

impl VaultService {
    /// The session tree as XML, or the subtree of folder `folder_id` (no secrets; plan 13);
    /// `import.too_deep` for folders nested deeper than the import takes.
    pub fn sessions_export_xml(&self, folder_id: Option<&str>) -> Res<String> {
        let root = folder_id.map(parse_id).transpose()?;
        let data = &self.vault()?.data;
        if root.is_some_and(|r| !data.folders.iter().any(|f| f.id == r)) {
            return Err(CommandError::invalid());
        }
        // Deeper than the import takes: such a file could not be read back.
        crate::sessions_xml::emit(data, root).map_err(|_| CommandError::new("import.too_deep"))
    }

    /// Plans importing the file `bytes` (read from `path`, a path the core's own dialog
    /// chose) in `mode`; `scope_folder_id`: the folder a folder export was made of. Nothing
    /// changes. Without errors the preview carries the token `sessions_import_apply` takes.
    pub fn sessions_import_preview(
        &mut self,
        path: &Path,
        bytes: &[u8],
        mode: ImportMode,
        scope_folder_id: Option<&str>,
    ) -> Res<ImportPreviewDto> {
        let scope = scope_folder_id.map(parse_id).transpose()?;
        self.import_pending = None;
        let v = self.vault()?;
        if scope.is_some_and(|s| !v.data.folders.iter().any(|f| f.id == s)) {
            return Err(CommandError::invalid());
        }
        let mut preview = crate::import::plan(&v.data, bytes, mode, scope, now_ms()).preview;
        if preview.errors.is_empty() {
            let file_hash = sha256(bytes);
            preview.token = import_token(&file_hash, v.floor().revision, mode, scope);
            let pending = ImportPending {
                token: preview.token.clone(),
                path: path.to_path_buf(),
                file_hash,
                mode,
                scope,
                seen: v.data.clone(),
                preview: preview.clone(),
            };
            self.import_pending = Some(Box::new(pending));
        }
        Ok(preview)
    }

    /// The file the preview with `token` read; `import.stale` for any other token.
    pub fn import_pending_path(&self, token: &str) -> Res<PathBuf> {
        self.vault()?;
        match &self.import_pending {
            Some(p) if !token.is_empty() && p.token == token => Ok(p.path.clone()),
            _ => Err(CommandError::new("import.stale")),
        }
    }

    /// The preview with `token`, planned again from the file `bytes` (read again) and the
    /// vault now: `import.stale` unless file, vault revision and state, mode, scope and the
    /// outcome are exactly what the preview showed.
    fn import_replan(&self, token: &str, bytes: &[u8]) -> Res<crate::import::Plan> {
        let stale = || CommandError::new("import.stale");
        let v = self.vault()?;
        let p = self.import_pending.as_deref().filter(|p| !token.is_empty() && p.token == token).ok_or_else(stale)?;
        let file_hash = sha256(bytes);
        if file_hash != p.file_hash || import_token(&file_hash, v.floor().revision, p.mode, p.scope) != p.token || v.data != p.seen {
            return Err(stale());
        }
        let mut plan = crate::import::plan(&v.data, bytes, p.mode, p.scope, now_ms());
        plan.preview.token.clone_from(&p.token);
        if plan.data.is_none() || plan.preview != p.preview {
            return Err(stale());
        }
        Ok(plan)
    }

    /// What applying the preview `token` deletes or removes (names), for the native
    /// question; checked like the apply.
    pub fn sessions_import_confirmation(&self, token: &str, bytes: &[u8]) -> Res<crate::import::Confirmation> {
        Ok(self.import_replan(token, bytes)?.confirmation())
    }

    /// Applies the preview `token` to the file `bytes` (read again): the in-memory state
    /// becomes the planned one and is saved like any change (merge, conflicts, format-4
    /// question). Every entry of this write is noted "import", plus an `Imported` summary.
    /// Deleting records or removing stored passwords and keys needs `confirmed` to name
    /// exactly them (the command asked natively). Unsaved own changes or queued vault events
    /// are `import.unsaved`: nothing is applied, so the note "import" can only ever go to
    /// the records the import changes (later hand edits get none). No
    /// target is confirmed (spec 10.6): a changed or new target with a stored secret asks on
    /// connect. A failed save that keeps no change undoes all of it, summary and note
    /// included; a change that waits (question, conflict, busy) keeps them for its save.
    pub fn sessions_import_apply(
        &mut self,
        token: &str,
        bytes: &[u8],
        confirmed: &crate::import::Confirmation,
    ) -> Res<ImportResultDto> {
        let plan = self.import_replan(token, bytes)?;
        let needed = plan.confirmation();
        if !needed.is_empty() && needed != *confirmed {
            return Err(CommandError::invalid());
        }
        let v = self.vault()?;
        if self.unsaved || v.has_own_change() || v.has_pending_events() {
            return Err(CommandError::new("import.unsaved"));
        }
        let preview = &plan.preview;
        let result = ImportResultDto {
            created: preview.created,
            changed: preview.changed,
            deleted: u32::try_from(preview.deleted.len()).unwrap_or(u32::MAX),
        };
        let Some(data) = plan.data else { return Err(CommandError::new("import.stale")) };
        // A file that changes nothing (the vault's own export, read in again) writes
        // nothing: no file write, no `Imported` entry in the log.
        if data == self.vault()?.data {
            self.import_pending = None;
            return Ok(result);
        }
        let count = |n: u32| Some(n.to_string());
        let before = self.snapshot()?;
        let team = self.team_id()?;
        self.import_pending = None;
        let v = self.vault_mut()?;
        v.data = data;
        v.set_change_note(Some("import".into()), plan.touched.clone());
        v.push_event(PendingEntry {
            action: AuditAction::Imported,
            kind: AuditKind::Vault,
            record: None,
            name: String::new(),
            fields: vec![
                audit::plain("created", None, count(result.created)),
                audit::plain("changed", None, count(result.changed)),
                audit::plain("deleted", None, count(result.deleted)),
            ],
            note: Some("import".into()),
        });
        let saved = self.persist(&Picks::new());
        let kept = saved.as_ref().err().is_none_or(|(_, kept)| *kept);
        if !kept {
            if let Some(v) = self.vault.as_mut() {
                v.data = before;
                v.retract_last_event();
                v.set_change_note(None, Default::default());
            }
        } else if let Some(vault_id) = team {
            // A new target: the Telnet warning comes again, as after an editor save.
            for id in plan.retargeted {
                if self.vault.as_ref().is_some_and(|v| v.data.sessions.iter().any(|s| s.id == id)) {
                    let _ = self.set_personal(vault_id, id, |p| p.insecure_ack = None);
                }
            }
        }
        saved.map_err(|(e, _)| e)?;
        Ok(result)
    }
}
