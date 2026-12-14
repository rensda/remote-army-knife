# Tree, Folder Icons, Audit Log, XML Import/Export (Plan 13) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** RAK 1.5.0 adds an always-visible sidebar toggle, a personal Favorites folder, team-wide folder icons and colours, a tamper-evident audit log inside the vault, and a strict, secret-free XML export/import of the session tree, all behind one vault format change (version 4).

**Architecture:**
- **`crates/rm-vault`:**
  - `Folder` gains `icon`/`color`;
  - `VaultData` gains `audit` (entries) and `audit_policy` (one mergeable record);
  - new module `audit.rs` holds entry, hash chain, diff, verify and prune as pure functions;
  - `store.rs` turns this PC's own changes into chained entries at write time, under the write lock, after the merge;
  - every save writes format 4.
- **`src-tauri`:**
  - the format-4 team question (same pattern as `vault.upgrade_question`);
  - a per-PC chain mark in the settings, the integrity check and audit commands;
  - new modules `sessions_xml.rs` (emit and strict parse) and `import.rs` (plan, preview, apply), with file paths only from the core's own dialogs.
- **UI:**
  - sidebar button, Favorites folder, icon/colour picker;
  - audit log dialog, retention dialog, import preview dialog.

**Tech Stack:** Rust (Tauri 2), `rmp-serde`, `sha2` 0.11 (rm-vault), `quick-xml` 0.42 (already in `Cargo.lock`; becomes a direct dependency of `src-tauri`, see Task 9), React/TS, Vitest, i18next (de/en/fr/es/it).

**Spec:** `docs/superpowers/specs/2026-12-01-13-tree-audit-import-design.md`

## Global Constraints

**Vault format**
- `FORMAT_VERSION` 3 → **4**. Every save in 1.5 writes version 4, for team and personal vaults alike. 1.5 still opens versions 1–3. Versions 1–3 stay readable by `Header::parse`; a file at version 4 is refused by `parse_with_max(bytes, 3)` (that is how 1.4 behaves).
- Team vault (`vault_id` set) still on version ≤ 3: the first save asks `vault.format4_question`. Declined → nothing is written, the change waits (`status.unsaved`), and a version-3 file is never written by 1.5.

**Folder icons and colours**
- Icon keys: `folder`, `company`, `site`, `datacenter`, `cloud`, `network`, `customer`, `lab`, `security`, `home`. Colour keys: `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `gray`. Absent = default (icon `folder`, no colour).
- An unknown key read from the vault is kept unchanged on save. A save of a new value accepts only the known keys.

**Audit log**
- Never a secret value, hash or length. Passwords, keys and passphrases appear only as "changed".
- Entries are made at write time from base → written state, limited to records this PC changed. A record whose conflict was resolved "theirs" gets no entry. Merged-in colleague changes get no entry.
- Retention defaults: **730 days**, **50,000 entries**. Minimums: **90 days**, **1,000 entries**. Lowering a limit needs a native confirmation and is logged.
- Chain: SHA-256 over the canonical entry including `prev`. Entries get `seq` and `prev` only inside `save_with`/`write_back` under the write lock.
- Integrity failure: warning in the audit dialog and the status bar. The mark does not advance until "Hinweis gesehen" (native confirmation) writes an acknowledgement entry.
- Not logged: favourite toggles, reads, unlocks, exports.

**XML**
- Root `<rak-sessions version="1">`, elements `folder` and `session`.
  - Folder attributes: `id`, `name`, `icon`, `color`.
  - Session attributes: `id`, `name`, `protocol`, `host`, `port`, `user`, `credential`, `auth`, `notes`.
- Limits: ≤ 10 MiB, ≤ 20,000 sessions, ≤ 5,000 folders, depth ≤ 32. UTF-8 with or without BOM. `<!DOCTYPE` is rejected; only the five predefined entities are allowed. Unknown elements and attributes are errors with a line number.
- Never in the file: passwords, keys, passphrases, credential contents (only the credential **name**), known hosts, fingerprints, favourites, personal settings, bindings.
- Import never confirms a target (`confirm_saved` is never called for imported changes).

**Project rules**
- File paths only from the core's own dialogs: new purposes `"sessions-export"`, `"sessions-import"`, `"audit-export"` in `pick_purpose`/`path_allowed`.
- Steps that delete or weaken go through `native_confirm` (commands.rs), never only the page.
- Locales de/en/fr/es/it. Non-ASCII locale edits only through a Node script, then `npm run translations`.
- `npm run check` green after every task. Commits use the noreply identity and end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A teammate's 1.4 meets a version-4 file.** They must get a refusal, never a silent downgrade. Pinned by `v4_file_is_refused_by_a_version3_reader` (Task 1).
2. **Two PCs save at nearly the same time, each with its own log entries.** The chain must stay linear and verify on both. Pinned by `concurrent_saves_keep_one_linear_chain` (Task 3).
3. **An exported file from a vault with every kind of secret is opened in Notepad.** No secret value may appear in it. Pinned by `export_never_contains_secret_values` (Task 9).
4. **A hand-edited file re-points a session with a stored admin password to another host.** The next connect must ask. Pinned by `import_change_of_target_is_not_confirmed` (Task 11).
5. **Restore from backup on PC A while PC B has a chain mark.** B must not raise a false alarm. Pinned by `restore_keeps_the_newer_audit_chain` (Task 3) and `mark_survives_a_restore_on_another_pc` (Task 4).

---

### Task 1: Format 4 and folder icon/colour fields (rm-vault)

**Files:**
- Modify: `crates/rm-vault/src/format.rs` (`FORMAT_VERSION`, wraps array to 4, `for_data`, `new_header`, `decode` wrap prep)
- Modify: `crates/rm-vault/src/model.rs` (`Folder`)
- Test: in-file `#[cfg(test)]` modules of both

**Interfaces:**
- Produces:
  - `Folder { …, #[serde(default)] icon: Option<String>, #[serde(default)] color: Option<String> }`;
  - `pub const FOLDER_ICONS: [&str; 10]`, `pub const FOLDER_COLORS: [&str; 8]` in `model.rs`;
  - `Header::for_data` returns version 4 for every `VaultData`.

- [ ] **Step 1: Failing tests:**
  - `every_save_writes_version_4`: personal and team data → `for_data(..).version == 4`;
  - `v4_file_is_refused_by_a_version3_reader`: `Header::parse_with_max(&v4_bytes, 3)` is `Err(UnsupportedVersion(4))`;
  - `v1_v2_v3_files_still_open_and_save_as_v4`;
  - `folder_icon_and_color_round_trip_and_unknown_keys_survive`: `icon: Some("rocket")` encodes, decodes and stays `Some("rocket")`;
  - `folder_without_icon_fields_reads_as_none` (msgpack of a 1.4-style `Folder` without the fields).
- [ ] **Step 2:** Run `cargo test -p rm-vault`, expect the new tests to FAIL.
- [ ] **Step 3: Implement.** Wraps become `[Option<Wrap>; 4]`. `new_header` and `decode` prepare a wrap for 4. `for_data` always picks 4; the `needs_v2`/`TEAM_VERSION` logic stays only for reading and for the format-4 question (`TEAM_VERSION` constant unchanged). Doc comment at the top of `format.rs`: list version 4 = "1.5: audit log and folder icons".
- [ ] **Step 4:** Run `cargo test -p rm-vault`, expect PASS. Run `npm run check`, expect green; fix `src-tauri` call sites that build `Folder` with the new fields set to `None`.
- [ ] **Step 5:** Commit `feat(vault): format 4 and folder icon/colour fields`.

### Task 2: Audit model and hash chain (rm-vault, pure)

**Files:**
- Create: `crates/rm-vault/src/audit.rs`
- Modify: `crates/rm-vault/src/model.rs` (`VaultData.audit`, `VaultData.audit_policy`), `crates/rm-vault/src/lib.rs` (pub mod)

**Interfaces:**
- Produces (all `pub`, serde camelCase not required inside the vault):
  - `struct AuditEntry { seq: u64, at_ms: i64, who: String, action: AuditAction, kind: AuditKind, record: Option<Uuid>, name: String, fields: Vec<FieldChange>, note: Option<String>, prev: [u8; 32], hash: [u8; 32] }`
  - `enum AuditAction { Created, Changed, Deleted, Moved, PasswordChanged, Restored, WrittenBack, FormatUpgraded, Imported, Pruned, PolicyChanged, CheckAcknowledged }`
  - `enum AuditKind { Folder, Session, Credential, KnownHost, Vault }`
  - `struct FieldChange { field: String, old: Option<String>, new: Option<String>, secret: bool }`. When `secret` is true, `old` and `new` are always `None`.
  - `struct AuditPolicy { max_age_days: u32, max_entries: u32, modified_ms: i64, modified_by: Option<String> }`, `Default` = 730 / 50,000; `const MIN_AGE_DAYS: u32 = 90; const MIN_ENTRIES: u32 = 1000;`
  - `struct PendingEntry { action, kind, record, name, fields, note }`: an entry before chaining.
  - `fn chain(log: &mut Vec<AuditEntry>, pending: Vec<PendingEntry>, who: &str, now_ms: i64)`: assigns `seq` = last+1 (or anchor+1), `prev` = last hash (or anchor hash), `hash`.
  - `fn entry_hash(e: &AuditEntry) -> [u8; 32]`: SHA-256 over a canonical byte encoding of every field except `hash`. The encoding is length-prefixed fields in declaration order, written by the implementer and documented in the function.
  - `enum ChainStatus { Ok, Broken { at_seq: u64 }, MarkMissing { mark_seq: u64 } }`; `fn verify(log: &[AuditEntry], mark: Option<(u64, [u8; 32])>) -> ChainStatus`.
  - `fn prune(log: &mut Vec<AuditEntry>, policy: &AuditPolicy, now_ms: i64) -> Option<PendingEntry>`: removes the oldest beyond either limit. Returns the `Pruned` entry, whose `fields` carry `anchor_seq`/`anchor_hash` of the last removed entry (hex). `verify` treats the first remaining entry's `prev` as valid when it equals a logged anchor, and treats a mark below the anchor as satisfied.
- `VaultData { …, #[serde(default)] audit: Vec<AuditEntry>, #[serde(default)] audit_policy: Option<AuditPolicy> }` (`None` = defaults).

- [ ] **Step 1: Failing tests in `audit.rs`:**
  - `chain_links_and_verifies`;
  - `edited_old_entry_is_detected` (change `name` of entry 2 → `Broken { at_seq: 2 }`);
  - `deleted_middle_entry_is_detected`;
  - `mark_must_exist_with_same_hash` (mark (5, h5), log rewritten from 5 → `MarkMissing { mark_seq: 5 }`);
  - `prune_by_count_and_age_keeps_newest_and_logs_anchor`;
  - `mark_below_logged_anchor_is_ok`;
  - `secret_field_change_never_carries_values` (constructor `FieldChange::secret("password")` gives `old == new == None`).
- [ ] **Step 2:** Run `cargo test -p rm-vault audit`, expect FAIL.
- [ ] **Step 3:** Implement as specified. No I/O and no clock inside the functions; `now_ms` is passed in.
- [ ] **Step 4:** Run `cargo test -p rm-vault`, expect PASS. Add the `audit` fields to `fuzz.rs` inputs if it builds `VaultData` by hand.
- [ ] **Step 5:** Commit `feat(vault): audit entries, hash chain, verify and prune`.

### Task 3: Audit entries at write time (rm-vault store + merge)

**Files:**
- Modify: `crates/rm-vault/src/store.rs` (`save_with`, `write_back`, `replace_content`, new `push_event`, `set_change_note`)
- Modify: `crates/rm-vault/src/merge.rs` (keep `theirs.audit`; merge `audit_policy` as one record)
- Modify: `crates/rm-vault/src/audit.rs` (`fn own_changes`)

**Interfaces:**
- Consumes: Task 2.
- Produces:
  - `fn own_changes(base: &VaultData, written: &VaultData, mine: &VaultData) -> Vec<PendingEntry>` in `audit.rs`. It covers records where `mine` differs from `base` **and** `written` equals `mine` for that record (so a "theirs" pick drops out). Kinds: folder, session, credential, known host. It lists field-level changes; secrets (`Auth` secrets, `Credential.password`) are reported only as `FieldChange::secret("password" | "privateKey" | "passphrase")`. `Moved` is used when only `folder`/`parent` changed.
  - `UnlockedVault::push_event(&mut self, e: PendingEntry)`: vault-level events (password changed, restored, written back, format upgraded, import summary, policy changed, check acknowledged). They wait until the next successful write.
  - `UnlockedVault::set_change_note(&mut self, note: Option<String>)`: copied into every entry `own_changes` makes on the next write, then cleared (used by the import with `"import"`).
- Merge rules:
  - The written `audit` is `theirs.audit` (or `base.audit` without a merge) plus this PC's newly chained entries.
  - `audit_policy` is merged like a record with key `"policy"` (new `RecordKind::AuditPolicy`), so a conflict appears in the existing conflict dialog.
- Vault events the store itself adds:
  - `write_back` adds `WrittenBack` to the write it makes;
  - `change_password` (which writes the file itself) adds `PasswordChanged`, without any value, and chains it in that write;
  - both chain any pending entries the same way `save_with` does (share one private helper `fn seal_audit(&mut self, data: &mut VaultData)`).
- Restore: `replace_content(backup)` keeps the current `audit` (the longer valid chain that contains the newest seq; as built, no chains are compared: the file's chain via the merge path, or the in-memory chain for a rolled-back write-back, see spec 9.4 note) and pushes `Restored` with the backup revision in `note`. `write_back` keeps the in-memory log.
- Pruning: `prune` runs inside `save_with` after chaining, with the merged policy; its `Pruned` entry is chained in the same write.

- [ ] **Step 1: Failing tests (`crates/rm-vault/tests/store.rs` and `audit.rs`):**
  - `own_edit_becomes_one_changed_entry_with_fields` (host 10.0.0.1 → 10.0.0.2 gives `FieldChange { field: "host", old: Some("10.0.0.1"), new: Some("10.0.0.2"), secret: false }`);
  - `password_change_is_logged_without_value`;
  - `conflict_picked_theirs_writes_no_entry`;
  - `merged_colleague_change_is_not_logged_by_me`;
  - `concurrent_saves_keep_one_linear_chain` (two `UnlockedVault`s on one file, both edit, save in turn → `verify(&audit, None) == Ok`, seqs 1..n without gaps, each entry's `who` is its writer);
  - `restore_keeps_the_newer_audit_chain`;
  - `note_applies_to_one_write_only`;
  - `prune_runs_on_save_and_logs_anchor`;
  - `policy_conflict_reported_as_record`;
  - `password_change_and_write_back_are_logged`.
- [ ] **Step 2:** Run `cargo test -p rm-vault`, expect FAIL.
- [ ] **Step 3:** Implement in `save_with` right after the merge and before `encode`: `own_changes` → add pending events → `chain` → `prune` → `chain` the pruned entry. Use `self.writer` for `who` and the same `now_ms()` as `last_writer`. On any error before the write, pending events stay queued.
- [ ] **Step 4:** Run `cargo test -p rm-vault`, expect PASS; run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(vault): log own changes at write time, keep the chain through merge and restore`.

### Task 4: Format-4 team question, chain mark and integrity check (core)

**Files:**
- Modify: `src-tauri/src/service.rs`, `src-tauri/src/settings.rs`, `src-tauri/src/dto.rs` (`VaultStatus`), `src-tauri/src/commands.rs`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - Error code `vault.format4_question` (same flow as `vault.upgrade_question`: `Err((CommandError::new("vault.format4_question"), true))`, the change kept). Command `vault_format4_upgrade(accept: bool) -> Res<()>`. Accepting pushes `FormatUpgraded` and saves. It is asked only for team vaults whose file is below version 4; personal vaults convert silently.
  - `Settings.audit_marks: HashMap<String, AuditMarkDto>` keyed by `mark_key` (same scheme as the rollback marks), `AuditMarkDto { seq: u64, hash: String /* hex */ }`.
  - `VaultStatus.audit_warning: Option<AuditWarningDto>` (`{ kind: "broken" | "markMissing", seq: u64 }`).
  - Command `audit_acknowledge() -> Res<()>`: `native_confirm` first (text: German/English like the other native confirmations, naming the seq). It then pushes `CheckAcknowledged` (fields: remembered seq and found status), saves, and sets the mark to the new tip.
- Check points:
  - after open, after `refresh_from` and after every own save, run `verify(audit, mark)`;
  - `Ok` advances the mark to the tip and saves the settings;
  - a failure sets `audit_warning` and leaves the mark untouched.

- [ ] **Step 1: Failing tests in `service.rs` tests:**
  - `team_vault_v3_asks_before_format4`;
  - `declined_format4_writes_nothing_and_keeps_change`;
  - `personal_vault_converts_without_question`;
  - `mark_advances_on_ok_check`;
  - `rewritten_log_sets_warning_and_mark_stays` (tamper with the file's log via a second store handle);
  - `acknowledge_logs_and_moves_mark`;
  - `mark_survives_a_restore_on_another_pc`.
- [ ] **Step 2:** Run `cargo test -p remote-manager service::`, expect FAIL.
- [ ] **Step 3:** Implement. Reuse `TeamUpgradeDialog`'s state machine names where they fit. The status bar offers saving again while `unsaved`.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(core): format-4 question, audit chain mark and integrity warning`.

### Task 5: Audit commands (list, export, policy) (core)

**Files:**
- Create: `src-tauri/src/audit_cmd.rs` (logic; `commands.rs` holds the thin `#[tauri::command]` wrappers)
- Modify: `src-tauri/src/commands.rs`, `src-tauri/src/lib.rs` (register), `src-tauri/src/dto.rs`, `capabilities/default.json` if command lists live there

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - `audit_list(filter: AuditFilter) -> Res<Vec<AuditEntryDto>>`. `AuditFilter { who: Option<String>, from_ms: Option<i64>, to_ms: Option<i64>, record: Option<String> }`. `AuditEntryDto` is camelCase, with `hash`/`prev` as hex and the time as ms. Newest first.
  - `audit_who() -> Res<Vec<String>>`: distinct `who` values, for the filter.
  - `audit_export(filter: AuditFilter, format: "csv" | "json", dest: PathBuf)`. It checks `path_allowed(.., "audit-export", ..)`. CSV columns: `time_utc;who;action;kind;name;fields;note;seq;hash`, separator `;`, RFC 4180 quoting, UTF-8 with BOM (Excel). `fields` is rendered as `field: old → new`, joined with `, `; secret fields as `field: geändert`/`changed` in the export's language. JSON is an array of `AuditEntryDto`.
  - `audit_policy_get() -> Res<AuditPolicyDto>` and `audit_policy_set(max_age_days: u32, max_entries: u32) -> Res<()>`. Values below the minimums → `invalid`. A value lower than the current one → `native_confirm` naming how many entries would go now; declined → `update.cancelled`-style code `audit.cancelled`. Then `PolicyChanged` (fields old → new) is pushed and saved.

- [ ] **Step 1: Failing tests:**
  - `list_filters_by_who_period_and_record`;
  - `csv_quotes_and_never_contains_secret_values`;
  - `json_export_is_array_of_dtos`;
  - `export_refuses_unpicked_path`;
  - `policy_below_minimum_is_invalid`;
  - `lowering_policy_requires_confirmation_and_is_logged` (confirm stubbed the way existing native-confirm tests do).
- [ ] **Step 2:** Run the tests, expect FAIL.
- [ ] **Step 3:** Implement. Add the purpose `"audit-export"` to `pick_purpose` with a `.csv`/`.json` filter in the core dialog.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(core): audit log list, export and retention commands`.

### Task 6: Audit UI (dialog, warning, retention, format-4 question)

**Files:**
- Create: `src/dialogs/AuditLogDialog.tsx`, `src/dialogs/AuditPolicyDialog.tsx`, `src/dialogs/Format4Dialog.tsx` + tests
- Modify: `src/api.ts`, `src/types.ts`, `src/layout/MainWindow.tsx` (menu Tresor → "Änderungsprotokoll…"), `src/layout/StatusBar.tsx`, `src/stores/vault.ts` (`SaveProblem` gains `"format4"` mapped from `vault.format4_question`), `src/locales/*.json`

**Interfaces:**
- Consumes: Task 4/5 commands and DTOs.

- [ ] **Step 1: Failing Vitest tests:**
  - `AuditLogDialog lists entries newest first and filters by user and period`;
  - `shows the integrity warning with "Hinweis gesehen" calling auditAcknowledge`;
  - `export buttons call auditExport after the core picker`;
  - `secret field changes render as "Passwort geändert"`;
  - `Format4Dialog accept/decline call vaultFormat4Upgrade`;
  - `status bar shows audit warning`.
- [ ] **Step 2:** Run `npx vitest run src/dialogs/Audit*`, expect FAIL.
- [ ] **Step 3:** Implement.
  - The dialog shows the honest-limit sentence from spec 9.4 in small text at the bottom.
  - Format-4 text, verbatim (de): „Dieser Tresor wird für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn danach nicht mehr öffnen, bis sie aktualisieren.“
  - Locale strings through a Node script, then `npm run translations`.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(ui): audit log dialog, retention, integrity warning, format-4 question`.

### Task 7: Folder icons and colours (core + UI)

**Files:**
- Create: `src/lib/folderIcons.tsx` (10 inline SVG components + palette map), tests
- Modify:
  - `src-tauri/src/service.rs`: `folder_save` gains `icon: Option<String>, color: Option<String>`;
  - `src-tauri/src/commands.rs`, `src-tauri/src/dto.rs`: `FolderDto` gains `icon`, `color`;
  - `src/layout/SessionTree.tsx`, the folder dialog in `src/dialogs/SimpleDialogs.tsx`, the context menu in `MainWindow.tsx` ("Symbol und Farbe…");
  - `src/styles` (or wherever theme tokens live): `--folder-<color>` for light and dark;
  - locales.

**Interfaces:**
- Consumes: Task 1 keys.
- Produces: `folder_save(id, parent_id, name, icon, color)`. A value that is neither a known key nor the folder's current stored value → `invalid`; `None` clears it.

- [ ] **Step 1: Failing tests:**
  - Rust: `folder_save_accepts_known_keys_and_rejects_others`, `folder_save_keeps_unknown_stored_key_when_unchanged`, `tree_dto_carries_icon_and_color`.
  - Vitest: `tree renders folder SVG icon and colour class`, `unknown icon key renders default folder icon`, `"Symbol und Farbe…" saves the picked keys`.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement. The emoji `📁` is replaced by the SVG. Moving a folder by drag keeps its icon and colour: the existing `onMoveFolder` path passes them through.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat: folder icons and colours`.

### Task 8: Sidebar toggle button and Favorites folder (UI + settings)

**Files:**
- Modify:
  - `src/layout/MainWindow.tsx`: button, shortcut, persisted state;
  - `src/layout/SessionTree.tsx`: virtual Favorites folder;
  - `src-tauri/src/settings.rs` + `src/types.ts`: `Settings.sidebar_visible: bool` (default `true`) and `Settings.favorites_collapsed: bool` (default `false`);
  - locales; tests.

**Interfaces:**
- Consumes: `SessionSummary.favorite` (effective value) and the existing favourite toggle API used by the context menu.

- [ ] **Step 1: Failing Vitest tests:**
  - `sidebar button stays at the same screen position when hidden and shown`;
  - `Ctrl+Shift+B toggles the sidebar and Ctrl+B does not`;
  - `sidebar state is saved and restored from settings`;
  - `Favorites folder lists favourites on top, hidden when there are none`;
  - `dropping a session on Favorites marks it favourite`;
  - `dropping from Favorites onto Favorites or elsewhere does not move the session`;
  - `search filters the Favorites folder too`.
  - Rust: `settings_default_sidebar_visible_true`.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement.
  - Tooltip: „Seitenleiste ein-/ausblenden (Strg+Umschalt+B)“ (macOS: ⌘⇧B).
  - The Favorites folder row has no context-menu entries for rename, delete, move, or icon and colour.
  - Its key in the tree is `"__favorites"`, never a UUID.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(ui): sidebar toggle button and Favorites folder`.

### Task 9: XML export (core)

**Files:**
- Create: `src-tauri/src/sessions_xml.rs` (emit side in this task)
- Modify: `src-tauri/Cargo.toml` (`quick-xml = "0.42"`, the version already in `Cargo.lock`; confirm `deny`/`audit` stay green), `src-tauri/src/commands.rs`, `src-tauri/src/service.rs`

**Interfaces:**
- Produces:
  - `pub fn emit(data: &VaultData, root: Option<Uuid>) -> String`: the whole tree, or the subtree of folder `root` including that folder element;
  - commands `sessions_export(dest: PathBuf, folder_id: Option<String>) -> Res<()>` with purpose `"sessions-export"` (filter `*.xml`).
- Format (spec 10.3):
  - XML declaration, then `<rak-sessions version="1">`;
  - two-space indent, one element per line;
  - attribute order exactly `id name icon color` for folders and `id name protocol host port user credential auth notes` for sessions; `port` always written; `credential` written only for `Auth::Credential`, else `auth`;
  - folders and sessions sorted like the tree (case-insensitive, numeric);
  - attribute values escaped (`& < > " '`), and newlines in notes as `&#10;`.

- [ ] **Step 1: Failing tests:**
  - `export_never_contains_secret_values` (a vault with a password, a key + passphrase, a credential password, and known hosts → none of those strings, and no fingerprint, in the output);
  - `export_matches_golden_file` (fixture `src-tauri/tests/fixtures/sessions-export.xml`);
  - `folder_export_contains_only_that_subtree`;
  - `notes_with_newlines_and_quotes_escape`;
  - `unknown_icon_key_is_written_unchanged`;
  - `export_refuses_unpicked_path`.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement with `quick-xml`'s writer or plain string building with an escaping helper; the implementer chooses.
- [ ] **Step 4:** Run `npm run check`, expect green, including `cargo deny` and `cargo audit`.
- [ ] **Step 5:** Commit `feat(core): export the session tree as XML without secrets`.

### Task 10: Strict XML parser (core)

**Files:**
- Modify: `src-tauri/src/sessions_xml.rs` (parse side)

**Interfaces:**
- Produces:
  - `pub fn parse(bytes: &[u8]) -> Result<ImportDoc, Vec<ParseError>>`, with `ParseError { line: u32, message_key: String, detail: String }`. The `message_key` values are i18n keys under `import.error.*`.
  - `ImportDoc { folders: Vec<XFolder> }` as a tree. `XFolder { id: Option<Uuid>, name, icon, color, line, children: Vec<XFolder>, sessions: Vec<XSession> }`; root-level sessions live in a synthetic root with `name = ""`.
  - `XSession { id: Option<Uuid>, name, protocol: Protocol, host, port: Option<u16>, user, credential: Option<String>, auth: Option<XAuth /* None, Agent, Password, Key */>, notes, line }`.
- Rules (Global Constraints, XML):
  - limits, BOM, and `<!DOCTYPE` rejected;
  - unknown elements and attributes are errors, and so are `credential` together with `auth`;
  - port 0 or > 65535, or an unknown protocol, is an error;
  - an empty `name` or `host` is an error;
  - `icon` and `color` are only syntax-checked here; whether an unknown key is allowed is the import's decision (Task 11);
  - names and hosts are cleaned with the same `clean_name` the session editor path uses (move it to a shared place if needed); a name still empty afterwards is an error.

- [ ] **Step 1: Failing tests:**
  - `parses_the_exported_golden_file_round_trip` (parse(emit(x)) describes x);
  - `doctype_is_rejected`;
  - `billion_laughs_is_rejected`;
  - `unknown_attribute_reports_line` (`prot="ssh"` on line 4 → `line == 4`);
  - `bom_is_accepted`;
  - `limits_are_enforced` (20,001 sessions; depth 33);
  - `credential_and_auth_together_is_an_error`;
  - `port_out_of_range_is_an_error`;
  - a property-style test that parsing random bytes never panics, using the crate's existing fuzz approach if one fits.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement with `quick-xml::Reader`, tracking the line number by counting newlines in the consumed buffer.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(core): strict XML parser for the session list`.

### Task 11: Import plan, preview and apply (core)

**Files:**
- Create: `src-tauri/src/import.rs`
- Modify: `src-tauri/src/service.rs`, `src-tauri/src/commands.rs`, `src-tauri/src/dto.rs`

**Interfaces:**
- Consumes: Task 10 `ImportDoc`; Task 3 `set_change_note`, `push_event`.
- Produces:
  - `sessions_import_preview(path: PathBuf, mode: ImportMode, scope_folder_id: Option<String>) -> Res<ImportPreviewDto>`. Purpose `"sessions-import"`. `ImportMode = "merge" | "sync"`. `scope_folder_id` comes from a folder export's root element id when present.
  - `ImportPreviewDto { created: u32, changed: u32, deleted: Vec<String /* names */>, unchanged: u32, warnings: Vec<ImportNoteDto>, errors: Vec<ImportNoteDto>, token: String }`. `ImportNoteDto { line, key, detail }`; warnings include "gespeichertes Passwort wird entfernt" per session.
  - `sessions_import_apply(token: String) -> Res<ImportResultDto>`. The token binds the apply to the exact file bytes (SHA-256) and the vault revision the preview saw. A different file or vault state → `import.stale`. In `sync` mode with deletions, it calls `native_confirm` first, naming the count and the first 5 names.
- Rules (spec 10.5, verbatim decisions):
  - Matching:
    - by `id` when it exists in the vault;
    - else by folder path + name when exactly one session matches;
    - else new.
  - An unknown `id` counts as no id.
  - Missing optional attributes mean the default, except `auth`/`credential` (missing = unchanged for an existing session, `none` for a new one) and session options (unchanged).
  - `auth="password"|"key"` on a new session, or on one with a different auth kind → error. The same kind → the stored secret is unchanged.
  - `credential` names an entry that is missing or ambiguous → error.
  - Icon or colour key unknown and not equal to the matched folder's stored key → error.
  - Any error → nothing applied.
  - `sync` deletes sessions and empty folders that are missing from the file, only within the scope (the whole tree, or the scope folder).
  - Apply:
    - `set_change_note(Some("import"))`;
    - push the summary event `Imported` with fields `created/changed/deleted` counts;
    - save through the normal path (merge, conflicts, format-4 question);
    - **never** call `confirm_saved` for imported sessions.

- [ ] **Step 1: Failing tests:**
  - `match_by_id_survives_rename_and_move`;
  - `match_by_path_and_name_without_id`;
  - `ambiguous_path_name_creates_new`;
  - `missing_auth_keeps_stored_password`;
  - `auth_none_removes_password_with_warning`;
  - `auth_password_on_new_session_is_error`;
  - `unknown_credential_name_is_error`;
  - `merge_mode_never_deletes`;
  - `sync_mode_deletes_only_inside_scope`;
  - `sync_delete_requires_native_confirmation`;
  - `stale_token_is_refused`;
  - `import_change_of_target_is_not_confirmed` (a session with a stored password gets a new host by import → `check_binding` asks);
  - `new_session_with_credential_by_import_asks_on_connect`;
  - `import_writes_entries_with_note_and_summary`;
  - `any_error_applies_nothing`.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement. The preview computes the full new `VaultData` in memory and diffs it; apply replaces the in-memory data with exactly that state and saves.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(core): XML import with preview, two modes and no target confirmation`.

### Task 12: Import/export UI

**Files:**
- Create: `src/dialogs/ImportDialog.tsx` + test
- Modify: `src/layout/MainWindow.tsx`:
  - Datei → „Sitzungsliste exportieren…“ / „Sitzungsliste importieren…“;
  - folder context menu → „Diesen Ordner exportieren…“.
- Also modify: `src/api.ts`, `src/types.ts`, locales.

**Interfaces:**
- Consumes: Task 9/11 commands; the core pickers for `"sessions-export"`/`"sessions-import"`.

- [ ] **Step 1: Failing Vitest tests:**
  - `import shows counts, errors with line numbers and blocks apply on errors`;
  - `merge mode is preselected; sync needs the checkbox`;
  - `sync lists the sessions to be deleted by name`;
  - `apply calls sessionsImportApply with the preview token`;
  - `export dialog shows the network-map sentence`;
  - `folder context menu exports that folder`.
- [ ] **Step 2:** Run them, expect FAIL.
- [ ] **Step 3:** Implement.
  - Export hint, verbatim (de): „Die Datei enthält keine Passwörter, aber Hostnamen, Adressen, Benutzernamen und Notizen – sie ist eine Karte Ihres Netzwerks.“
  - Mode labels: „Nur hinzufügen und ändern“ and „Auch löschen, was in der Datei fehlt“.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `feat(ui): session list import and export`.

### Task 13: Docs, version 1.5.0, size measurement, acceptance list

**Files:**
- Modify:
  - `README.md`: new sections "Sidebar", "Favorites", "Folder icons", "Change log (audit)" with the honest limits, "Import/export (XML)" with a format reference table and examples, and "Upgrading the team to 1.5";
  - `CHANGELOG.md` (`## 1.5.0 – unreleased`);
  - the version in every place 1.4.0 was bumped in plan 12 (`package.json`, `src-tauri/Cargo.toml`, `tauri.conf.json`, workspace crates).
- Create: `docs/superpowers/spikes/2026-12-01-plan13-acceptance.md`.

- [ ] **Step 1:** Measure: build a vault with 50,000 audit entries plus 2,000 sessions in a test marked `#[ignore]` (`audit_size_and_save_time`). Print the file size and the save time. Record both numbers in the acceptance doc. If one save takes > 2 s on the dev PC, stop and report: compression in the payload is then a ruling for the controller.
- [ ] **Step 2:** Check that a version-3 reader's refusal maps to a clear message. Run the 1.4.0 MSI from the release against a v4 test vault, or reason from `vault.unsupported_version`'s text in 1.4's locales. Write the result and the README sentence „Alle im Team zuerst auf 1.5 aktualisieren“.
- [ ] **Step 3:** Write the docs and the version bump. Write the acceptance list with the manual GUI steps:
  - W1–W8 on Windows: sidebar button and shortcut; Favorites folder; icon/colour; audit list, filter and export; tamper warning and acknowledge; format-4 question with two PCs or two RAK instances; export → edit in Notepad → import both modes; target question after an import re-point.
  - M1–M3 on the Mac: sidebar shortcut ⌘⇧B, icons rendering, import/export round trip.
- [ ] **Step 4:** Run `npm run check`, expect green.
- [ ] **Step 5:** Commit `docs: plan 13 docs, version 1.5.0, acceptance list`.
