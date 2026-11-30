# Geteilter Tresor (RAK 1.2) – Umsetzungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Fünf Personen nutzen eine `.rmvault`-Datei auf einer SMB-Freigabe gleichzeitig. Änderungen anderer erscheinen von selbst, gleichzeitige Änderungen an verschiedenen Datensätzen werden ohne Rückfrage zusammengeführt, und nur echte Konflikte werden gefragt.

**Architecture:**
- **`rm-vault`:** bekommt Formatversion 3 (Team-Format mit `vault_id`), ein reines Drei-Wege-Zusammenführen pro Datensatz (`merge.rs`), eine Schreibsperre `<tresor>.writing` und ein `refresh` ohne KDF (mit dem bekannten Datenschlüssel).
- **Kern (`src-tauri`):** Der `VaultService` hält offene Konflikte und fragt beim ersten Speichern nach der Umstellung. Ein Hintergrund-Thread prüft alle 3 s die Datei und sendet `vault-refreshed` an alle Fenster.
- **Persönliches:** Favorit, Zoom-Schriftgröße und Telnet-Bestätigung wandern in die lokalen Einstellungen, Schlüssel ist `vault_id` + Session-`id`.

**Tech Stack:** Rust (rm-vault, Tauri 2), TypeScript/React, vitest, cargo test.

**Spec:** `docs/superpowers/specs/2026-11-29-shared-vault-design.md`

## Global Constraints

- Abfrage-Intervall **3 Sekunden**; Schreibsperre `<tresor>.writing`, neu versuchen alle **100 ms** bis **5 s**, verwaist nach **30 s**.
- Team-Format = **Formatversion 3**. Versionen 1 und 2 bleiben les- und schreibbar. Ohne `vault_id` wird wie in 1.1 geschrieben (1 bzw. 2).
- Umstellungsfrage (exakter Text de): „Dieser Tresor wird für den Teambetrieb umgestellt. Danach können ihn nur noch RAK 1.2 und neuer öffnen. Umstellen?“
- Statuszeile (de): „Tresor aktualisiert (von {{who}}, {{time}})“; `who` = `Benutzer@Rechner` (Windows-Anmeldename `USERNAME`, Rechner `COMPUTERNAME`).
- Keine Geheimnisse in `.writing` oder `.lock`; keine neuen schweren Abhängigkeiten; keine Netzwerkdienste.
- Dateizugriff des Hintergrund-Threads nie unter dem `svc`-Mutex.
- Allow-Liste neuer Befehle synchron in `build.rs`, `capabilities/default.json`, `generate_handler!`.
- Nicht-ASCII-Locale-Änderungen nur per Node-Merge-Skript; 5 Sprachen (en, de, fr, es, it).
- Version **1.2.0**.

**Ruling (beim Planen):** Die Spec sagt, persönliche Werte gelten vor der Umstellung nur im Speicher. Ein Favorit oder Zoom vor der Umstellung ist aber selbst ein Speichervorgang. Er löst darum die Umstellungsfrage aus. Bei „Nein“ wird er wie in 1.1 im Tresor gespeichert. Ein eigener Zwischenspeicher entfällt. Die Spec-Zeile in §4 wird in Task 4 entsprechend angepasst.

## Review Focus

1. **Langsame oder kurz nicht erreichbare Freigabe beim Abfragen:** Die Oberfläche bleibt bedienbar. Ein Lesefehler oder eine halb gelesene Datei (`Corrupt`) wird still übersprungen und beim nächsten Takt erneut versucht, ohne Dialog.
   → Task 5 `refresh_with_damaged_file_keeps_the_old_state_quietly`, `probe_needs_no_service_lock`.
2. **Uhren der Rechner gehen verschieden:** Eine Sperre mit Zeitstempel in der Zukunft darf nicht ewig blockieren. Verwaist heißt: dieselbe Sperre ist seit 30 s *von uns beobachtet* unverändert.
   → Task 3 `lock_with_future_time_is_taken_over_after_30s_observed`.
3. **Sperren, Autolock oder Programmende, während ein Konflikt offen ist:** Die eigene Änderung landet wie heute in der Wiederherstellungskopie.
   → Task 4 `lock_with_pending_merge_conflict_keeps_a_recovery_copy`.
4. **Löschen, während der Kollege die Session noch in einem Tab offen hat:** Der Tab läuft weiter. Reconnect sagt sauber „Session nicht mehr vorhanden“.
   → Task 6 `reconnect_after_session_deleted_elsewhere_shows_not_found`.
5. **Tab-Fenster (Plan 8) bekommen die Aktualisierung genauso.**
   → Task 6 `detached_window_refreshes_on_vault_refreshed`.

---

### Task 1: Formatversion 3 und neue Felder

**Files:**
- Modify: `crates/rm-vault/src/format.rs`, `crates/rm-vault/src/model.rs`, `crates/rm-vault/src/fuzz.rs` (Seeds)

**Interfaces:**
- Produces:
  - `VaultData.vault_id: Option<Uuid>` und `VaultData.last_writer: Option<Writer>`, beide `#[serde(default)]`.
  - `pub struct Writer { pub who: String, pub at_ms: i64 }`.
  - `modified_by: Option<String>` (`#[serde(default)]`) an `Session`, `Folder`, `Credential`, `KnownHost`.
  - `FORMAT_VERSION = 3`; `Header.wraps: [Option<Wrap>; 3]`.
  - `Header::for_data`: `vault_id.is_some()` → 3, sonst `needs_v2()` → 2, sonst 1.
  - `decode` bereitet die Wraps *aller* anderen Versionen vor; `new_header` erzeugt alle drei.

- [x] **Step 1: Tests in `format.rs`:**
  - `v3_written_when_vault_id_is_set`: Header-Version des kodierten Tresors = 3.
  - `without_vault_id_versions_1_and_2_stay`: wie bisher 1 bzw. 2.
  - `v3_refused_by_a_reader_that_knows_only_2`: `Header::parse_with_max(&b, 2)` → `UnsupportedVersion(3)`.
  - `v1_file_opens_and_saves_as_v3_after_vault_id`: alter Tresor öffnen, `vault_id` setzen, speichern → v3, öffnet wieder mit Passwort.
  - `future_version_rejected`: auf `b[8] = 4` / `UnsupportedVersion(4)` umstellen.
  - `old_payload_without_new_fields_loads`: msgpack ohne `vault_id`/`modified_by` → `None`.
- [x] **Step 2: Run** `cargo test -p rm-vault` — Expected: FAIL (Felder fehlen).
- [x] **Step 3: Implementieren** wie in Interfaces; Fuzz-Seeds um einen v3-Seed ergänzen.
- [x] **Step 4: Run** `cargo test -p rm-vault && cargo test --release -p remote-manager --features fuzzing --test fuzz_smoke` — Expected: PASS.
- [x] **Step 5: Commit** `feat(vault): format version 3 for team vaults, writer fields`.

### Task 2: Drei-Wege-Zusammenführen

**Files:**
- Create: `crates/rm-vault/src/merge.rs` (+ `pub mod merge` in `lib.rs`)

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum RecordKind { Folder, Session, Credential, KnownHost }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub enum Side { Mine, Theirs }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ChangeKind { Modified, Deleted }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct MergeConflict {
      pub kind: RecordKind,
      pub key: String,
      pub name: String,
      pub mine: ChangeKind,
      pub theirs: ChangeKind,
      pub theirs_by: Option<String>,
  }
  pub type Picks = std::collections::HashMap<(RecordKind, String), Side>;
  pub struct Merged { pub data: VaultData, pub restored: Vec<(RecordKind, String)> }
  pub fn merge(base: &VaultData, mine: &VaultData, theirs: &VaultData, picks: &Picks) -> Result<Merged, Vec<MergeConflict>>;
  ```
- **Schlüssel `key`:** für Folder/Session/Credential die `id` als String. Für KnownHost `"{host_lowercase}:{port}:{SshHostKey|RdpCert}"`.
- **Regeln:** Tabelle in Spec §3. „Geändert“ heißt Inhaltsvergleich ohne `modified_ms`/`modified_by`. Ein gelöschter Datensatz, auf den noch etwas verweist (`Session.folder`, `Folder.parent`, `Auth::Credential{id}`), kommt zurück und steht in `restored`.
- **Übrige Felder:** `schema` = Maximum; `vault_id` = theirs, sonst mine; Reihenfolge der Listen = theirs, neue eigene Einträge hinten.

- [x] **Step 1: Tests in `merge.rs`**, je einer pro Zeile der Spec-Tabelle:
  - `only_mine_changed_takes_mine`, `only_theirs_changed_takes_theirs`, `both_same_change_is_no_conflict`
  - `both_changed_differently_is_a_conflict` (Konflikt mit `mine == Modified`, `theirs == Modified`, `theirs_by` aus `modified_by`)
  - `mine_changed_theirs_deleted_is_a_conflict`, `mine_deleted_theirs_changed_is_a_conflict`
  - `both_added_keeps_both`
  - `pick_mine_and_pick_theirs_resolve`: mit `Picks` kein Fehler; Ergebnis enthält die gewählte Version, bei Löschen ohne den Datensatz.
  - `deleted_credential_still_used_is_restored`: Kollege löscht Credential C, ich stelle Session auf C um → C bleibt, `restored == [(Credential, C)]`.
  - `deleted_folder_with_new_session_is_restored`
  - `same_known_host_added_twice_stays_one`: gleicher Host/Port/Art, gleicher Fingerabdruck, verschiedene `id`s → ein Eintrag.
  - `same_known_host_with_other_fingerprint_is_a_conflict`
  - `modified_stamps_are_not_a_change`: nur `modified_ms` anders → kein Konflikt.
- [x] **Step 2: Run** `cargo test -p rm-vault merge` — Expected: FAIL (Modul fehlt).
- [x] **Step 3: Implementieren** `merge` (Maps nach `key`; erst entscheiden, dann Verweise reparieren).
- [x] **Step 4: Run** `cargo test -p rm-vault` — Expected: PASS.
- [x] **Step 5: Commit** `feat(vault): three-way merge per record`.

### Task 3: Schreibsperre, zusammenführendes Speichern, Neuladen

**Files:**
- Create: `crates/rm-vault/src/writelock.rs`
- Modify: `crates/rm-vault/src/store.rs`, `crates/rm-vault/src/error.rs`

**Interfaces:**
- Consumes: `merge::{merge, Picks, MergeConflict, Merged}` (Task 2), `Header::for_data` (Task 1).
- Produces:
  - `VaultError::MergeConflict(Vec<MergeConflict>)` → code `vault.merge_conflict`.
  - `VaultError::Busy { holder: String }` → `vault.busy`.
  - `VaultError::PasswordChanged` → `vault.password_changed`.
  - `UnlockedVault` bekommt das Feld `base: VaultData` (zuletzt gelesen/geschrieben) und `writer: String` (gesetzt mit `pub fn set_writer(&mut self, who: String)`).
  - `pub fn save(&mut self) -> Result<SaveOutcome, VaultError>` und `pub fn save_with(&mut self, picks: &Picks) -> Result<SaveOutcome, VaultError>`.
    - `pub struct SaveOutcome { pub merged_from: Option<String>, pub restored: Vec<(RecordKind, String)> }`.
    - Unter Sperre: Datei lesen.
      - Hash = geladen → schreiben.
      - Sonst ohne `vault_id` → `Conflict` (wie 1.1).
      - Sonst `decode_with_dek`. Bei abweichendem Salt/KDF → `PasswordChanged`.
      - Danach `merge(base, data, theirs, picks)`. Erfolg → schreiben; Konflikte → `MergeConflict`, `data` bleibt Meins.
    - Vor dem Schreiben: `modified_by = writer` für jeden Datensatz, der gegenüber `base` neu oder geändert ist; `last_writer = Writer { who, at_ms }`.
    - Nach dem Schreiben: `base = data`.
  - `pub fn file_stamp(path: &Path) -> io::Result<FileStamp>`, mit `pub struct FileStamp { len: u64, modified: SystemTime }`, `PartialEq`.
  - `pub fn refresh_from(&mut self, bytes: &[u8]) -> Result<Option<Writer>, VaultError>`: Hash gleich → `Ok(None)`; Salt/KDF anders → `PasswordChanged`; sonst `data = base = neu`, Hash/Revision übernehmen, `Ok(last_writer)`.
  - `pub fn stamp(&self) -> Option<FileStamp>` (Stand beim letzten Lesen/Schreiben).
  - `pub fn reopen(&mut self, password: &str) -> Result<(), VaultError>`: Datei mit neuem Passwort öffnen, eigene ungespeicherte Änderung per `merge` gegen den neuen Stand legen (Basis = alte `base`).
  - `writelock::acquire(path: &Path, who: &str, timeout: Duration) -> Result<WriteLock, VaultError>`. `WriteLock` entfernt die Datei bei `Drop`. Verwaist = Inhalt seit **30 s beobachtet** unverändert *oder* mtime älter als 30 s. Die Uhr ist für Tests injizierbar: `acquire_with(path, who, timeout, stale_after, now: impl Fn() -> Instant)`.

- [x] **Step 1: Tests** in `store.rs`, mit zwei `UnlockedVault::open` derselben Temp-Datei, beide mit `vault_id`:
  - `two_writers_on_different_sessions_both_survive`: A ändert S1, B ändert S2, A speichert, B speichert → Datei enthält beide; `B.save()` liefert `merged_from == Some("a@pc1")`.
  - `same_session_changed_twice_is_a_merge_conflict`: B → `MergeConflict` mit einem Eintrag; `save_with({S1: Theirs})` → A's Version steht in der Datei.
  - `legacy_vault_without_id_still_reports_conflict`
  - `password_changed_elsewhere_is_reported`: A ändert Passwort, B speichert → `PasswordChanged`; `B.reopen(neu)`, dann `save` → B's Änderung ist drin.
  - `refresh_from_takes_the_other_writers_state`: nach A's Speichern liefert `B.refresh_from(bytes)` `Some(writer a@pc1)`, und B sieht S1 neu.
  - `modified_by_is_stamped_only_on_changed_records`
- [x] **Step 2: Tests** in `writelock.rs`:
  - `second_acquire_waits_then_reports_busy`: Timeout 300 ms → `Busy { holder: "a@pc1" }`.
  - `released_lock_can_be_taken`
  - `stale_lock_by_mtime_is_removed`
  - `lock_with_future_time_is_taken_over_after_30s_observed` (injizierte Uhr, mtime in der Zukunft)
  - `lock_file_contains_no_secret`
- [x] **Step 3: Run** `cargo test -p rm-vault` — Expected: FAIL.
- [x] **Step 4: Implementieren.** `change_password` läuft ebenfalls unter der Sperre.
- [x] **Step 5: Run** `cargo test -p rm-vault` — Expected: PASS.
- [x] **Step 6: Commit** `feat(vault): write lock, merging save, refresh without KDF`.

### Task 4: Service – Umstellung, Konflikte, persönliche Werte, offene Formulare

**Files:**
- Modify: `src-tauri/src/service.rs`, `src-tauri/src/dto.rs`, `src-tauri/src/settings.rs`, `src-tauri/src/commands.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/default.json`, `src-tauri/src/lib.rs`
- Modify: Spec §4 (Satz zu „nur im Speicher“ gemäß Ruling oben)

**Interfaces:**
- Consumes: Task 3 (`save`, `save_with`, `refresh_from`, `reopen`, `set_writer`, `MergeConflict`).
- Produces (Befehle, camelCase-DTOs):
  - `vault_conflicts() -> Vec<MergeConflictDto>`, mit `MergeConflictDto { kind, key, name, mine, theirs, theirsBy }`.
  - `vault_resolve(picks: Vec<PickDto>) -> Res<()>`, mit `PickDto { kind, key, side }`.
  - `vault_team_upgrade(accept: bool) -> Res<()>`:
    - `true`: `vault_id` neu, Werte nach `Settings.personal` übernehmen, speichern.
    - `false`: merkt „abgelehnt“ bis zum nächsten Öffnen und speichert wie 1.1.
  - `vault_reopen(password: String) -> Res<()>`.
  - `session_set_favorite(session_id: String, favorite: bool) -> Res<()>`.
  - Fehlercodes: `vault.upgrade_question` (Änderung bleibt im Speicher, `unsaved = true`), `vault.merge_conflict`, `vault.busy`, `vault.password_changed`, `session.changed_elsewhere`, `credential.changed_elsewhere`.
  - `Settings.personal: HashMap<String, HashMap<String, PersonalSession>>`, mit `PersonalSession { favorite: Option<bool>, font_size: Option<u16>, insecure_ack: Option<bool> }` (`#[serde(default)]`).
  - `SessionSummary.favorite` = persönlich, sonst Tresorwert.
  - `SessionDetail` bekommt `modified_ms: i64`, `modified_by: Option<String>` und `personal: PersonalSessionDto { favorite: bool, font_size: Option<u16>, insecure_ack: bool }`.
  - `SessionInput` bekommt `#[serde(default)] base_modified_ms: Option<i64>` und `#[serde(default)] overwrite: bool`; `CredentialInput` dieselben zwei Felder.
- **Writer:** `set_writer(format!("{USERNAME}@{COMPUTERNAME}"))` nach jedem Öffnen und Erstellen (Fallback `"?"`).
- **Upgrade-Regel in `commit`:** `vault_id == None` und nicht abgelehnt → `vault.upgrade_question`, ohne zu speichern.
- **Persönlich nach Umstellung:** `session_set_favorite`, `session_set_font_size` und `session_ack_insecure` schreiben nur `Settings.personal`, kein Tresor-Speichern. `session_save` schreibt `favorite` ebenfalls nur persönlich; `options.font_size` aus dem Editor bleibt im Tresor.
- **Offene Formulare:** `base_modified_ms` gesetzt und ≠ aktuellem `modified_ms` und `!overwrite` → `changed_elsewhere`.

- [x] **Step 1: Tests in `service.rs`:**
  - `first_save_of_an_old_vault_asks_for_the_team_upgrade`: `session_save` → `vault.upgrade_question`; `vault_team_upgrade(true)` → Datei v3, Session gespeichert.
  - `declined_upgrade_saves_like_1_1_until_reopened`
  - `merge_conflict_is_listed_and_resolved`: zwei Services auf derselben Datei → `vault_conflicts()` 1 Eintrag; `vault_resolve([Mine])` → gespeichert.
  - `busy_lock_reports_vault_busy`
  - `password_changed_elsewhere_then_reopen_saves`
  - `favorite_after_upgrade_is_personal`: Datei-Bytes unverändert nach `session_set_favorite`; `tree()` zeigt ihn; zweiter Service (anderes Datenverzeichnis) sieht ihn nicht.
  - `zoom_font_size_is_personal_editor_font_size_is_shared`
  - `telnet_ack_is_personal`
  - `old_vault_favorite_is_the_default`
  - `editor_save_over_a_change_elsewhere_asks_first`: `base_modified_ms` alt → `session.changed_elsewhere`; mit `overwrite` → gespeichert.
  - `credential_save_over_a_change_elsewhere_asks_first`
  - `lock_with_pending_merge_conflict_keeps_a_recovery_copy`
  - `missing_log_dir_on_this_pc_falls_back_to_default`: `session_log_dir` liefert den Standardordner, wenn der gespeicherte Ordner auf diesem Rechner nicht existiert.
  - `restored_records_are_reported`: Speichern, das eine Löschung zurücknimmt, liefert die Namen in `SaveOutcome.restored` (Rückgabe der ändernden Befehle bleibt `()`; der Kern sendet stattdessen `vault-restored { names }`).
- [x] **Step 2: Run** `cd src-tauri && cargo test --lib` — Expected: FAIL.
- [x] **Step 3: Implementieren**, inkl. Allow-Liste der 5 neuen Befehle (`vault_conflicts`, `vault_resolve`, `vault_team_upgrade`, `vault_reopen`, `session_set_favorite`) und Spec-Anpassung.
- [x] **Step 4: Run** `cd src-tauri && cargo test --lib && cargo clippy --workspace --all-targets -- -D warnings` — Expected: PASS.
- [x] **Step 5: Commit** `feat: team upgrade, merge conflicts, personal session values`.

### Task 5: Hintergrund-Abfrage

**Files:**
- Create: `src-tauri/src/vault_watch.rs`
- Modify: `src-tauri/src/lib.rs` (`vault_watch::spawn(app.handle().clone())` neben `autolock::spawn`), `src-tauri/src/service.rs`

**Interfaces:**
- Consumes: `refresh_from`, `stamp`, `file_stamp` (Task 3).
- Produces:
  - `VaultService::watch_target(&self) -> Option<(PathBuf, Option<FileStamp>)>`: `None`, wenn gesperrt oder `unsaved`.
  - `VaultService::apply_refresh(&mut self, bytes: &[u8]) -> Res<RefreshOutcome>`, mit `enum RefreshOutcome { Unchanged, Updated { by: Option<String> }, PasswordChanged }`. Ein `Corrupt`/IO-Fehler zählt als `Unchanged`.
  - `pub fn probe(path: &Path, last: Option<FileStamp>) -> Option<Vec<u8>>` (ohne Service), `Some(bytes)` nur bei geänderter Größe oder mtime.
  - Ereignisse an alle Fenster:
    - `vault-refreshed` mit Payload `{ by: string | null, at: number }`;
    - `vault-password-changed` (einmal pro Ereignis, nicht jeden Takt).
- **Ablauf pro 3-s-Takt:** Mutex kurz → `watch_target`; freigeben → `probe`; bei Bytes Mutex kurz → `apply_refresh` → Ereignis.

- [x] **Step 1: Tests:**
  - `probe_returns_nothing_for_an_unchanged_file`, `probe_returns_bytes_after_a_change`.
  - `probe_needs_no_service_lock`: `probe` hat keinen Service-Parameter (kompiliert nur so); Test ruft ihn mit nur Pfad + Stamp auf.
  - `apply_refresh_reports_the_writer`
  - `refresh_with_damaged_file_keeps_the_old_state_quietly`: abgeschnittene Bytes → `Unchanged`, Daten unverändert.
  - `no_watch_target_while_unsaved_or_locked`
  - `password_changed_is_reported_once`
- [x] **Step 2: Run** `cd src-tauri && cargo test --lib vault_watch` — Expected: FAIL.
- [x] **Step 3: Implementieren** (Thread im Stil von `autolock::spawn`).
- [x] **Step 4: Run** `cd src-tauri && cargo test --lib` — Expected: PASS.
- [x] **Step 5: Commit** `feat: watch the vault file and refresh in the background`.

### Task 6: Oberfläche

**Files:**
- Create: `src/dialogs/MergeConflictDialog.tsx`, `src/dialogs/TeamUpgradeDialog.tsx`, `src/dialogs/PasswordChangedDialog.tsx` (+ Tests)
- Modify:
  - `src/stores/vault.ts`: `SaveProblem` um `"merge" | "upgrade" | "busy" | "password"`; Listener `vault-refreshed` → `refresh()` + `lastRefresh`.
  - `src/components/ConflictDialog.tsx` (busy: „Tresor wird gerade von {{who}} gespeichert“ + „Erneut versuchen“ → `vault_save`)
  - `src/layout/StatusBar.tsx` (Zeile `status.refreshed`, 10 s sichtbar)
  - `src/layout/MainWindow.tsx`: `toggleFavorite` → `api.sessionSetFavorite`.
  - `src/layout/DetachedWindow.tsx` (Listener)
  - `src/dialogs/SessionEditor.tsx` und `src/dialogs/CredentialsDialog.tsx`: `baseModifiedMs` mitsenden; `changed_elsewhere` → Bestätigung „{{who}} hat das inzwischen geändert. Ihre Version speichern?“ → erneut mit `overwrite: true`.
  - `src/tabs/TerminalTab.tsx`: `personal.fontSize ?? options.fontSize`, `personal.insecureAck || options.insecureAck`.
  - `src/api.ts`, `src/types.ts`, Locales (5 Sprachen)

**Interfaces:**
- Consumes: Befehle und Ereignisse aus Task 4/5.

- [x] **Step 1: Tests (vitest):**
  - `MergeConflictDialog`: `lists_conflicts_and_sends_the_picks` (zwei Einträge; „Meine Version“ / „Version von b@pc2“, „Alle meine“ → `vaultResolve` mit beiden `Mine`).
  - `TeamUpgradeDialog`: `accept_and_decline_call_team_upgrade`.
  - `PasswordChangedDialog`: `new_password_reopens`.
  - `vault store`: `refresh_event_reloads_the_tree_and_sets_the_status_line`.
  - `StatusBar`: `shows_who_refreshed_the_vault`, `shows_restored_records` (Ereignis `vault-restored` → „Wiederhergestellt, weil noch verwendet: {{names}}“).
  - `SessionEditor`: `changed_elsewhere_asks_then_overwrites`.
  - `MainWindow`: `favorite_toggle_uses_the_personal_command`.
  - `TerminalTab`: `personal_font_size_wins`.
  - `DetachedWindow`: `detached_window_refreshes_on_vault_refreshed`.
  - `TerminalTab`: `reconnect_after_session_deleted_elsewhere_shows_not_found`.
- [x] **Step 2: Run** `npx vitest run` — Expected: FAIL.
- [x] **Step 3: Implementieren;** Locales per Node-Skript; `npm run translations`.
- [x] **Step 4: Run** `npx vitest run && npx tsc --noEmit` — Expected: PASS.
- [x] **Step 5: Commit** `feat(ui): shared vault dialogs, background refresh, personal values`.

### Task 7: Abschluss – Sicherheit, Version, Doku, Abnahme

**Files:**
- Modify: `src-tauri/tests/secrets_on_disk.rs`, `docs/superpowers/security/2026-11-29-review.md` (Nachtrag), `README.md` (Abschnitt „Team vault on a network drive“), `CHANGELOG.md` (1.2.0), Versionen (1.2.0 in `Cargo.toml`, `package.json`, `package-lock.json`, `tauri.conf.json`)
- Create: `docs/superpowers/spikes/2026-11-29-plan9-acceptance.md`

- [x] **Step 1: `no_secret_reaches_the_disk` erweitern:** zwei Services auf einem Tresor, Konflikt erzeugen und auflösen, Favorit setzen. Danach `.writing`, `.lock`, Einstellungen und Tresor-Ordner scannen.
  Run: `cd src-tauri && cargo test --test secrets_on_disk` — Expected: PASS.
- [x] **Step 2: Version und Doku.** Im Nachtrag zum Sicherheitsbericht festhalten:
  - `.writing` und `.lock` sind unverschlüsselt und ohne Geheimnisse;
  - `modified_by` und `last_writer` stehen verschlüsselt im Tresor;
  - persönliche Werte liegen unverschlüsselt in den lokalen Einstellungen und enthalten keine Geheimnisse.
- [x] **Step 3: Run** `npm run check` — Expected: PASS.
- [x] **Step 4: Abnahme durch den Auftraggeber.** Zwei Rechner (oder zwei RAK-Instanzen mit eigenem Datenordner) auf einer SMB-Freigabe:
  1. Umstellungsfrage beim ersten Speichern.
  2. Neue Session auf Rechner 1 erscheint nach ≤ 3 s auf Rechner 2.
  3. Gleichzeitig verschiedene Sessions ändern: beide bleiben.
  4. Gleiche Session gleichzeitig ändern: Konfliktdialog.
  5. Session offen im Editor, Kollege ändert sie: Nachfrage.
  6. Favorit und Zoom bleiben persönlich.
  7. Kollege ändert das Master-Passwort: Passwortdialog.
  8. RAK 1.1 öffnet den umgestellten Tresor nicht.
- [x] **Step 5: Commit** `docs: plan 9 acceptance`; Plan-Kästchen abhaken.
