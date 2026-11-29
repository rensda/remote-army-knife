# Plan 8 – Anmeldedaten-Verwaltung, Tab-Menü, Sitzungsaufzeichnung, Zoom

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** RAK 1.1.0 bekommt vier Funktionen:
- zentrale Anmeldedaten (ein Passwort, viele Sessions, Zusammenführen vorhandener Duplikate);
- ein Rechtsklick-Menü auf den Tabs;
- lesbare Aufzeichnung von SSH- und Telnet-Sitzungen;
- Zoom im Terminal.

**Architecture:**
- **Tresor (`rm-vault`):** Eine Liste `credentials` und eine Anmeldeart `Auth::Credential { id }`. Mit Einträgen wird der Tresor als Format-Version 2 geschrieben, sonst als 1.
- **Kern:** Der Service löst Verweise erst beim Verbinden auf. Aufzeichnungen schreibt ein neues Modul `terminal_log` in Dateien, deren Pfad der Kern bestimmt. Die Oberfläche liefert die fertigen Bildschirmzeilen.
- **Tab-Menü:** wird in `MainWindow` gebaut. Befehle an einen Tab laufen über einen kleinen Store (`tabCommands`), den jeder Tab-Typ abonniert.

**Tech Stack:** Rust, `rm-vault`, Tauri 2, React/TS, xterm.js 6 (`onLineFeed`, Puffer-API, `attachCustomWheelEventHandler`), Vitest.

**Spec:** `docs/superpowers/specs/2026-11-29-credentials-tabmenu-logging-design.md` (Design dieses Plans). Dazu die Haupt-Spec `docs/superpowers/specs/2026-11-28-remote-manager-design.md`, Abschnitte 6, 6.4, 8, 10, 11, 14. Baut auf `main` @ 4e120a7 auf.

## Global Constraints

- Alle Global Constraints aus Plan 1–7 gelten weiter:
  - keine Geheimnisse auf der Platte, in Logs, im `Debug` oder in IPC außer beim ausdrücklichen Anzeigen oder Kopieren;
  - Fehler als Codes;
  - 5 Sprachen über das Merge-Skript;
  - jeder neue Befehl in `build.rs`, `capabilities/default.json` und `generate_handler!`;
  - `npm run check` muss grün bleiben (inkl. Clippy `-D warnings`).
- Design, wörtlich:
  - „Jedes zentrale Passwort existiert im Tresor **genau einmal** … keine Kopien.“
  - Anti-Ziel: „Ein zentrales Passwort … erreicht die Oberfläche, IPC, Logs oder die Platte im Klartext“ (außer beim ausdrücklichen Anzeigen oder Kopieren).
  - Anti-Ziel: „Eine Logdatei enthält ein gespeichertes Passwort“.
  - Anti-Ziel: „RAK tippt ungefragt oder blind Text in eine entfernte Sitzung.“
- Kompatibilität (Design 3):
  - Tresore der Version 1 öffnen unverändert.
  - Ein Tresor mit zentralen Einträgen hat Header-Format-Version 2. RAK 1.0.0 lehnt ihn mit `vault.unsupported_version` ab.
  - Tresore ohne Einträge bleiben Version 1.
- Aufzeichnung:
  - Dateiname `‹Host›_‹JJJJ-MM-TT_hh-mm-ss›.txt`, UTF-8 mit CRLF.
  - Kopf: RAK-Version, Session, Protokoll, Host:Port, Benutzer, Start. Ende: Zeitpunkt und Grund.
  - Standardordner: installiert `Dokumente\RAK\Logs`, portabel `.\logs` neben `RAK.exe`.
- Zoom: 8–32 pt (`FONT_SIZE_RANGE`), Schritt 1 pt; Strg+0 setzt auf die Schriftgröße der Session zurück.

## Review Focus

1. **Wechsel zwischen Format-Version 1 und 2:**
   - Erster Eintrag angelegt → Datei v2. Letzter Eintrag gelöscht → wieder v1.
   - Jede Variante öffnet mit demselben Passwort.
   - Ein „1.0.0-Leser“ lehnt v2 sauber ab.
   - Ein Passwortwechsel erneuert beide Wraps.

   Tests: Task 1 `credentials_switch_the_file_to_v2_and_back`, `old_reader_rejects_v2_with_unsupported_version`, `change_password_keeps_both_versions_openable`.
2. **Gelöschter Eintrag, auf den Sessions verweisen:** Die Sessions fragen beim Verbinden nach dem Passwort, statt zu scheitern oder ein altes Passwort zu verwenden.

   Tests: Task 2 `deleting_a_used_credential_keeps_usernames_and_asks_for_the_password`, `params_for_a_missing_credential_have_no_password`.
3. **Zusammenführen ist alles oder nichts:**
   - Gruppen, deren Passwort sich zwischen Anzeige und Bestätigung geändert hat, oder fremde Session-IDs werden abgelehnt.
   - Nach dem Zusammenführen steht das Passwort genau einmal im Tresor.

   Tests: Task 2 `merge_rejects_sessions_that_no_longer_match`, `merge_leaves_the_password_once_in_the_vault`.
4. **Gespeichertes Passwort im Log:** Ein Server gibt das gesendete Passwort zurück (Telnet-Gerät mit Echo). Es darf weder in UTF-8 noch in UTF-16 in der Datei stehen.

   Tests: Task 5 `stored_secret_is_masked_in_the_log`, Task 8 `no_secret_reaches_the_disk` (erweitert um Aufzeichnung und Eintrag).
5. **Zeilenerfassung:** umgebrochene lange Zeilen, Backspace bzw. überschriebene Zeilen, Vollbildprogramme und die unfertige letzte Zeile beim Stoppen. Das Log enthält genau den Bildschirmtext ohne Doppelungen.

   Tests: Task 6 `wrapped_lines_are_joined`, `overwritten_line_is_logged_as_last_shown`, `alternate_screen_becomes_one_snapshot`, `stop_flushes_the_current_line`.

## Entscheidungen in diesem Plan (vom Design nicht festgelegt)

- **Version 1.1.0** in `Cargo.toml` (Workspace), `package.json`, `package-lock.json` und `tauri.conf.json`.
- **Format-Version 2 ohne Master-Passwort beim Speichern:** Der verpackte Datenschlüssel ist über die Header-Bytes 0..55 authentifiziert, und darin steht die Versionsnummer. Ein Wechsel 1↔2 braucht also einen neuen Wrap, und der braucht den aus dem Passwort abgeleiteten Schlüssel (KEK). Lösung:
  - Wo der KEK ohnehin vorliegt (Anlegen, Öffnen, Passwortwechsel), berechnet `rm-vault` **beide** Wraps (je eigene Nonce) und hält sie im `UnlockedVault`. Verpackte Schlüssel sind nicht geheim.
  - Beim Speichern wählt `rm-vault` anhand von `VaultData::needs_v2()` Version und passenden Wrap.
  - Der KEK selbst wird nicht aufbewahrt.
- **Anmeldeart:** `Auth::Credential { id }`. Benutzername und Passwort kommen dann ausschließlich aus dem Eintrag; `Session.username` bleibt gespeichert, wird aber nicht verwendet.
- **Gelöschter Eintrag:** Betroffene Sessions bekommen `username = eintrag.username` und `Auth::Password` mit leerem Passwort; die vorhandenen Abläufe fragen dann nach.
- **Doppelte Einträge:** `credential_save` mit gleichem Benutzer und Passwort wie ein anderer Eintrag gibt ohne `allowDuplicate: true` `CredentialSaveResult::Duplicate { id, name }` zurück. Die Oberfläche fragt „‚X‘ verwenden?“.
- **Zusammenführen:**
  - Kandidaten sind Sessions mit `Auth::Password` (nicht leer) und gleichem `(username, password)`, mindestens zwei pro Gruppe. Gruppen-IDs bilden die sortierten Session-IDs; Passwörter verlassen den Kern nicht.
  - Ein einziger Commit.
- **Aufzeichnung:**
  - Die Zeilen liefert die Oberfläche über `terminal_log_write`.
  - Der Kern prüft, dass der Tab eine laufende Aufzeichnung hat, maskiert gespeicherte Geheimnisse und schreibt.
  - Geheimnisse zum Maskieren sind die der Session bzw. ihres Eintrags, gelesen beim Start. Schnellverbindungen haben keine gespeicherten.
- **Tab-Befehle:** Store `tabCommands` mit `send(tabId, cmd)` und Hook `useTabCommand(tabId, handler)`. Befehle:
  - `disconnect`, `reconnect`, `ctrlAltDel`
  - `recordStart`, `recordStop`
  - `saveFontSize`
- **„Sitzung beenden“** heißt in allen Protokollen: Verbindung schließen (vorhandene `*_close`-Befehle), Tab-Zustand `disconnected`, Info-Text „Sitzung beendet“. Die vorhandene Schaltfläche „Erneut verbinden“ bleibt.
- **Abnahme** am Entwicklungs-Build (`npm run dev`) durch den Auftraggeber. Ein Release-Paket 1.1.0 nur auf Wunsch (`npm run release`).

---

### Task 1: Tresor – Einträge und Format-Version 2

**Files:**
- Modify: `crates/rm-vault/src/model.rs`, `format.rs`, `store.rs`, `fuzz.rs` (Saat mit Eintrag)

**Interfaces:**
- Produces:
  - `pub struct Credential { pub id: Uuid, pub name: String, pub username: String, pub password: Secret, pub notes: String, pub modified_ms: i64 }`
  - `VaultData.credentials: Vec<Credential>` (`#[serde(default)]`)
  - `Auth::Credential { id: Uuid }`
  - `VaultData::needs_v2(&self) -> bool`: Einträge vorhanden **oder** eine Session mit `Auth::Credential`
  - `VaultData::credential(&self, id) -> Option<&Credential>`
  - `format::FORMAT_VERSION = 2`; `Header::parse` akzeptiert 1 und 2
  - `pub(crate) struct Wrap { nonce: [u8; 24], wrapped: [u8; 48] }`
  - `UnlockedVault` hält `wraps: [Wrap; 2]` (Index = Version − 1)
  - `UnlockedVault::format_version(&self) -> u16` (zuletzt geschriebene/gelesene Version)

- [x] **Step 1: Failing tests** (`store.rs`/`format.rs`):
  - `credentials_switch_the_file_to_v2_and_back`:
    1. Anlegen → v1.
    2. Eintrag hinzufügen, speichern → Byte 8 der Datei = 2; öffnet mit dem Passwort.
    3. Eintrag löschen, speichern → v1; öffnet.
  - `old_reader_rejects_v2_with_unsupported_version`: Parser mit Höchstversion 1 (Testfunktion `parse_with_max(bytes, 1)`) → `UnsupportedVersion(2)`.
  - `change_password_keeps_both_versions_openable`: v2-Tresor, Passwort wechseln; danach Eintrag löschen, speichern (v1) → öffnet mit neuem Passwort; das alte Passwort öffnet keine Version.
  - `v1_vault_without_credentials_field_loads`: msgpack ohne `credentials` → leere Liste.
  - `credential_auth_roundtrips`: `Auth::Credential { id }` serialisiert und liest zurück.
  - `tampered_version_byte_is_rejected`: Byte 8 von 2 auf 1 setzen → `Corrupt`/`WrongPasswordOrCorrupt`, nie stilles Öffnen.

- [x] **Step 2: Run and fail** — Run: `cargo test -p rm-vault` — Expected: FAIL (Kompilierfehler, fehlende Typen).

- [x] **Step 3: Implement.**
  - `new_header`, `decode` (beim Öffnen) und `change_password` erzeugen beide Wraps mit dem jeweils passenden Präfix (Versionsbytes 1 bzw. 2) und eigener Nonce.
  - `save` und `save_as_copy` wählen den Header passend zu `needs_v2()`.
  - `rekey_file` (Plan 7) erzeugt ebenfalls passend zum Inhalt.

- [x] **Step 4: Run and pass** — Run: `cargo test -p rm-vault && cargo test -p rm-vault --features fuzzing` — Expected: PASS.

- [x] **Step 5: Commit** `feat(vault): credentials and format version 2 for vaults that use them`

---

### Task 2: Kern – Einträge verwalten, auflösen, zusammenführen

**Files:**
- Modify: `src-tauri/src/service.rs`, `dto.rs`, `commands.rs`, `lib.rs`, `build.rs`, `capabilities/default.json`; `src/api.ts`, `src/types.ts`

**Interfaces:**
- Consumes: Task 1.
- Produces (Service):
  - `credentials_list() -> Res<Vec<CredentialDto>>`, mit `CredentialDto { id, name, username, notes, has_password, used_by: Vec<String> /* Session-Namen */ }`
  - `credential_save(CredentialInput { id: Option<String>, name, username, password: Option<String> /* None = behalten */, notes, allow_duplicate: bool }) -> Res<CredentialSaveResult>`, mit `CredentialSaveResult = Saved { id } | Duplicate { id, name }`
    - Name eindeutig (Groß- und Kleinschreibung egal), sonst `input.duplicate_name`.
    - Name und Benutzer nicht leer.
  - `credential_delete(id) -> Res<()>`
  - `credential_reveal(id) -> Res<Secret>` und Kopieren wie `copy_secret`
  - `credential_merge_candidates() -> Res<Vec<MergeGroupDto { username, sessions: Vec<SessionRefDto { id, name }> }>>`
  - `credential_merge(session_ids: Vec<String>, name: String) -> Res<String>`
  - `fn resolve(&self, s: &Session) -> (Option<String> /* username */, Auth)`: wird von `connect_params`, `telnet_params`, `telnet_password`, `rdp_params`, `vnc_params` (inkl. Tunnel-Session) benutzt.
  - `session_store_password`: Hat die Session `Auth::Credential` und existiert der Eintrag, wird **der Eintrag** aktualisiert.
- `AuthKind::Credential`; `AuthInput.credential_id: Option<String>`; `SessionSummary.credential_id: Option<String>`.
- Befehle:
  - `credentials_list`, `credential_save`, `credential_delete`
  - `credential_reveal`, `credential_copy`
  - `credential_merge_candidates`, `credential_merge`

- [x] **Step 1: Failing tests** (`service.rs`):
  - `session_with_credential_connects_with_its_username_and_password` (SSH, Telnet, RDP, VNC je ein Fall; VNC nur Passwort)
  - `changing_the_credential_password_changes_every_session`
  - `stored_password_after_failed_login_updates_the_credential`
  - `deleting_a_used_credential_keeps_usernames_and_asks_for_the_password`
  - `params_for_a_missing_credential_have_no_password`
  - `duplicate_name_is_rejected`
  - `same_user_and_password_as_another_entry_is_reported_as_duplicate` (mit `allow_duplicate` gespeichert)
  - `merge_candidates_group_sessions_with_same_user_and_password` (Einzelne zählen nicht; andere Benutzer getrennt)
  - `merge_rejects_sessions_that_no_longer_match`
  - `merge_leaves_the_password_once_in_the_vault`: Im entschlüsselten `VaultData` kommt das Passwort genau einmal vor.
  - `credential_dto_has_no_password`: JSON enthält das Passwort nicht.
  - `vnc_tunnel_session_with_credential_resolves`
  - `command_list_tests` (vorhanden) bleibt grün mit den neuen Befehlen.

- [x] **Step 2: Run and fail** — Run: `cargo test --lib service:: dto::` — Expected: FAIL.

- [x] **Step 3: Implement**; TS-Typen und `api.ts` gleich mit.

- [x] **Step 4: Run and pass** — Run: `cargo test --lib && npx tsc --noEmit -p .` — Expected: PASS.

- [x] **Step 5: Commit** `feat: credential manager in the core (resolve at connect, merge, one copy)`

---

### Task 3: Oberfläche – Anmeldedaten-Dialog und Session-Editor

**Files:**
- Create: `src/dialogs/CredentialsDialog.tsx` (+ `.test.tsx`)
- Modify: `src/dialogs/SessionEditor.tsx`, `sessionForm.ts` (+ Tests), `src/layout/MainWindow.tsx` (Menü „Anmeldedaten…“ neben „Bekannte Hosts“), Locales

**Interfaces:**
- Consumes: Task 2 (`api.credentials*`).

- [x] **Step 1: Failing tests** (Vitest):
  - `lists_entries_with_usage`
  - `new_entry_is_saved`
  - `duplicate_offers_the_existing_entry` (Antwort „verwenden“ → kein zweiter Eintrag; „trotzdem anlegen“ → `allowDuplicate: true`)
  - `delete_of_used_entry_asks_and_names_sessions`
  - `reveal_and_copy_use_the_credential_commands`
  - `merge_section_shows_groups_and_merges_with_a_name`
  - Editor:
    - `login_tab_offers_own_or_central_credentials`
    - `choosing_a_credential_hides_user_and_password`
    - `saved_session_refers_to_the_credential` (`authKind: "credential"`, `credentialId`)
    - `vnc_shows_only_password_capable_hint`

- [x] **Step 2: Run and fail** — Run: `npx vitest run src/dialogs` — Expected: FAIL.

- [x] **Step 3: Implement**. Texte in 5 Sprachen über das Merge-Skript. Die Login-Rückfrage bei Sessions mit Eintrag zeigt „Gilt für alle N Sessions mit ‚X‘“ (Zahl aus `used_by`).

- [x] **Step 4: Run and pass** — Run: `npx vitest run && npx tsc --noEmit -p .` — Expected: PASS.

- [x] **Step 5: Commit** `feat(ui): credentials dialog, merge, and credential choice in the session editor`

---

### Task 4: Tab-Kontextmenü

**Files:**
- Create: `src/stores/tabCommands.ts` (+ Test), `src/layout/tabMenu.ts` (+ Test)
- Modify: `src/layout/TabBar.tsx` (`onContextMenu`-Prop), `MainWindow.tsx`, `src/tabs/TerminalTab.tsx`, `FileTab.tsx`, `RdpTab.tsx`, `VncTab.tsx`, `src/stores/tabs.ts`, Locales

**Interfaces:**
- Produces:
  - `type TabCommand = "disconnect" | "reconnect" | "ctrlAltDel" | "recordStart" | "recordStop" | "saveFontSize"`
  - `useTabCommands.getState().send(tabId, cmd)`
  - `useTabCommand(tabId, handler: (cmd: TabCommand) => void)`
  - `tabMenuItems(tab: Tab, ctx: { connectedOthers: number; recording: boolean; canSaveFont: boolean }, actions) -> MenuItem[]`: Einträge und Verfügbarkeit nach der Tabelle im Design 5.2.
  - `Tab.info.recording?: string | null` (Dateiname)
  - `Tab.info.fontSize?: number`

- [x] **Step 1: Failing tests**:
  - `tabMenu`:
    - `ssh_menu_has_end_session_record_and_font_size`
    - `rdp_and_vnc_menus_have_ctrl_alt_del`
    - `vnc_view_only_greys_out_ctrl_alt_del`
    - `sftp_menu_has_no_recording`
    - `quick_connect_tab_has_no_edit`
    - `not_connected_greys_out_end_session_and_ctrl_alt_del`
  - TabBar: `right_click_opens_the_tab_menu`
  - MainWindow:
    - `close_others_asks_when_more_than_one_connected_tab_is_affected`
    - `duplicate_opens_a_second_tab_of_the_same_session`
  - Je Tab-Typ:
    - `disconnect_command_closes_the_connection_and_keeps_the_tab`
    - `reconnect_command_reconnects`
  - RDP und VNC: `ctrl_alt_del_command_sends_cad`

- [x] **Step 2: Run and fail** — Run: `npx vitest run src/layout src/stores src/tabs` — Expected: FAIL.

- [x] **Step 3: Implement**. Kein Kern-Befehl nötig; es werden die vorhandenen `*_close`, `*_input` (ctrlAltDel) und die Connect-Funktionen der Tabs benutzt.

- [x] **Step 4: Run and pass** — Run: `npx vitest run && npx tsc --noEmit -p .` — Expected: PASS.

- [x] **Step 5: Commit** `feat(ui): tab context menu (end session, reconnect, Ctrl+Alt+Del, duplicate, edit, close others)`

---

### Task 5: Aufzeichnung – Kern

**Files:**
- Create: `src-tauri/src/terminal_log.rs`
- Modify: `crates/rm-vault/src/model.rs` (`SessionOptions.log_enabled: bool`, `log_dir: Option<String>`, beide `#[serde(default)]`), `src-tauri/src/dto.rs`, `settings.rs` (`AppPaths.log_dir`), `commands.rs`, `lib.rs`, `build.rs`, `capabilities/default.json`, `src/api.ts`, `src/types.ts`

**Interfaces:**
- Produces:
  - `AppPaths.log_dir: PathBuf`: installiert Dokumente-Ordner (Known Folder `FOLDERID_Documents`) + `RAK\Logs`, portabel `exe_dir\logs`.
  - `pub struct LogTarget { session_id: Option<String>, protocol: String, host: String, port: u16, user: Option<String> }`: von der Oberfläche; nur für Kopfzeile und Dateinamen, der Pfad kommt vom Kern.
  - `pub struct LocalTime { year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8 }` und `platform::local_time() -> LocalTime`: Windows `GetLocalTime`; `windows-sys`-Feature `Win32_System_SystemInformation`; kein neues Crate.
  - `pub fn log_file_name(host: &str, at: LocalTime) -> String`; Kollision → `-2`, `-3` …
  - `pub fn mask(line: &str, secrets: &[Zeroizing<String>]) -> String`: ersetzt jedes Vorkommen durch `********`.
  - `TerminalLogs` (in `AppState`), mit `start(tab, LogTarget, dir, secrets) -> io::Result<String /* Dateiname */>`, `write(tab, &[String])`, `stop(tab, reason)`, `note(tab, text)` (z. B. „[Tresor gesperrt hh:mm:ss]“), `stop_all(reason)`.
  - Befehle:
    - `terminal_log_start(tab_id, target) -> Res<String>`: Ordner = Session-`log_dir` oder `AppPaths.log_dir`; Geheimnisse = Passwort der Session bzw. ihres Eintrags.
    - `terminal_log_write(tab_id, lines)`
    - `terminal_log_stop(tab_id)`
  - Ereignis bei Schreibfehler: Fehlercode `log.write_failed` an den Tab.
  - Der Sperrpfad (`AppState::lock_vault`) ruft `note("[Tresor gesperrt …]")` für alle laufenden Aufzeichnungen.

- [x] **Step 1: Failing tests**:
  - `file_name_uses_host_and_time_and_avoids_collisions`
  - `host_is_sanitized_for_file_names` (`a/b:c` → gültiger Name)
  - `header_and_footer_are_written_with_crlf`
  - `stored_secret_is_masked_in_the_log` (UTF-8; plus Datei roh nach UTF-16 durchsuchen)
  - `write_without_start_is_ignored`
  - `lock_adds_a_note_and_keeps_recording`
  - `portable_log_dir_is_next_to_the_exe`
  - `log_dir_option_must_be_absolute` (Session speichern mit relativem Pfad → `input.invalid`)
  - `stop_all_on_exit_writes_footer`

- [x] **Step 2: Run and fail** — Run: `cargo test --lib terminal_log settings service` — Expected: FAIL.

- [x] **Step 3: Implement.** Bei Programmende ruft `RunEvent::Exit` `stop_all("Programm beendet")` auf.

- [x] **Step 4: Run and pass** — Run: `cargo test --lib` — Expected: PASS.

- [x] **Step 5: Commit** `feat: session recording in the core (path, header, masking, lock note)`

---

### Task 6: Aufzeichnung – Oberfläche

**Files:**
- Create: `src/tabs/terminal/lineRecorder.ts` (+ `.test.ts`), `src/tabs/terminal/xtermSource.ts`
- Modify: `src/tabs/TerminalTab.tsx`, `src/dialogs/SessionEditor.tsx` (Reiter „Erweitert“ für SSH und Telnet), `src/layout/TabBar.tsx` (●), `src/layout/StatusBar.tsx`, Locales

**Interfaces:**
- Consumes: Task 4 (`recordStart`/`recordStop`), Task 5 (Befehle).
- Produces:
  - `interface TerminalSource { onLineFeed(cb): Disposable; onBufferChange(cb: (alt: boolean) => void): Disposable; line(y: number): { text: string; wrapped: boolean }; cursorY: number; altLines(): string[] }`
  - `class LineRecorder { constructor(src: TerminalSource, sink: (lines: string[]) => void); stop(): void }`:
    - Eine Zeile wird erfasst, wenn der Cursor sie per Zeilenvorschub verlässt; bei `wrapped` wird mit der Vorgängerzeile zusammengefügt.
    - Beim Verlassen des alternativen Bildschirms entsteht ein Schnappschuss „[Vollbildanzeige hh:mm:ss]“ + `altLines()`.
    - `stop()` schreibt die aktuelle, noch unfertige Zeile.
    - Zeilen werden gesammelt und höchstens alle 250 ms bzw. bei 64 Zeilen gesendet.

- [x] **Step 1: Failing tests** (`lineRecorder.test.ts` mit einer Fake-`TerminalSource`):
  - `finished_lines_are_sent_once`
  - `wrapped_lines_are_joined`
  - `overwritten_line_is_logged_as_last_shown` (Inhalt zum Zeitpunkt des Zeilenvorschubs)
  - `alternate_screen_becomes_one_snapshot`
  - `stop_flushes_the_current_line`
  - TerminalTab:
    - `session_with_log_enabled_starts_recording_on_connect`
    - `record_commands_start_and_stop`
    - `recording_dot_and_status_line`
    - `write_failed_stops_recording_with_a_notice`
    - `disconnect_and_close_stop_recording_with_the_reason` (Ende „getrennt“, „Tab geschlossen“, „Aufzeichnung beendet“)
  - Editor: `log_options_only_for_ssh_and_telnet`, mit Hinweistext.

- [x] **Step 2: Run and fail** — Run: `npx vitest run src/tabs src/dialogs src/layout` — Expected: FAIL.

- [x] **Step 3: Implement.** `xtermSource.ts` bildet die xterm-API (`term.onLineFeed`, `term.buffer.active`, `buffer.onBufferChange`, `IBufferLine.translateToString(true)`, `isWrapped`) auf `TerminalSource` ab.

- [x] **Step 4: Run and pass** — Run: `npx vitest run && npx tsc --noEmit -p .` — Expected: PASS.

- [x] **Step 5: Commit** `feat(ui): record SSH/Telnet sessions as readable text`

---

### Task 7: Zoom im Terminal

**Files:**
- Create: `src/tabs/terminal/zoom.ts` (+ Test)
- Modify: `src/tabs/TerminalTab.tsx`; `src-tauri/src/service.rs` und `commands.rs` (`session_set_font_size(id, size)`, Bereich `FONT_SIZE_RANGE`); Allow-Liste; `src/api.ts`; Locales

**Interfaces:**
- Produces:
  - `zoomStep(current: number, delta: -1 | 1) -> number` (begrenzt auf 8..32)
  - `zoomKey(e: KeyboardEvent) -> -1 | 0 | 1 | null` (Strg + `+`/`=`/Num+, Strg + `-`/Num−, Strg + `0`)
  - Befehl `session_set_font_size`

- [x] **Step 1: Failing tests**:
  - `zoom.test.ts`: `steps_are_clamped_to_8_to_32`, `ctrl_plus_minus_zero_are_recognised`
  - TerminalTab:
    - `ctrl_wheel_changes_the_font_size_and_refits`
    - `ctrl_0_resets_to_the_session_size`
    - `plain_wheel_still_scrolls`
    - `save_font_size_command_stores_it_in_the_session`
  - Rust: `set_font_size_rejects_out_of_range`

- [x] **Step 2: Run and fail** — Run: `npx vitest run src/tabs && cargo test --lib set_font_size` — Expected: FAIL.

- [x] **Step 3: Implement.**
  - Strg + Mausrad über `attachCustomWheelEventHandler` (gibt `false` zurück und ruft `preventDefault` auf); Tasten über `attachCustomKeyEventHandler`.
  - Nach der Änderung `fit()`; die Größenmeldung an den Server läuft über den vorhandenen Resize-Pfad.
  - Im Tab erscheint kurz „14 pt“.

- [x] **Step 4: Run and pass** — Run: `npx vitest run && cargo test --lib` — Expected: PASS.

- [x] **Step 5: Commit** `feat: zoom in terminal tabs with Ctrl+wheel and Ctrl +/-/0`

---

### Task 8: Abschluss – Sicherheitstest, Version, Doku, Abnahme

**Files:**
- Modify:
  - `src-tauri/tests/secrets_on_disk.rs`
  - `docs/superpowers/security/2026-11-29-review.md` (Nachtrag)
  - `README.md`, `CHANGELOG.md`
  - Versionen (1.1.0)
  - `docs/translations.html` (neu erzeugen)
- Create: `docs/superpowers/spikes/2026-11-29-plan8-acceptance.md`

- [x] **Step 1: `no_secret_reaches_the_disk` erweitern**:
  - eine Session über einen zentralen Eintrag verbinden;
  - mit aktiver Aufzeichnung, gegen einen Server, der Eingaben zurückgibt;
  - das gespeicherte Passwort über „Passwort senden“ bzw. als Eingabe schicken.

  Anschließend Logordner, Datenordner, Tresor-Ordner und `%TEMP%` scannen.

  Run: `cargo test --test secrets_on_disk`
  Expected: PASS.
- [x] **Step 2: Version 1.1.0, CHANGELOG, README, Übersetzungstabelle** (`npm run translations`). Nachtrag im Sicherheitsbericht:
  - Logs sind unverschlüsselt und maskiert;
  - Format-Version 2 mit zwei Wraps.
- [x] **Step 3: Run** — Run: `npm run check` — Expected: PASS.
- [x] **Step 4: Abnahme durch den Auftraggeber** (`npm run dev`, Checkliste im Abnahmebericht):
  1. Eintrag anlegen;
  2. zwei Sessions darauf umstellen;
  3. Passwort ändern → beide verbinden;
  4. Duplikat-Hinweis;
  5. Zusammenführen vorhandener Sessions;
  6. Tab-Menü bei SSH, RDP und VNC (Sitzung beenden, Erneut verbinden, Strg+Alt+Entf, Duplizieren, Bearbeiten, Andere schließen);
  7. Aufzeichnung per Option und per Menü, Datei lesbar, Passwort maskiert;
  8. Zoom mit Strg + Mausrad, Strg + 0, Speichern.
- [x] **Step 5: Commit** `docs: plan 8 acceptance`; Plan-Kästchen abhaken.
