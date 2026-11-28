# Plan 2 – SSH + Terminal + Host-Keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** SSH-Sitzungen aus dem Tresor (und per Schnellverbinden) öffnen sich als Terminal-Tab: Host-Key-Prüfung (TOFU, Blockade bei Änderung), Anmeldung per Passwort / Keyboard-Interactive / Schlüssel (OpenSSH + PuTTY-.ppk) / SSH-Agent, xterm.js mit Kopieren/Einfügen/Suche, Trennen/Neu verbinden, Verbindungen bleiben hinter dem Sperrbildschirm bestehen.

**Architecture:** Neues Modul `src-tauri/src/ssh/` auf Basis von `russh`. Der Verbindungsaufbau spricht über ein Trait `SshUi` mit der Oberfläche (Host-Key-Frage, Zugangsdaten-Abfrage, Ausgabe, Ende) — in Tests ein Automat, in der App eine Tauri-Implementierung mit zwei `ipc::Channel`s pro Tab (Bytes roh, Ereignisse als JSON) und einem Rückfrage-Vermittler (`prompts.rs`). Ein `SshManager` im `AppState` hält pro Tab eine laufende Verbindung. Die Oberfläche bekommt einen `TerminalTab` (xterm.js) und Dialoge für Host-Keys und Anmeldung. Getestet wird gegen einen **im Test gestarteten russh-Server** (kein Docker).

**Tech Stack:** `russh` 0.65 (Features `ring`, `rsa`, `flate2`, `des`; ohne `aws-lc-rs`), `ssh-key` (über russh, inkl. PPK), `tokio`, `encoding_rs`, `tauri-plugin-opener`; `@xterm/xterm` 6, `@xterm/addon-fit`, `@xterm/addon-search`, `@xterm/addon-web-links`.

**Spec:** `docs/superpowers/specs/2026-11-28-remote-manager-design.md` (Abschnitte 6.3, 6.4, 7, 9). Baut auf Plan 1 (`main` @ 2c29a9d) auf.

## Global Constraints

- Alle Global Constraints aus Plan 1 gelten weiter (Lizenzliste inkl. BSL-1.0, kein GPL; keine Geheimnisse auf Platte/Logs/Debug; Fehler als Codes; 5 Sprachen für jeden neuen Text).
- Geheimnisse verlassen den Rust-Kern nicht. Ausnahme bleibt `reveal_secret`. Was der Benutzer in einen Anmeldedialog tippt, geht einmal zum Kern und wird dort in `Zeroizing` gehalten.
- Standard-Algorithmen (nur diese, solange „Veraltete Algorithmen“ aus ist):
  - kex: `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `diffie-hellman-group16-sha512`, `diffie-hellman-group14-sha256`
  - Host-Key: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256`
  - Cipher: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr`
  - MAC: `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512`, `hmac-sha2-256`
- „Veraltete Algorithmen“ ergänzt zusätzlich: kex `diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`; Host-Key `ssh-rsa`; Cipher `aes256-cbc`, `aes192-cbc`, `aes128-cbc`, `3des-cbc`; MAC `hmac-sha1`. Der Tab zeigt dann dauerhaft „⚠ Veraltet“.
- Host-Key-Fingerabdruck: `SHA256:` + Base64 ohne Padding (wie OpenSSH).
- Host-Key-Regeln: gleicher Host+Port+Algorithmus mit anderem Fingerabdruck → **Blockade**, Verbinden erst nach ausdrücklichem Entfernen des alten Schlüssels (Extras → Bekannte Hosts). Unbekannt → Rückfrage mit Fingerabdruck. Host wird klein geschrieben, IPv6 ohne Klammern gespeichert.
- Terminal: Scrollback 10 000 Zeilen, Suche Strg+Umschalt+F, Kopieren Strg+Umschalt+C (und beim Markieren, wenn Einstellung an), Einfügen Strg+Umschalt+V / Rechtsklick, Rückfrage beim Einfügen mehrzeiliger Texte. **Kein** OSC-52 (kein Clipboard-Addon), Links öffnen nur mit Strg+Klick und nur `http:`/`https:`.
- Zugangsdaten-Abfragen haben ein Zeitlimit von 5 Minuten und werden beim Schließen des Tabs abgebrochen. Höchstens 3 Passwort-Versuche pro Verbindungsaufbau.
- Neu verbinden geht nur bei entsperrtem Tresor (Spec 6.4). Laufende Verbindungen überleben das Sperren; die Tabs bleiben im Hintergrund gemountet.

## Review Focus

1. **Große Ausgabemengen** (`cat` einer großen Datei, `yes`) → Oberfläche bleibt bedienbar, nichts geht verloren oder kommt in falscher Reihenfolge an. Test: Task 3 `large_output_arrives_complete_and_in_order` (10 MB).
2. **UTF-8-Zeichen, die über zwei Pakete verteilt ankommen**, und Latin-1-Server → korrekte Zeichen. Tests: Task 3 `split_utf8_passes_through_unchanged`, Task 1 `latin1_roundtrip`.
3. **Server beendet die Verbindung / Netz bricht weg** → Tab zeigt „Getrennt“ mit Grund, kein Hängen; Neu verbinden klappt. Test: Task 3 `server_close_reports_disconnect`.
4. **Tab wird geschlossen, während eine Host-Key- oder Passwort-Frage offen ist** → Frage verschwindet, Verbindungsaufbau endet, nichts bleibt hängen. Tests: Task 2 `cancel_resolves_pending_prompt`, Task 3 `closing_during_prompt_aborts_connect`, Task 4 `manager_close_cancels_pending_prompts`.
5. **Gespeichertes Passwort ist falsch** → nach dem Fehlschlag wird nachgefragt statt endlos wiederholt; nach 3 Versuchen Abbruch mit klarer Meldung. Test: Task 3 `wrong_stored_password_prompts_then_gives_up`.

## Entscheidungen in diesem Plan (vom Spec nicht festgelegt)

- Statusleiste zeigt für SSH „Host-Key ✔“ und ggf. „⚠ Veraltete Algorithmen“, aber nicht den ausgehandelten Cipher-Namen (russh stellt ihn nicht stabil bereit). Alle Standard-Cipher sind modern; die Warnung erscheint genau dann, wenn Veraltetes erlaubt wurde.
- Zugangsdaten-Abfrage als Dialog (nicht im Terminal), mit optionalem „Passwort im Tresor speichern“.
- Zeichensatz-Auswahl: UTF-8, ISO-8859-1, Windows-1252.
- Integrationstests mit einem im Test gestarteten russh-Server statt Docker.
- `async-trait` als zusätzliche Abhängigkeit für das `SshUi`-Trait (dyn-fähig).

---

### Task 1: Abhängigkeiten, Sitzungsoptionen, Zeichensatz

**Files:**
- Modify: `crates/rm-vault/src/model.rs` (`SessionOptions`)
- Modify: `src-tauri/Cargo.toml`, `package.json`, `src/types.ts`
- Create: `src-tauri/src/ssh/mod.rs`, `src-tauri/src/ssh/charset.rs`
- Test: `crates/rm-vault/src/model.rs` (Tests), `src-tauri/src/ssh/charset.rs` (Tests)

**Interfaces:**
- Produces:
  - `SessionOptions { legacy_algorithms: bool, font_size: u16 /* default 14, 8..=32 */, theme: TerminalTheme, charset: Charset }`, alle `#[serde(default)]`.
  - `enum TerminalTheme { Dark, Light, Solarized }` (serde lowercase, Default Dark); `enum Charset { Utf8, Latin1, Windows1252 }` (serde `"utf-8" | "iso-8859-1" | "windows-1252"`, Default Utf8).
  - `ssh::charset::Decoder::new(Charset)`, `fn decode(&mut self, bytes: &[u8]) -> Vec<u8>` (liefert UTF-8; bei `Utf8` unverändert durchreichen), `fn encode(charset: Charset, utf8: &[u8]) -> Vec<u8>` (nicht darstellbare Zeichen → `?`).
  - TS: `SessionOptions` in `types.ts`, `SessionDetail.options`, `SessionInput.options`.
  - `SessionDetail`/`SessionInput` (Rust-DTOs) bekommen `options: SessionOptions`.

- [ ] **Step 1: Failing tests**

```rust
// model.rs
#[test] fn old_session_without_new_option_fields_gets_defaults() {
    // msgpack einer Session mit options: {} → legacy_algorithms false, font_size 14, theme Dark, charset Utf8
}
// charset.rs
#[test] fn utf8_passes_through() { let mut d = Decoder::new(Charset::Utf8); assert_eq!(d.decode(&[0xc3]), vec![0xc3]); }
#[test] fn latin1_roundtrip() {
    let mut d = Decoder::new(Charset::Latin1);
    assert_eq!(d.decode(&[0x47, 0xfc, 0x6e]), "Gün".as_bytes());
    assert_eq!(encode(Charset::Latin1, "Gün€".as_bytes()), vec![0x47, 0xfc, 0x6e, b'?']);
}
#[test] fn windows1252_euro() { assert_eq!(Decoder::new(Charset::Windows1252).decode(&[0x80]), "€".as_bytes()); }
```

- [ ] **Step 2:** `cargo test --workspace --release` → FAIL.
- [ ] **Step 3:** Implementieren. Abhängigkeiten: `russh = { version = "0.65", default-features = false, features = ["ring", "rsa", "flate2", "des"] }`, `tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time", "net"] }`, `encoding_rs`, `tauri-plugin-opener = "2"`; dev: `tokio` mit `test-util`. npm: `@xterm/xterm@6 @xterm/addon-fit @xterm/addon-search @xterm/addon-web-links @tauri-apps/plugin-opener@~2.x` (Minor-Version passend zur Rust-Seite, sonst bricht `tauri build`). `service.rs` übernimmt `options` aus `SessionInput` (bisher immer vom Vorgänger).
- [ ] **Step 4:** Tests PASS, `cargo deny check` grün (neue Lizenzen prüfen; nur Liste aus Plan 1).
- [ ] **Step 5:** Commit `feat(ssh): session options, charset transcoding, dependencies`.

---

### Task 2: Bekannte Hosts und Rückfrage-Vermittler

**Files:**
- Create: `src-tauri/src/hostkeys.rs`, `src-tauri/src/prompts.rs`
- Modify: `src-tauri/src/service.rs` (Methoden für bekannte Hosts), `src-tauri/src/dto.rs`
- Test: Unit-Tests in `hostkeys.rs`, `prompts.rs`, `service.rs`

**Interfaces:**
- Produces:
  - `hostkeys::normalize_host(host: &str) -> String` (trim, lowercase, `[..]` entfernen)
  - `hostkeys::fingerprint(key: &russh::keys::PublicKey) -> String` (`SHA256:…`)
  - `enum HostKeyStatus { Trusted, Unknown { other_algorithms_known: bool }, Changed { old_fingerprint: String } }`
  - `hostkeys::check(known: &[KnownHost], host: &str, port: u16, algorithm: &str, fingerprint: &str) -> HostKeyStatus` (nur `TrustKind::SshHostKey`)
  - `VaultService::known_host_check(host, port, algorithm, fingerprint) -> Res<HostKeyStatus>`, `known_host_trust(host, port, algorithm, fingerprint) -> Res<()>` (ersetzt **nicht** einen abweichenden Eintrag gleichen Algorithmus → `input.invalid`), `known_hosts_list() -> Res<Vec<KnownHostDto>>`, `known_host_delete(id) -> Res<()>`.
  - `KnownHostDto { id, host, port, kind: "ssh"|"rdp", algorithm, fingerprint, addedMs }`
  - `prompts::Prompts` (Clone, `Arc`-innen): `fn ask(&self, tab: &str) -> (u64, oneshot::Receiver<PromptAnswer>)`, `fn answer(&self, id: u64, a: PromptAnswer) -> bool`, `fn cancel_tab(&self, tab: &str)` (alle offenen Fragen des Tabs mit `PromptAnswer::Cancelled` beantworten).
  - `enum PromptAnswer { HostKey { trust: bool }, Credentials { values: Vec<Zeroizing<String>>, save: bool }, Cancelled }` — Deserialize aus `{ kind: "hostKey", trust } | { kind: "credentials", values, save } | { kind: "cancelled" }`; kein `Debug` mit Inhalt.
  - Konstante `PROMPT_TIMEOUT = 300 s`.

- [ ] **Step 1: Failing tests**

```rust
#[test] fn normalize() { assert_eq!(normalize_host(" Web01.Example "), "web01.example"); assert_eq!(normalize_host("[fe80::1]"), "fe80::1"); }
#[test] fn unknown_trusted_changed() { /* leer → Unknown{false}; nach Eintrag gleicher fp → Trusted; anderer fp → Changed{old} ; anderer Algorithmus → Unknown{true} */ }
#[test] fn port_matters() { /* Eintrag :22 → Abfrage :2222 → Unknown */ }
#[test] fn trust_is_persisted_and_does_not_overwrite_changed_key() { /* Service: trust → list hat 1; trust mit anderem fp gleiches alg → input.invalid; delete → leer; alles nach open() noch da */ }
#[tokio::test] async fn answer_resolves_pending_prompt() { }
#[tokio::test] async fn cancel_resolves_pending_prompt() { /* ask(tab "t1") → cancel_tab("t1") → Receiver liefert Cancelled; Fragen anderer Tabs bleiben offen */ }
#[tokio::test] async fn answering_unknown_id_returns_false() { }
```

- [ ] **Step 2–4:** FAIL → implementieren → PASS (`cargo test -p remote-manager --release --lib`).
- [ ] **Step 5:** Commit `feat(ssh): known hosts and prompt broker`.

---

### Task 3: Testserver und SSH-Verbindungsaufbau (Kern)

**Files:**
- Create: `src-tauri/src/ssh/config.rs`, `src-tauri/src/ssh/client.rs`, `src-tauri/src/ssh/auth.rs`, `src-tauri/tests/support/mod.rs` (russh-Testserver), `src-tauri/tests/ssh.rs`
- Modify: `src-tauri/src/ssh/mod.rs`

**Interfaces:**
- Consumes: `hostkeys::{check, fingerprint, HostKeyStatus}`, `Charset`, `rm_vault::{Auth, Secret}`.
- Produces:
  - `ssh::config::client_config(legacy: bool) -> Arc<russh::client::Config>` (Algorithmenlisten aus den Global Constraints, `keepalive_interval = 30 s`, `inactivity_timeout = None`).
  - `pub struct ConnectParams { host: String, port: u16, username: String, auth: Auth, legacy: bool, charset: Charset, cols: u16, rows: u16 }` (Zugangsdaten als `Auth` mit `Secret` — die eigene Kopie der Verbindung, Spec 6.4).
  - `#[async_trait] pub trait SshUi: Send + Sync + 'static`:
    - `async fn host_key(&self, q: HostKeyQuestion) -> bool` (`HostKeyQuestion { host, port, algorithm, fingerprint, status: HostKeyStatus }`; bei `Changed` wird **nicht** gefragt, sondern sofort abgelehnt — die UI bekommt nur das Ereignis)
    - `async fn credentials(&self, r: CredentialRequest) -> Option<CredentialReply>` (`CredentialRequest { kind: Password | Passphrase | Interactive { name, instructions, prompts: Vec<(String, bool /*echo*/)> }, attempt: u8, can_save: bool }`, `CredentialReply { values: Vec<Zeroizing<String>>, save: bool }`)
    - `fn output(&self, utf8: Vec<u8>)`, `fn closed(&self, reason: DisconnectReason)`, `fn host_key_trusted(&self, host, port, algorithm, fingerprint)` (zum Speichern), `fn password_to_save(&self, password: Zeroizing<String>)`.
  - `enum DisconnectReason { ServerClosed { exit_status: Option<u32> }, Network(String), UserClosed }`
  - `enum SshError { HostKeyChanged { old, new }, HostKeyRejected, AuthFailed, NoAuthMethods, Cancelled, Unreachable(String), Protocol(String), NoAlgorithm }` mit `code()` → `ssh.host_key_changed`, `ssh.host_key_rejected`, `ssh.auth_failed`, `ssh.no_auth_methods`, `ssh.cancelled`, `ssh.unreachable`, `ssh.protocol`, `ssh.no_common_algorithm`.
  - `pub async fn connect(p: ConnectParams, known: Vec<KnownHost>, ui: Arc<dyn SshUi>) -> Result<SshConnection, SshError>`
  - `SshConnection`: `fn input(&self, bytes: Vec<u8>)`, `fn resize(&self, cols: u16, rows: u16)`, `fn close(&self)`, `fn info(&self) -> ConnectionInfo { legacy: bool }`. Intern: ein tokio-Task pro Verbindung, Steuerung über `mpsc`.
  - Anmelde-Reihenfolge (`auth.rs`):
    - `Auth::Key` → Schlüssel mit `russh::keys::decode_secret_key(text, passphrase)` (OpenSSH + PPK); fehlt/falsch die Passphrase → `credentials(Passphrase)`.
    - `Auth::Agent` → Windows: `\\.\pipe\openssh-ssh-agent` (tokio `NamedPipeClient`), sonst Pageant (`AgentClient::connect_pageant`); Unix: `SSH_AUTH_SOCK`. Jede Identität versuchen.
    - `Auth::Password` → `password`; bietet der Server nur `keyboard-interactive`, das gespeicherte Passwort für die erste nicht-echo-Abfrage verwenden.
    - `Auth::None` oder Fehlschlag → `credentials(Password)` bzw. bei `keyboard-interactive` die Server-Abfragen weiterreichen; höchstens 3 Versuche; `save` nur bei gespeicherten Sitzungen möglich (`can_save`).
  - PTY: `xterm-256color`, Größe aus `cols/rows`, dann `request_shell`.
  - Testserver (`tests/support`): russh-Server auf `127.0.0.1:0` mit erzeugtem ed25519-Host-Key; Benutzer `u`, Passwort `pw`, akzeptierter öffentlicher Schlüssel aus `tests/support/id_ed25519(.ppk)`; Methoden konfigurierbar (nur password / nur keyboard-interactive / nur publickey); Shell = Echo; Befehl `big` → 10 MB Ausgabe; `bye` → Kanal schließen mit Exit-Status 3; meldet die zuletzt gesetzte PTY-Größe; optional nur Legacy-Algorithmen anbieten.

- [ ] **Step 1: Failing tests** (`tests/ssh.rs`, `TestUi` beantwortet Fragen nach Skript und sammelt Ausgabe/Ereignisse)

```rust
#[tokio::test] async fn password_login_and_echo() { /* unbekannter Host → TestUi trust=true → host_key_trusted gemeldet → "hallo\n" senden → Echo kommt */ }
#[tokio::test] async fn known_host_skips_question() { }
#[tokio::test] async fn changed_host_key_is_refused_without_asking() { /* known mit anderem fp → Err(HostKeyChanged{old,new}), TestUi.host_key nie gefragt */ }
#[tokio::test] async fn rejected_host_key_aborts() { }
#[tokio::test] async fn keyboard_interactive_uses_stored_password() { }
#[tokio::test] async fn wrong_stored_password_prompts_then_gives_up() { /* gespeichert "x"; TestUi antwortet 3x falsch → Err(AuthFailed); credentials genau 3x gefragt, attempt 1..=3 */ }
#[tokio::test] async fn prompted_password_can_be_saved() { /* Auth::None, can_save, TestUi save=true → password_to_save("pw") */ }
#[tokio::test] async fn openssh_key_login() { }
#[tokio::test] async fn ppk_key_with_passphrase_prompts_for_passphrase() { }
#[tokio::test] async fn legacy_only_server_fails_without_legacy_and_works_with_it() { /* Err(NoAlgorithm) bzw. Ok mit info().legacy == true */ }
#[tokio::test] async fn resize_reaches_server() { }
#[tokio::test] async fn large_output_arrives_complete_and_in_order() { /* "big" → 10 MB, Prüfsumme gleich */ }
#[tokio::test] async fn split_utf8_passes_through_unchanged() { /* Server sendet "ü" als zwei Pakete [0xc3],[0xbc] → Ausgabe enthält beide Bytes in Reihenfolge */ }
#[tokio::test] async fn server_close_reports_disconnect() { /* "bye" → closed(ServerClosed{exit_status: Some(3)}) */ }
#[tokio::test] async fn closing_during_prompt_aborts_connect() { /* TestUi.credentials hängt; conn-Future droppen bzw. Abbruch-Token → endet ohne Hänger (Timeout 2 s im Test) */ }
#[tokio::test] async fn unreachable_host() { /* Port ohne Server → Err(Unreachable) innerhalb 10 s */ }
```

- [ ] **Step 2:** `cargo test -p remote-manager --release --test ssh` → FAIL.
- [ ] **Step 3:** Implementieren (Testserver zuerst, dann `config`, `auth`, `client`). Verbindungsaufbau-Timeout 15 s.
- [ ] **Step 4:** Tests PASS; gesamte Suite grün.
- [ ] **Step 5:** Commit `feat(ssh): connect, authenticate, PTY shell with in-process test server`.

---

### Task 4: SshManager und Tauri-Befehle

**Files:**
- Create: `src-tauri/src/ssh/manager.rs`, `src-tauri/src/ssh/tauri_ui.rs`
- Modify: `src-tauri/src/commands.rs`, `src-tauri/src/lib.rs`, `src-tauri/src/service.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/default.json`
- Test: Unit-Tests in `service.rs`, `manager.rs`

**Interfaces:**
- Consumes: Task 2 (`Prompts`, Service-Methoden), Task 3 (`connect`, `SshUi`, `SshConnection`).
- Produces:
  - `VaultService::connect_params(session_id: &str, cols, rows) -> Res<ConnectParams>` (nur entsperrt; Kopie der Zugangsdaten; Protokoll muss `ssh` sein, sonst `input.invalid`).
  - `VaultService::quick_params(host, port, user: Option<String>, cols, rows) -> Res<ConnectParams>` (Auth::None; nur entsperrt).
  - `VaultService::session_store_password(session_id, password: &str) -> Res<()>` (setzt Auth::Password, speichert).
  - `SshManager` (in `AppState`): `start(tab: String, params, ui) `, `input`, `resize`, `close(tab)` (ruft `Prompts::cancel_tab`), `active() -> usize`.
  - Ereignis-Channel (JSON, `tag = "type"`, camelCase):
    `{type:"connecting"}`, `{type:"hostKeyQuestion", promptId, host, port, algorithm, fingerprint, otherAlgorithmsKnown}`, `{type:"hostKeyChanged", host, port, algorithm, oldFingerprint, newFingerprint}`, `{type:"credentials", promptId, kind:"password"|"passphrase"|"interactive", name?, instructions?, prompts:[{text, echo}], attempt, canSave}`, `{type:"connected", legacy}`, `{type:"closed", reason:"server"|"network"|"user", exitStatus?, message?}`, `{type:"error", code}`.
  - Daten-Channel: rohe UTF-8-Bytes (`InvokeResponseBody::Raw`).
  - Befehle (alle `async`, in `build.rs` + Capability freigegeben):
    `ssh_connect(tab_id, session_id: Option<String>, quick: Option<QuickTarget>, cols, rows, data: Channel, events: Channel) -> Res<()>`, `ssh_input(tab_id, data: Vec<u8>)`, `ssh_resize(tab_id, cols, rows)`, `ssh_close(tab_id)`, `prompt_answer(prompt_id: u64, answer: PromptAnswer) -> bool`, `known_hosts_list()`, `known_host_delete(id)`.
  - `TauriSshUi` speichert bestätigte Host-Keys sofort im Tresor (`known_host_trust`) und gespeicherte Passwörter über `session_store_password`; ist der Tresor inzwischen gesperrt, wird nicht gespeichert (Verbindung läuft trotzdem).
  - Beim Beenden der App (`RunEvent::Exit`) werden alle Verbindungen geschlossen.

- [ ] **Step 1: Failing tests**

```rust
#[test] fn connect_params_requires_unlocked_and_ssh_protocol() { }
#[test] fn connect_params_copies_credentials() { /* reveal danach weiterhin möglich; Params enthalten Secret "pw" */ }
#[test] fn store_password_switches_auth_to_password() { }
#[tokio::test] async fn manager_close_cancels_pending_prompts() { /* Fake-UI: start mit hängender Frage → close → Receiver Cancelled, active()==0 */ }
```

- [ ] **Step 2–4:** FAIL → implementieren → PASS.
- [ ] **Step 5:** Commit `feat(ssh): session manager and IPC commands`.

---

### Task 5: Terminal-Tab (xterm.js)

**Files:**
- Create: `src/tabs/TerminalTab.tsx`, `src/tabs/terminal/keys.ts`, `src/tabs/terminal/themes.ts`, `src/tabs/terminal/paste.ts`, `src/stores/sshPrompts.ts`
- Modify: `src/tabs/registry.ts` (`ssh: TerminalTab`), `src/api.ts`, `src/types.ts`, `src/stores/tabs.ts` (Tab-Zustand + `info: { legacy?: boolean }`), `src/styles/app.css`
- Test: `src/tabs/terminal/keys.test.ts`, `src/tabs/terminal/paste.test.ts`, `src/stores/sshPrompts.test.ts`

**Interfaces:**
- Consumes: Befehle/Ereignisse aus Task 4.
- Produces:
  - `keys.ts`: `terminalShortcut(e: { ctrlKey, shiftKey, key }): "copy" | "paste" | "search" | null` (Strg+Umschalt+C/V/F).
  - `paste.ts`: `needsPasteConfirm(text: string): boolean` (mehr als eine Zeile, auch `\r`), `normalizePaste(text): string` (`\r\n`/`\n` → `\r`).
  - `themes.ts`: `xtermTheme(t: TerminalTheme)` (Dark = Farben aus `theme.css`, Light, Solarized).
  - `stores/sshPrompts.ts` (zustand): Warteschlange offener Fragen pro Tab: `push(tabId, event)`, `resolve(promptId)`, `forTab(tabId)`; `clearTab(tabId)`.
  - `TerminalTab`: öffnet beim ersten Mount `ssh_connect`, schreibt Daten-Channel nach `term.write(Uint8Array)`, `onData` → `ssh_input` (UTF-8), `ResizeObserver` + FitAddon → `ssh_resize` (gedrosselt 100 ms). Overlay „Getrennt – Erneut verbinden“ (nur aktiv, wenn entsperrt). Suchleiste (SearchAddon). WebLinks-Addon mit Handler: nur bei `event.ctrlKey` und nur `http:`/`https:` → `openUrl` (plugin-opener). Kopieren beim Markieren gemäß Einstellung `copyOnSelect` (über `navigator.clipboard.writeText` — Terminal-Text ist kein Tresor-Geheimnis). Rechtsklick = Einfügen. Mehrzeiliges Einfügen → Bestätigungsdialog mit Vorschau (erste 5 Zeilen).
  - Tab schließen → `ssh_close`; Tab-Komponente bleibt gemountet, solange der Tab existiert (auch wenn nicht aktiv oder Tresor gesperrt): `MainWindow` rendert **alle** Tabs und blendet inaktive per CSS aus.

- [ ] **Step 1: Failing tests**

```ts
test.each([
  [{ ctrlKey: true, shiftKey: true, key: "C" }, "copy"],
  [{ ctrlKey: true, shiftKey: true, key: "v" }, "paste"],
  [{ ctrlKey: true, shiftKey: true, key: "F" }, "search"],
  [{ ctrlKey: true, shiftKey: false, key: "c" }, null], // Strg+C geht an den Server
])("terminalShortcut %j", (e, r) => expect(terminalShortcut(e)).toBe(r));
test("needsPasteConfirm", () => { expect(needsPasteConfirm("ls")).toBe(false); expect(needsPasteConfirm("a\nb")).toBe(true); expect(needsPasteConfirm("a\r\nb")).toBe(true); expect(needsPasteConfirm("cmd\n")).toBe(false); });
test("normalizePaste", () => expect(normalizePaste("a\r\nb\nc")).toBe("a\rb\rc"));
test("prompt queue per tab", () => { /* push 2 tabs, clearTab(t1) lässt t2 stehen, resolve entfernt */ });
```

- [ ] **Step 2–4:** FAIL → implementieren → PASS (`npm test`).
- [ ] **Step 5:** Commit `feat(ui): xterm terminal tab for SSH`.

---

### Task 6: Host-Key- und Anmeldedialoge, Bekannte Hosts

**Files:**
- Create: `src/dialogs/HostKeyDialog.tsx`, `src/dialogs/CredentialDialog.tsx`, `src/dialogs/KnownHostsDialog.tsx`
- Modify: `src/layout/MainWindow.tsx` (Dialoge für den **aktiven** Tab anzeigen; Tabs mit offener Frage zeigen ein ❓ im Tab), `src/layout/MenuBar` (Extras → Bekannte Hosts…), `src/locales/*.json`
- Test: `src/dialogs/HostKeyDialog.test.tsx`, `src/dialogs/CredentialDialog.test.tsx`

**Interfaces:**
- Consumes: `stores/sshPrompts`, `api.promptAnswer`, `api.knownHostsList`, `api.knownHostDelete`.
- Produces:
  - HostKeyDialog (unbekannt): Host:Port, Algorithmus, Fingerabdruck in Monospace, Zusatzwarnung bei `otherAlgorithmsKnown`; Knöpfe „Vertrauen und verbinden“ / „Abbrechen“ (Fokus auf Abbrechen).
  - HostKeyDialog (geändert): große Warnung, alter + neuer Fingerabdruck, **kein** Verbinden-Knopf, nur „Schließen“ und „Bekannte Hosts öffnen…“.
  - CredentialDialog: Felder je Abfrage (`echo=false` → Passwortfeld), Versuchsanzeige ab Versuch 2, Häkchen „Passwort im Tresor speichern“ nur bei `canSave` und Art `password`, Enter = OK, Escape = Abbrechen (→ `{kind:"cancelled"}`).
  - KnownHostsDialog: Tabelle Host, Port, Typ, Algorithmus, Fingerabdruck, Datum; „Entfernen“ mit Bestätigung.

- [ ] **Step 1: Failing tests**

```tsx
test("unknown host key: trust sends answer", async () => { /* klick „Trust and connect“ → promptAnswer(id,{kind:"hostKey",trust:true}) */ });
test("unknown host key: cancel is the default focus", () => { });
test("changed host key offers no way to connect", () => { /* kein Button mit /connect/i */ });
test("credential dialog sends values and save flag", async () => { });
test("save checkbox only for password prompts that can be saved", () => { });
test("escape cancels", async () => { });
```

- [ ] **Step 2–4:** FAIL → implementieren → PASS.
- [ ] **Step 5:** Commit `feat(ui): host key, credential and known hosts dialogs`.

---

### Task 7: Erweitert-Reiter im Sitzungseditor, Statusleiste, Sperrverhalten

**Files:**
- Modify: `src/dialogs/SessionEditor.tsx`, `src/dialogs/sessionForm.ts`, `src/layout/StatusBar.tsx`, `src/layout/TabBar.tsx`, `src/App.tsx`, `src/layout/MainWindow.tsx`, `src/locales/*.json`
- Test: `src/dialogs/sessionForm.test.ts`, `src/App.test.tsx`

**Interfaces:**
- Produces:
  - Erweitert-Reiter (nur SSH/SFTP/Telnet): Schriftgröße (8–32), Farbschema, Zeichensatz, „Veraltete Algorithmen erlauben“ (nur SSH/SFTP, mit Warntext). Andere Protokolle: weiterhin Hinweis `editor.advanced_later`.
  - Statusleiste links für SSH-Tabs: `SSH · user@host:port · Host-Key ✔` bzw. `⚠ Veraltete Algorithmen`; „Getrennt“ bei geschlossenen Tabs.
  - TabBar: Zustandspunkt (verbindet = gelb, verbunden = grün, getrennt = grau, Frage offen = ❓).
  - `App.tsx`: Ist der Tresor gesperrt **und** es gibt offene Tabs, bleibt `MainWindow` gemountet (per CSS unsichtbar und `inert`), darüber der Entsperr-Bildschirm. Ohne offene Tabs wie bisher.

- [ ] **Step 1: Failing tests**

```ts
test("advanced options round-trip through the form", () => { /* fromDetail → toSessionInput erhält options */ });
test("legacy toggle cleared when switching to rdp", () => { });
test("locked with open tabs keeps the main window mounted but hidden", () => { /* App rendern mit status locked, tabs=[t] → .main-window existiert mit inert, Unlock sichtbar */ });
```

- [ ] **Step 2–4:** FAIL → implementieren → PASS.
- [ ] **Step 5:** Commit `feat(ui): terminal options, SSH status, keep sessions alive while locked`.

---

### Task 8: Abschluss-Prüfung

- [ ] **Step 1:** `npm run check` grün; `cargo tauri build --no-bundle` erfolgreich.
- [ ] **Step 2:** Manueller Test gegen einen echten SSH-Server (Linux-Server des Auftraggebers **oder** der in Windows eingebaute „OpenSSH-Server“ — Installation nur mit OK des Auftraggebers):
  - unbekannter Host → Fingerabdruck stimmt mit `ssh-keygen -lf` überein; danach keine Frage mehr
  - Schlüssel auf dem Server tauschen → Blockade, über Bekannte Hosts entfernen → neue Frage
  - Passwort, Schlüssel (OpenSSH und .ppk mit Passphrase), Agent (Windows-OpenSSH-Agent und Pageant)
  - `htop`, `vim`, Umlaute, Fenstergröße ändern, `cat` großer Datei, Strg+C
  - Kopieren/Einfügen, mehrzeiliges Einfügen, Suche, Strg+Klick auf Link
  - Tresor sperren während Sitzung läuft → Sitzung läuft nach Entsperren weiter; Netzwerk trennen → „Getrennt“, Neu verbinden
- [ ] **Step 3:** Commit `docs: plan 2 status` (README-Status aktualisieren).
