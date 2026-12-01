# Baum, Favoriten-Ordner, Ordner-Symbole, Änderungsprotokoll – Implementierungsplan (Plan 13)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** RAK 1.5 merkt sich zugeklappte Ordner, zeigt eine Favoriten-Gruppe oben im Baum, erlaubt Ordner-Symbole aus einer festen Auswahl und führt ein Änderungsprotokoll im Tresor.

**Architecture:** `rm-vault` bekommt Formatversion 4, `Folder.icon`, `VaultData.changes` und ein Modul `changelog`, das beim Speichern aus `base` → `data` Einträge erzeugt und beim Zusammenführen nach `id` vereinigt. Der Kern reicht Symbol, Protokoll und den Zuklapp-Zustand (pro PC in `settings.json`) über neue Befehle an die Oberfläche. Die Oberfläche zeigt Favoriten-Gruppe, Symbole, Symbol-Auswahl und den Protokoll-Dialog.

**Tech Stack:** Rust (rm-vault, Tauri 2 Kern), React + TypeScript, i18next, Vitest.

**Spec:** `docs/superpowers/specs/2026-12-01-tree-icons-changelog-design.md`

## Global Constraints

- Formatversion 4; RAK 1.4 (`FORMAT_VERSION = 3`) muss eine Version-4-Datei mit `UnsupportedVersion(4)` ablehnen.
- Version 4 wird geschrieben, sobald ein Ordner ein Symbol hat oder `changes` nicht leer ist; sonst gilt die bisherige Wahl (3 Team, 2 zentrale Einträge, 1).
- Neue Felder immer mit `#[serde(default)]`.
- Nie ein Geheimnis oder Fingerabdruck als Wert im Protokoll, nur Feldschlüssel.
- Obergrenze `MAX_CHANGES = 2000`; darüber fallen die ältesten (nach `at_ms`, dann `id`) heraus.
- 16 Symbol-Schlüssel, genau: `folder`, `server`, `network`, `database`, `cloud`, `building`, `home`, `lab`, `shield`, `star`, `customer`, `printer`, `camera`, `phone`, `wifi`, `tools`. Unbekannter Schlüssel: Standard-Symbol anzeigen, Wert unverändert speichern.
- Feste Baum-ID der Favoriten-Gruppe: `"__favorites__"`.
- Neue Tauri-Befehle immer an drei Stellen eintragen: `src-tauri/build.rs` (COMMANDS), `generate_handler!` in `src-tauri/src/lib.rs`, Berechtigung in `src-tauri/capabilities/`. Der Test in `lib.rs` prüft den Abgleich.
- Texte in de, en, fr, es, it. 2000-Sessions-Test (`filterTree … under 50ms`) bleibt grün.
- Ausführung: `npm run check` grün vor jedem Commit am Ende eines Tasks.

## Review Focus

1. **Symbol-Schlüssel aus einer späteren Version** (z. B. `"rack"`): Anzeige Standard-Symbol, Speichern behält `"rack"` → Test in Task 1 und Task 4.
2. **RAK 1.4 öffnet einen 1.5-Tresor:** muss ablehnen, nicht still Felder verwerfen → Test in Task 1 (`parse_with_max(3)`).
3. **Zwei PCs speichern gleichzeitig:** jeder Protokolleintrag erscheint genau einmal → Test in Task 2.
4. **Favorit auf eine gelöschte oder gefilterte Session:** Gruppe zeigt sie nicht, Gruppe verschwindet ohne sichtbare Favoriten → Test in Task 4.
5. **Zuklapp-Zustand mit gelöschten Ordnern oder Tresor ohne `vault_id`:** keine Fehler, gelöschte IDs fallen heraus, ohne `vault_id` wird nichts gespeichert → Test in Task 3.

---

### Task 1: Format 4, `Folder.icon`, `VaultData.changes`

**Files:**
- Modify: `crates/rm-vault/src/model.rs` (Folder, VaultData, neue Typen)
- Modify: `crates/rm-vault/src/format.rs` (`FORMAT_VERSION`, `for_data`, Größe von `wraps`)
- Modify: `crates/rm-vault/src/store.rs` (überall, wo `wraps` angelegt werden)
- Test: in den `#[cfg(test)]`-Modulen von `model.rs` und `store.rs`

**Interfaces:**
- Produces:
  - `Folder { …, #[serde(default)] pub icon: Option<String> }`
  - `pub enum RecordKind` existiert schon in `merge.rs` und wird für `Change.record` benutzt (serde `snake_case`: `session`, `folder`, `credential`, `known_host`, neu `vault` für Einträge, die den ganzen Tresor betreffen); `Serialize/Deserialize` ergänzen, falls es fehlt. `merge` ignoriert `Vault` (dort gibt es keine Einträge dieser Art).
  - `#[serde(rename_all = "snake_case")] pub enum ChangeAction { Created, Changed, Moved, Deleted, Restored }`
  - `pub struct Change { pub id: Uuid, pub at_ms: i64, pub who: String, pub record: RecordKind, pub record_id: Uuid, pub name: String, pub action: ChangeAction, pub fields: Vec<String> }`
  - `VaultData { …, #[serde(default)] pub changes: Vec<Change> }`, `VaultData::needs_v4(&self) -> bool` (Symbol an einem Ordner oder `changes` nicht leer)
  - `pub const FORMAT_VERSION: u16 = 4` (in `format.rs`, weiter `pub(crate)`)

- [ ] **Step 1: Tests schreiben**

`store.rs`-Tests:
```rust
#[test]
fn folder_icon_makes_version_4_and_old_reader_refuses() {
    // Team-Tresor anlegen, einen Ordner mit icon = Some("server") speichern.
    // Header::parse(&bytes).version == 4
    // Header::parse_with_max(&bytes, 3) == Err(VaultError::UnsupportedVersion(4))
}
#[test]
fn unknown_icon_key_survives_a_save() {
    // icon = Some("rack") speichern, öffnen, ohne Änderung speichern, öffnen: icon == Some("rack")
}
#[test]
fn version_3_vault_opened_and_saved_with_icon_becomes_4() {
    // Datei als Version 3 anlegen (kein Symbol, keine changes), mit Passwort öffnen,
    // Symbol setzen, speichern: Version 4, öffnet wieder mit demselben Passwort.
}
#[test]
fn vault_without_icons_and_changes_keeps_old_version() {
    // Team-Tresor ohne Symbol, changes leer: Version 3; ohne vault_id und ohne zentrale Einträge: 1.
}
```
`model.rs`-Test: `old_folder_without_icon_loads_with_none` (Folder ohne Feld `icon` per msgpack → `icon == None`), `old_vault_without_changes_loads_empty`.

- [ ] **Step 2: Tests laufen lassen, Fehlschlag sehen**

Run: `cargo test -p rm-vault folder_icon unknown_icon version_3_vault vault_without_icons old_folder old_vault_without_changes`
Expected: Kompilierfehler (`icon`, `changes`, `Change` fehlen).

- [ ] **Step 3: Implementieren**

Felder und Typen wie oben. `for_data`: zuerst `needs_v4()` → 4, dann die bisherige Kette. `wraps` auf 4 Einträge vergrößern; überall, wo heute Wraps für alle bekannten Versionen erzeugt werden (Anlegen, Öffnen, Passwortwechsel), auch die für Version 4 erzeugen. Alle Stellen, die `Folder { … }` bauen, um `icon: None` ergänzen (`grep -rn "Folder {" crates src-tauri`).

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test -p rm-vault`
Expected: alle grün, einschließlich der bestehenden Format- und Fuzz-Rauchtests.

- [ ] **Step 5: Commit**

```bash
git add crates/rm-vault src-tauri/src
git commit -m "feat(vault): format 4 with folder icons and a change list"
```

### Task 2: Protokoll erzeugen und zusammenführen

**Files:**
- Create: `crates/rm-vault/src/changelog.rs`
- Modify: `crates/rm-vault/src/lib.rs` (`pub mod changelog;`), `crates/rm-vault/src/store.rs` (`save_with`, `replace_content`), `crates/rm-vault/src/merge.rs` (`merge`)
- Test: `crates/rm-vault/src/changelog.rs` (Modul-Tests), `store.rs`

**Interfaces:**
- Consumes: `Change`, `ChangeAction`, `RecordKind`, `VaultData.changes` aus Task 1.
- Produces:
  - `pub const MAX_CHANGES: usize = 2000;`
  - `pub(crate) fn record(base: &VaultData, mine: &mut VaultData, who: &str, at_ms: i64)` – hängt für jeden eigenen Unterschied einen `Change` an `mine.changes` an und kürzt auf `MAX_CHANGES`.
  - `pub(crate) fn union(a: &[Change], b: &[Change]) -> Vec<Change>` – Vereinigung nach `id`, sortiert nach (`at_ms`, `id`), gekürzt auf `MAX_CHANGES`.
  - Feldschlüssel (stabil, für die Oberfläche):
    - Session: `name`, `folder`, `protocol`, `host`, `port`, `username`, `auth` (Art gewechselt), `password`, `private_key`, `passphrase`, `credential` (anderer zentraler Eintrag), `notes`, `options` (irgendein Feld in `SessionOptions`).
    - Ordner: `name`, `folder` (Elternordner), `icon`.
    - Zentraler Eintrag: `name`, `username`, `password`, `notes`.
    - Host-Schlüssel: `algorithm`, `fingerprint`.
  - Aktion: neu → `Created` (`fields` leer); fehlt → `Deleted`; nur `folder` geändert → `Moved`; sonst `Changed`. `name` ist der neue Name (bei `Deleted` der alte; Host-Schlüssel: `host:port`).

- [ ] **Step 1: Tests schreiben**

In `changelog.rs`:
```rust
#[test] fn created_changed_moved_deleted_for_sessions() // je ein Fall, prüft action und fields
#[test] fn password_change_lists_field_without_value() {
    // base: Session mit Auth::Password "alt-geheim-123"; mine: "neu-geheim-456"
    // record(...) → fields == ["password"]
    // rmp_serde::to_vec_named(&mine.changes) enthält weder "alt-geheim-123" noch "neu-geheim-456"
}
#[test] fn known_host_fingerprint_change_has_no_fingerprint_value()
#[test] fn folder_icon_and_parent_changes()  // icon → Changed ["icon"]; nur parent → Moved ["folder"]
#[test] fn no_difference_records_nothing()
#[test] fn cap_drops_oldest() // 2005 Einträge → 2000, die 5 ältesten fehlen
#[test] fn union_is_idempotent_and_ordered() // union(a,a)==a; union(a,b)==union(b,a)
```
In `store.rs`:
```rust
#[test] fn concurrent_saves_keep_each_change_once() {
    // A und B öffnen denselben Team-Tresor. A ändert web01.host, speichert. B ändert web02.notes,
    // speichert (Zusammenführen). Öffnen: genau ein Change für web01 (fields ["host"]),
    // genau ein Change für web02 (fields ["notes"]), keine doppelten ids.
}
#[test] fn restore_from_backup_adds_restored_entry_and_keeps_log() {
    // replace_content(backup) + save: letzter Change hat action Restored, record Vault,
    // record_id = vault_id; ältere Einträge bleiben; keine Einzel-Einträge für den ersetzten Inhalt.
}
```

- [ ] **Step 2: Tests laufen lassen, Fehlschlag sehen**

Run: `cargo test -p rm-vault changelog concurrent_saves restore_from_backup_adds`
Expected: Kompilierfehler (`changelog` fehlt).

- [ ] **Step 3: Implementieren**

`record` vergleicht pro Art über die IDs (wie `stamp_changes` in `merge.rs`, `modified_*` zählt nicht). In `save_with` direkt nach `merge::stamp_changes(...)`: `changelog::record(&self.base, &mut self.data, &self.writer, now_ms())`. In `merge(...)`: `changes: changelog::union(&mine.changes, &theirs.changes)` (base braucht es nicht: Einträge werden nie gelöscht außer durch die Obergrenze). `replace_content` behält die aktuellen `changes` und hängt einen `Restored`-Eintrag an (`RecordKind::Vault`, `name` = Dateiname ohne Endung, `fields` leer); das Ersetzen selbst erzeugt keine Einzel-Einträge (`base` nach dem Ersetzen auf den ersetzten Inhalt setzen, sonst entstehen hunderte `Changed`).

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test -p rm-vault`
Expected: alle grün.

- [ ] **Step 5: Commit**

```bash
git add crates/rm-vault
git commit -m "feat(vault): record a change log on save and merge it by id"
```

### Task 3: Kern – Symbol, Protokoll, Zuklapp-Zustand

**Files:**
- Modify: `src-tauri/src/dto.rs`, `src-tauri/src/service.rs`, `src-tauri/src/settings.rs`, `src-tauri/src/commands.rs`, `src-tauri/src/lib.rs`, `src-tauri/build.rs`, `src-tauri/capabilities/*.json`
- Modify: `src/api.ts`, `src/types.ts`
- Test: `service.rs`, `settings.rs` (Modul-Tests), `src/api.test.ts`

**Interfaces:**
- Consumes: Task 1/2.
- Produces (Rust):
  - `FolderDto { …, pub icon: Option<String> }`
  - `Service::folder_save(&mut self, id: Option<String>, parent_id: Option<String>, name: String, icon: Option<String>) -> Res<String>` (Symbol unverändert speichern, auch unbekannte Schlüssel; leere Zeichenkette = `None`; mehr als 32 Zeichen → `input.invalid`)
  - `#[serde(rename_all = "camelCase")] pub struct ChangeDto { id, at_ms, who, record, record_id, name, action, fields }` (alles `String`/`i64`/`Vec<String>`)
  - `Service::changes_list(&self) -> Res<Vec<ChangeDto>>` (neueste zuerst)
  - `Settings { …, #[serde(default)] pub tree_collapsed: HashMap<String, Vec<String>> }` (Schlüssel: `vault_id`)
  - `Service::tree_collapsed(&self) -> Res<Vec<String>>`, `Service::tree_set_collapsed(&mut self, ids: Vec<String>) -> Res<()>` – ohne `vault_id`: `Ok(vec![])` bzw. `Ok(())` ohne Schreiben; beim Setzen IDs verwerfen, die weder ein Ordner des Tresors noch `"__favorites__"` sind.
  - Befehle: `folder_save` (neuer Parameter `icon`), `changes_list`, `tree_collapsed`, `tree_set_collapsed`.
- Produces (TS): `api.folderSave(id, parentId, name, icon: string | null)`, `api.changesList(): Promise<ChangeEntry[]>`, `api.treeCollapsed(): Promise<string[]>`, `api.treeSetCollapsed(ids: string[])`; Typen `FolderDto.icon: string | null`, `ChangeEntry` (camelCase wie `ChangeDto`).

- [ ] **Step 1: Tests schreiben**

```rust
#[test] fn folder_icon_roundtrip_and_unknown_key_kept()   // "server" und "rack" über folder_save → tree()
#[test] fn folder_icon_too_long_rejected()                // 33 Zeichen → Fehler input.invalid
#[test] fn changes_list_newest_first_without_secrets()    // Passwort ändern → erster Eintrag fields ["password"]
#[test] fn tree_collapsed_per_vault_and_drops_unknown_ids() // ["f1","weg","__favorites__"] → ["f1","__favorites__"]
#[test] fn tree_collapsed_without_vault_id_is_empty_and_not_written()
```
`api.test.ts`: `folderSave` sendet `{ id, parentId, name, icon }`; `treeSetCollapsed` sendet `{ ids }`.

- [ ] **Step 2: Fehlschlag sehen**

Run: `cargo test -p remote-manager folder_icon changes_list tree_collapsed` und `npx vitest run src/api.test.ts`
Expected: Kompilierfehler bzw. FAIL.

- [ ] **Step 3: Implementieren** wie in Interfaces; Befehle an allen drei Stellen eintragen (Global Constraints).

- [ ] **Step 4: Tests laufen lassen**

Run: `npm run check`
Expected: grün (Abgleichstest der Befehle eingeschlossen).

- [ ] **Step 5: Commit**

```bash
git add src-tauri src/api.ts src/types.ts src/api.test.ts
git commit -m "feat(core): folder icons, change list and remembered tree state"
```

### Task 4: Baum – Favoriten-Gruppe, Symbole, Zuklapp-Zustand

**Files:**
- Create: `src/components/FolderIcon.tsx` (16 einfarbige Inline-SVGs, `currentColor`)
- Modify: `src/layout/SessionTree.tsx`, `src/layout/MainWindow.tsx` (Zustand laden/speichern), `src/styles/*.css` (falls nötig)
- Test: `src/layout/SessionTree.test.tsx`, `src/components/FolderIcon.test.tsx`

**Interfaces:**
- Consumes: `api.treeCollapsed`, `api.treeSetCollapsed`, `FolderDto.icon`.
- Produces:
  - `export const FOLDER_ICONS: readonly string[]` (die 16 Schlüssel, Reihenfolge wie in Global Constraints)
  - `export function FolderIcon({ icon }: { icon: string | null }): JSX.Element` – unbekannt/`null` → `folder`
  - `SessionTree` neue Props: `collapsed: Set<string>`, `onCollapsedChange: (next: Set<string>) => void` (der Baum hält den Zustand nicht mehr selbst)

- [ ] **Step 1: Tests schreiben**

```ts
test("favorites group lists starred sessions in addition to their folder")
test("favorites group is hidden without visible favorites")   // auch: Filter blendet alle Favoriten aus
test("favorites group cannot be a drop target")               // kein data-drop an der Gruppe
test("collapsing calls onCollapsedChange with the folder id and __favorites__")
test("folder row shows its icon, unknown key falls back to folder") // data-icon="server" / "folder" bei "rack"
test("filterTree handles 2000 sessions under 50ms")           // bestehender Test, mit 200 Favoriten
```

- [ ] **Step 2: Fehlschlag sehen**

Run: `npx vitest run src/layout/SessionTree.test.tsx src/components/FolderIcon.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

Favoriten-Gruppe als erste Zeile, Text `t("tree.favorites")` mit „★“, Sessions sortiert nach Name, Klick/Doppelklick/Kontextmenü wie im Ordner. `MainWindow` lädt `treeCollapsed()` nach `vault-unlocked` und bei Tresorwechsel und speichert Änderungen gebündelt (300 ms Verzögerung) über `treeSetCollapsed`.

- [ ] **Step 4: Tests laufen lassen**

Run: `npx vitest run src/layout src/components`
Expected: grün.

- [ ] **Step 5: Commit**

```bash
git add src/components/FolderIcon.tsx src/components/FolderIcon.test.tsx src/layout src/styles
git commit -m "feat(tree): favorites group, folder icons and remembered collapse"
```

### Task 5: Symbol-Auswahl im Ordner-Dialog

**Files:**
- Create: `src/dialogs/VaultFolderDialog.tsx` (Name + Raster mit `FOLDER_ICONS`)
- Modify: `src/layout/MainWindow.tsx` (Tresor-Ordner nutzen den neuen Dialog; `FolderDialog` in `SimpleDialogs.tsx` bleibt für SFTP unverändert)
- Test: `src/dialogs/VaultFolderDialog.test.tsx`

**Interfaces:**
- Consumes: `FOLDER_ICONS`, `FolderIcon`, `api.folderSave(…, icon)`.
- Produces: `VaultFolderDialog({ title, initialName, initialIcon, onSubmit: (name: string, icon: string | null) => Promise<void>, onClose })`

- [ ] **Step 1: Tests schreiben**

```ts
test("shows 16 icon buttons, current one pressed")          // aria-pressed
test("submits name and chosen icon")                         // Klick "server" → onSubmit("Kunden", "server")
test("keeps an unknown initial icon when none is chosen")    // initialIcon "rack" → onSubmit(…, "rack")
test("choosing the default folder icon submits null")
```

- [ ] **Step 2: Fehlschlag sehen** — Run: `npx vitest run src/dialogs/VaultFolderDialog.test.tsx`, Expected: FAIL.
- [ ] **Step 3: Implementieren** (Symbolnamen als `aria-label` aus `folderIcon.<key>`).
- [ ] **Step 4: Tests laufen lassen** — Run: `npx vitest run src/dialogs src/layout`, Expected: grün.
- [ ] **Step 5: Commit**

```bash
git add src/dialogs/VaultFolderDialog.tsx src/dialogs/VaultFolderDialog.test.tsx src/layout/MainWindow.tsx
git commit -m "feat(tree): choose a folder icon"
```

### Task 6: Protokoll-Dialog, Menüs, Texte, CHANGELOG

**Files:**
- Create: `src/dialogs/ChangeLogDialog.tsx`, `src/dialogs/ChangeLogDialog.test.tsx`
- Modify: `src/layout/MainWindow.tsx` (Extras → „Änderungsprotokoll…“, Session-Kontextmenü → „Verlauf…“), `src/locales/{de,en,fr,es,it}.json`, `CHANGELOG.md` (neuer Abschnitt `## 1.5.0 – YYYY-MM-DD` als Entwurf mit Platzhalterdatum `unreleased`, wie es der Builder für das Release ersetzt), `docs/translations.html` falls es aus den Locales erzeugt wird (`node scripts/translations-table.mjs`)

**Interfaces:**
- Consumes: `api.changesList()`, `ChangeEntry`.
- Produces: `ChangeLogDialog({ sessionId?: string, onClose })`

- [ ] **Step 1: Tests schreiben**

```ts
test("lists entries newest first with local time, who, action, name and fields")
test("text filter matches name, who and field labels")
test("sessionId shows only that session's entries, deleted ones included")
test("field keys are shown as labels, unknown keys as the key itself") // "password" → "Passwort", "zzz" → "zzz"
test("empty log shows the empty text")
```
Plus Locale-Test, falls es einen Schlüssel-Abgleich gibt (`src/i18n/*.test.ts`): alle neuen Schlüssel in allen fünf Sprachen.

- [ ] **Step 2: Fehlschlag sehen** — Run: `npx vitest run src/dialogs/ChangeLogDialog.test.tsx`, Expected: FAIL.

- [ ] **Step 3: Implementieren**

Texte (de, die anderen Sprachen sinngemäß): Menü „Änderungsprotokoll…“, Kontextmenü „Verlauf…“, Titel „Änderungsprotokoll“, Spalten „Zeit“, „Von“, „Aktion“, „Eintrag“, „Felder“, Aktionen „angelegt“, „geändert“, „verschoben“, „gelöscht“, „aus Sicherung wiederhergestellt“, leer „Noch keine Änderungen aufgezeichnet.“, Gruppe „Favoriten“. CHANGELOG-Abschnitt nennt Formatversion 4 und dass RAK 1.4 solche Tresore nicht mehr öffnet (Updater bietet 1.5 an).

- [ ] **Step 4: Gesamtprüfung**

Run: `npm run check`
Expected: grün.

- [ ] **Step 5: Commit**

```bash
git add src CHANGELOG.md docs/translations.html
git commit -m "feat(ui): change log dialog and history per session"
```
