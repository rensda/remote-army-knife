# Lock Freshness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The "also open on X" notice appears only for a lock that is fresh; a leftover lock shows a quiet "last opened on X at …" line.

**Architecture:** The advisory `<vault>.lock` gets a third line with the write time. `rm-vault` classifies a lock as open, stale or legacy, and refreshes it. The `vault_watch` thread renews the own lock every 5 minutes while a vault is unlocked. `vault_open` returns the classification, and `LockHolderNotice` shows one of three texts.

**Tech Stack:** Rust (rm-vault, src-tauri), React + TypeScript + i18next, vitest.

**Spec:** `docs/superpowers/specs/2026-12-04-lock-freshness-design.md`

## Global Constraints

- Lock format: `<host>\n<pid>\n<unix ms, UTC>\n`. Readers accept two or three lines; a third line that is not a positive integer counts as no time.
- Fresh: `|now - at| <= 15 min` (900 000 ms), in both directions.
- Heartbeat: every 5 minutes while a vault is unlocked, also with an unsaved change.
- A heartbeat never overwrites a fresh lock of another holder (other host, or same host with another PID).
- `vault_watch` never holds the service mutex while it reads or writes a file.
- No new dependencies. `libc` (macOS) and `windows-sys` (Windows, `Win32_System_Threading`, `Win32_Foundation`) are already there.
- Texts in de, en, fr, es, it. German uses "Sie" or no address at all. Run `npm run translations` after changing locales.
- Commits use the repo's configured noreply identity and end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- On this Mac, node is at `~/.local/node-v26.13.1-darwin-arm64/bin`. Prefix npm commands with `export PATH="$HOME/.local/node-v26.13.1-darwin-arm64/bin:$PATH";`.

## Review Focus

1. A lock written with CRLF line endings, for example after an edit on Windows, reads the same as with LF. Test in Task 1.
2. A third line that is garbage, zero or negative counts as legacy, and nothing panics. Test in Task 1.
3. A clock up to 15 min ahead still counts as fresh; more than 15 min ahead counts as stale. Test in Task 1.
4. The vault is locked between the heartbeat reading the target and writing the lock. No lock of ours may survive that. Test in Task 4.
5. The vault folder is unreachable (network drive gone, folder deleted). The heartbeat does nothing and does not panic. Test in Task 4.

---

### Task 1: Lock format, freshness and heartbeat rule in `rm-vault`

**Files:**
- Modify: `crates/rm-vault/src/lockfile.rs`
- Modify: `crates/rm-vault/tests/store.rs:297` (`LockHolder` gets `at: None`)
- Create: `crates/rm-vault/tests/lockfile.rs`

**Interfaces:**
- Produces (all in `rm_vault::lockfile`):
  - `pub struct LockHolder { pub host: String, pub pid: u32, pub at: Option<i64> }`: derives `Debug, Clone, PartialEq, Eq` as today.
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum Freshness { Open, Stale, Legacy }`
  - `pub const FRESH_MS: i64 = 15 * 60 * 1000;`
  - `pub fn read(vault: &Path) -> Option<LockHolder>`: trims each line, so CRLF works.
  - `pub fn write(vault: &Path, host: &str) -> io::Result<()>`: calls `write_at` with `crate::now_ms()`.
  - `pub fn write_at(vault: &Path, host: &str, at_ms: i64) -> io::Result<()>`
  - `pub fn remove(vault: &Path, host: &str)`: unchanged.
  - `pub fn freshness(holder: &LockHolder, now_ms: i64) -> Freshness`
  - `pub fn modified_ms(vault: &Path) -> Option<i64>`: the lock file's modification time in Unix ms.
  - `pub fn is_mine(holder: &LockHolder, host: &str) -> bool`: true when `host` matches and `pid == std::process::id()`.
  - `pub fn heartbeat(vault: &Path, host: &str, now_ms: i64) -> io::Result<bool>`: writes `write_at(now_ms)` and returns `Ok(true)` when there is no lock, or the lock `is_mine`, or its freshness is not `Open`. Otherwise it returns `Ok(false)` and does not touch the file.
- Also update the module doc comment: the third line, and that the time is refreshed by the holder.

- [ ] **Step 1: Write the failing tests** in `crates/rm-vault/tests/lockfile.rs`. Use `tempfile::tempdir()`, the vault path `dir/v.rmvault`, `use rm_vault::lockfile::{self, Freshness, LockHolder, FRESH_MS};`, and `let me = std::process::id();`.

```rust
#[test] fn write_puts_host_pid_and_time_on_three_lines() {
    lockfile::write_at(&p, "PC-01", 1_000).unwrap();
    assert_eq!(fs::read_to_string(lockfile::lock_path(&p)).unwrap(), format!("PC-01\n{me}\n1000\n"));
    assert_eq!(lockfile::read(&p), Some(LockHolder { host: "PC-01".into(), pid: me, at: Some(1_000) }));
}
#[test] fn read_accepts_the_two_line_lock_of_rak_1_7() {   // "X\n1\n" -> at: None
}
#[test] fn read_accepts_crlf() {                          // "X\r\n1\r\n1000\r\n" -> X, 1, Some(1000)
}
#[test] fn a_bad_time_counts_as_none() {                  // third line "abc", "0", "-5" -> at: None each
}
#[test] fn freshness_has_a_15_minute_window_both_ways() {
    let h = |at| LockHolder { host: "X".into(), pid: 1, at };
    let now = 10_000_000_000;
    assert_eq!(lockfile::freshness(&h(Some(now)), now), Freshness::Open);
    assert_eq!(lockfile::freshness(&h(Some(now - FRESH_MS)), now), Freshness::Open);
    assert_eq!(lockfile::freshness(&h(Some(now - FRESH_MS - 1)), now), Freshness::Stale);
    assert_eq!(lockfile::freshness(&h(Some(now + FRESH_MS)), now), Freshness::Open);
    assert_eq!(lockfile::freshness(&h(Some(now + FRESH_MS + 1)), now), Freshness::Stale);
    assert_eq!(lockfile::freshness(&h(None), now), Freshness::Legacy);
}
#[test] fn heartbeat_writes_a_missing_lock() {            // returns true; read(p).at == Some(now)
}
#[test] fn heartbeat_renews_the_own_lock() {              // write_at(p,"PC-01",1); heartbeat(p,"PC-01",now) -> true, at == Some(now)
}
#[test] fn heartbeat_leaves_a_fresh_foreign_lock() {      // file "OTHER\n4242\n{now-60_000}\n" -> false, file bytes unchanged
}
#[test] fn heartbeat_leaves_a_fresh_lock_of_another_process_on_this_host() { // "PC-01\n{me+1}\n{now}\n" -> false
}
#[test] fn heartbeat_replaces_a_stale_or_legacy_foreign_lock() { // "OTHER\n4242\n{now-FRESH_MS-1}\n" and "OTHER\n4242\n" -> true, host PC-01
}
#[test] fn modified_ms_is_the_lock_files_time() {         // set_modified(UNIX_EPOCH + 1_700_000_000_000 ms) -> Some(1_700_000_000_000)
}
```

- [ ] **Step 2: Run the tests and see them fail.** Run `cargo test -p rm-vault --test lockfile`. Expected: compile errors (`write_at`, `freshness`, `at`, … not found).

- [ ] **Step 3: Implement the interfaces above in `lockfile.rs`.** Set `at` only when the third line parses as an `i64` greater than 0.

- [ ] **Step 4: Fix `tests/store.rs:297`** to `LockHolder { host: "X".into(), pid: 1, at: None }`. Then run `cargo test -p rm-vault`. Expected: all pass.

- [ ] **Step 5: Commit.** `git add crates/rm-vault` and commit with `feat(vault): lock file carries its write time; freshness and heartbeat rule`.

### Task 2: `platform::process_alive`

**Files:**
- Modify: `src-tauri/src/platform/mod.rs`, `src-tauri/src/platform/macos.rs`, `src-tauri/src/platform/windows.rs`

**Interfaces:**
- Produces: `pub fn process_alive(pid: u32) -> bool` in `crate::platform`.
  - macOS: `libc::kill(pid as i32, 0) == 0`, or the error is `EPERM`.
  - Windows: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)`. A null handle means false, except `ERROR_ACCESS_DENIED`, which means true. Otherwise true when `GetExitCodeProcess` gives `STILL_ACTIVE` (259). Close the handle.
  - Other OS: `true`. Unknown counts as alive, so the notice stays.

- [ ] **Step 1: Write the failing tests** in the `#[cfg(test)]` module of `platform/mod.rs` (create one if there is none):

```rust
#[test] fn this_process_is_alive() { assert!(process_alive(std::process::id())); }
#[cfg(any(windows, target_os = "macos"))]
#[test] fn a_finished_child_is_not_alive() {
    let mut c = if cfg!(windows) { std::process::Command::new("cmd").args(["/C", "exit"]).spawn() }
                else { std::process::Command::new("true").spawn() }.unwrap();
    let pid = c.id(); c.wait().unwrap();
    assert!(!process_alive(pid));
}
```

- [ ] **Step 2: Run them and see them fail.** Run `cargo test -p remote-manager --lib platform::`. Expected: `process_alive` not found.
- [ ] **Step 3: Implement `process_alive`** as described in the Interfaces above.
- [ ] **Step 4: Run them again.** Same command. Expected: PASS. Then run `cargo clippy -p remote-manager --all-targets -- -D warnings`. Expected: clean.
- [ ] **Step 5: Commit** with `feat(platform): process_alive for the lock notice`.

### Task 3: `vault_open` classifies the lock

**Files:**
- Modify: `src-tauri/src/dto.rs:446-449` (`LockHolderDto`)
- Modify: `src-tauri/src/service.rs:315` (`lock_host` becomes `pub(crate)`), `:1257-1290` (`open_checked`); tests near `:3990`

**Interfaces:**
- Consumes: Task 1 (`lockfile::{read, freshness, modified_ms, Freshness}`), Task 2 (`platform::process_alive`).
- Produces:
  - `dto.rs`:
    - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "lowercase")] pub enum LockState { Open, Stale, Legacy }` with `impl From<Freshness> for LockState`.
    - `LockHolderDto { pub host: String, pub pid: u32, pub state: LockState, pub at: Option<i64> }` with `#[serde(rename_all = "camelCase")]`.
  - `service.rs`:
    - `pub(crate) fn lock_host() -> &'static str`
    - `pub fn lock_target(&self) -> Option<PathBuf>`: the unlocked vault's path, unsaved change or not.
    - `fn lock_notice(path: &Path, now_ms: i64, alive: impl Fn(u32) -> bool) -> Option<LockHolderDto>` (free function):
      1. Read the lock; `None` if there is none.
      2. `None` if `host == lock_host()` and (`pid == std::process::id()` or `!alive(pid)`).
      3. Otherwise `state` comes from `freshness`. `at` is `holder.at`, or `modified_ms(path)` when the state is `Legacy`.
    - `open_checked` calls `lock_notice(path, rm_vault::now_ms(), crate::platform::process_alive)` before `lockfile::write`.

- [ ] **Step 1: Write the failing tests.** Rename `open_reports_foreign_lock_holder` and extend it, and add:

```rust
#[test] fn open_reports_a_two_line_lock_as_legacy_with_the_file_time() // "OTHER-PC\n4242\n" -> state Legacy, at == lockfile::modified_ms(&p)
#[test] fn open_reports_a_fresh_foreign_lock_as_open()                 // third line now_ms() -> Open, at Some
#[test] fn open_reports_an_old_foreign_lock_as_stale()                 // third line now_ms() - 20*60*1000 -> Stale, at == that value
#[test] fn open_writes_its_own_lock_with_a_time()                      // after vault_open: lockfile::read(&p).unwrap().at.is_some()
#[test] fn lock_notice_skips_a_crashed_process_of_this_pc() {
    fs::write(lockfile::lock_path(&p), format!("{}\n4242\n{}\n", lock_host(), now_ms())).unwrap();
    assert_eq!(lock_notice(&p, now_ms(), |_| false), None);
    assert_eq!(lock_notice(&p, now_ms(), |_| true).unwrap().state, LockState::Open);
}
#[test] fn lock_notice_skips_this_process()                            // host lock_host(), pid std::process::id() -> None even with alive = |_| true
#[test] fn lock_target_follows_lock_and_unlock()                       // unlocked: Some(path); after vault_lock: None
```

- [ ] **Step 2: Run them and see them fail.** Run `cargo test -p remote-manager --lib -- service::tests::open_reports service::tests::lock_`. Expected: compile errors. In the tests, use `rm_vault::now_ms()`.
- [ ] **Step 3: Implement the DTO, `lock_target`, `lock_notice` and the change to `open_checked`.**
- [ ] **Step 4: Run them again.** Run `cargo test -p remote-manager --lib service::`. Expected: PASS.
- [ ] **Step 5: Commit** with `feat(vault): unlock reports the lock as open, stale or legacy`.

### Task 4: Heartbeat in `vault_watch`

**Files:**
- Modify: `src-tauri/src/vault_watch.rs`

**Interfaces:**
- Consumes: Task 1 (`lockfile::heartbeat`, `lockfile::remove`), Task 3 (`VaultService::lock_target`, `service::lock_host`).
- Produces:
  - `const HEARTBEAT: Duration = Duration::from_secs(5 * 60);`
  - `pub fn heartbeat(svc: &Mutex<VaultService>, now_ms: i64)`: calls `heartbeat_with(svc, now_ms, || {})`.
  - `pub(crate) fn heartbeat_with(svc: &Mutex<VaultService>, now_ms: i64, between: impl FnOnce())`:
    1. Take `lock_target()` under the mutex, then release the mutex.
    2. Run `lockfile::heartbeat(&path, lock_host(), now_ms)`, then call `between()`.
    3. If it wrote, and `lock_target()` is no longer `Some(path)`, call `lockfile::remove(&path, lock_host())`.
    4. Ignore all IO errors.
  - `spawn`: keep an `Instant` of the last beat. When `HEARTBEAT` has passed, call `heartbeat(&state.svc, rm_vault::now_ms())` independently of `tick`'s result, and reset the `Instant`.

- [ ] **Step 1: Write the failing tests** in the `tests` module (fixture `mine`; path from `vault_status().path`):

```rust
#[test] fn heartbeat_renews_the_own_lock()            // write_at(path, lock_host(), 1); heartbeat(&f.mine, 9_000_000_000) -> read(path).at == Some(9_000_000_000)
#[test] fn heartbeat_leaves_a_fresh_foreign_lock()    // "OTHER-PC\n4242\n{now}\n"; heartbeat(now + 60_000) -> host still "OTHER-PC"
#[test] fn heartbeat_does_nothing_while_locked()      // mine.vault_lock(); remove lock file; heartbeat -> lock file absent
#[test] fn a_lock_written_while_the_vault_was_locked_is_removed() {
    let path = /* vault path */; fs::remove_file(lockfile::lock_path(&path)).ok();
    heartbeat_with(&f.mine, rm_vault::now_ms(), || f.mine.lock().unwrap().vault_lock());
    assert_eq!(lockfile::read(&path), None);
}
#[test] fn heartbeat_survives_a_missing_folder()      // fs::remove_dir_all(<vault folder>); heartbeat(&f.mine, now) returns; no folder is created
```

- [ ] **Step 2: Run them and see them fail.** Run `cargo test -p remote-manager --lib vault_watch::`. Expected: `heartbeat` not found.
- [ ] **Step 3: Implement `HEARTBEAT`, `heartbeat`, `heartbeat_with` and the change to the loop in `spawn`.**
- [ ] **Step 4: Run them again.** Same command. Expected: PASS, and the existing `tick` tests still pass.
- [ ] **Step 5: Commit** with `feat(vault): renew the lock every 5 minutes while unlocked`.

### Task 5: Notice texts, UI and docs

**Files:**
- Modify: `src/types.ts:356-359`, `src/components/LockHolderNotice.tsx`
- Modify: `src/locales/{de,en,fr,es,it}.json` (next to `unlock.in_use_by`), `docs/translations.html` (generated)
- Modify: `src/layout/MainWindow.test.tsx:676,685` (props get `state: "open", at: null`)
- Create: `src/components/LockHolderNotice.test.tsx`
- Modify: `README.md:212`, `CHANGELOG.md` (new `## Unreleased` above `## 1.7.0`, `### Fixes`)

**Interfaces:**
- Consumes: the JSON of Task 3 (`{ host, pid, state, at }`).
- Produces: `export interface LockHolder { host: string; pid: number; state: "open" | "stale" | "legacy"; at: number | null }`.
- `LockHolderNotice`:
  - `open`, or `legacy` with `at === null`: `notice warn`, `unlock.in_use_by`.
  - `legacy`: `notice warn`, `unlock.in_use_since` with `{host, pid, time}`.
  - `stale`: `notice` (no `warn`), `unlock.last_opened` with `{host, time}`.
  - `time` is `formatDate(Math.floor(at / 1000), i18n.language)` from `src/tabs/files/format.ts`.
  - The close button stays.
- Exact texts:

| key | de | en |
|---|---|---|
| `unlock.in_use_since` | Dieser Tresor ist seit {{time}} auch auf {{host}} geöffnet (Prozess {{pid}}). Gleichzeitige Änderungen an zwei Stellen können zu Konflikten führen. | This vault is also open on {{host}} (process {{pid}}) since {{time}}. Changes made in two places at once can conflict. |
| `unlock.last_opened` | Zuletzt geöffnet auf {{host}} am {{time}}. | Last opened on {{host}} at {{time}}. |

| key | fr | es | it |
|---|---|---|---|
| `unlock.in_use_since` | Ce coffre est aussi ouvert sur {{host}} (processus {{pid}}) depuis le {{time}}. Des modifications simultanées peuvent entrer en conflit. | Esta bóveda también está abierta en {{host}} (proceso {{pid}}) desde el {{time}}. Los cambios simultáneos en dos lugares pueden entrar en conflicto. | Questa cassaforte è aperta anche su {{host}} (processo {{pid}}) dal {{time}}. Modifiche contemporanee in due punti possono entrare in conflitto. |
| `unlock.last_opened` | Dernière ouverture sur {{host}} le {{time}}. | Abierta por última vez en {{host}} el {{time}}. | Ultima apertura su {{host}} il {{time}}. |

- [ ] **Step 1: Write the failing tests** in `LockHolderNotice.test.tsx`. Use the English UI the existing tests use. Build `time` in the test with the same `formatDate(Math.floor(at / 1000), "en")`.

```tsx
test("a_fresh_lock_warns_as_before")            // state "open" -> text "This vault is also open on OFFICE-PC (process 4242)…", container.firstChild has class "warn"
test("a_legacy_lock_warns_with_since")          // state "legacy", at 1_764_000_000_000 -> text contains "since " + time, class "warn"
test("a_stale_lock_is_a_quiet_line")            // state "stale", at … -> text "Last opened on OFFICE-PC at " + time + ".", no class "warn"
test("each_variant_can_be_dismissed")           // click "Close" -> onDismiss called
```

- [ ] **Step 2: Run them and see them fail.** Run `npx vitest run src/components/LockHolderNotice.test.tsx` (with the node PATH). Expected: FAIL (missing keys or variants).
- [ ] **Step 3: Implement** `types.ts`, `LockHolderNotice.tsx` and the 10 locale entries. Fix the two props in `MainWindow.test.tsx`.
- [ ] **Step 4: Run them again.** Run `npx vitest run && npx tsc --noEmit && npm run translations`. Expected: all pass, and `docs/translations.html` is updated.
- [ ] **Step 5: Update the docs.**
  - `README.md:212`: say that the `.lock` file names the PC or Mac and the time. The holder renews it every 5 minutes. A lock older than 15 minutes shows only "last opened on …".
  - `CHANGELOG.md`, `## Unreleased` / `### Fixes`: "A vault lock left behind by a PC that is switched off or crashed no longer says the vault is open there. RAK now writes the time into the lock and renews it every 5 minutes. A lock older than 15 minutes shows only 'Last opened on <PC> at <time>'. A lock from RAK 1.7 or older still warns, with the time it was written."
- [ ] **Step 6: Commit** with `feat(ui): lock notice shows open, since or last opened`.

### Task 6: Full gate and hand-check

- [ ] **Step 1:** Run `export PATH="$HOME/.local/node-v26.13.1-darwin-arm64/bin:$PATH"; npm run check`. Expected: exit 0.
- [ ] **Step 2: Hand-check on the Mac.** Quit the installed RAK first: the dev build uses the same data folder and the single-instance lock. Then build with `npm run dev`. With the vault locked, write `connections.rmvault.lock` by hand with `ROG666`, PID 45552 and a time from 3 Dec. René unlocks.
  - Expected: the quiet line "Last opened on ROG666 at …".
  - Lock and unlock again with a fresh time. Expected: the warning.
  - Restore the lock file afterwards.
- [ ] **Step 3:** Push the branch `feat/lock-freshness` and open a PR. The CI on Windows and macOS must be green.
