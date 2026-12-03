# Plan 17: Windows ARM64, Apple Silicon only, arch-aware updater – Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship RAK natively for Windows 11 ARM64 (5 MSIs + portable ZIP), build macOS for Apple Silicon only, and make the updater choose files by CPU while installed 1.4–1.6 copies keep working.

**Architecture:**
- **Manifest:** `update-manifest.json` becomes format 2. It keeps a frozen legacy list `assets` (x64 Windows files only, format-1 shape) for 1.4–1.6, plus a new list `files` with an `arch` per entry that only the new updater reads.
- **Updater:** the core asks Windows for the native CPU (`IsWow64Process2`) and picks from `files`.
- **Build and release:** `release.ps1 -Arch arm64` builds the ARM64 set (natively on `windows-11-arm` in CI, cross-built locally). `rak-sign` reads three release folders. `release-finish.ps1` handles 20 draft files.
- **Acceptance:** a CI job on `windows-11-arm` installs x64 1.6.1 and then the ARM64 MSI over it.

**Tech Stack:** Rust 1.100.1 (rm-update, rak-sign, src-tauri with windows-sys 0.61), Tauri 2.12 / tauri-cli 2.13.0 (tauri-bundler 2.11.0, WiX 3.14), React + vitest, PowerShell 5.1 scripts, bash, GitHub Actions (`windows-latest`, `windows-11-arm`, `macos-latest`).

**Spec:** `docs/superpowers/specs/2026-12-03-17-arm64-apple-silicon-design.md` (approved 2026-12-03). Executors read both; section numbers below (§n) refer to the spec.

## Global Constraints

- **Worktree:** work only in `C:\Claude Code\rak-plan17` on branch `feat/plan17-arm64`. Never touch `C:\Claude Code\remote-manager`.
- **Builds on this PC:** set `CARGO_BUILD_JOBS=4`. In PowerShell use `npm.cmd`, not `npm`.
- **Commits:**
  - Identity `Rene <199370694+rensda@users.noreply.github.com>`.
  - The message ends with exactly `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - Implementers commit locally only. Push, PR, `workflow_dispatch` and anything on GitHub are controller steps after René's OK.
- **Release file names** (§1):
  - `RAK_<v>_x64_<lang>.msi`, `RAK_<v>_x64_portable.zip` (unchanged).
  - `RAK_<v>_arm64_<lang>.msi`, `RAK_<v>_arm64_portable.zip`, `RAK_<v>_arm64.dmg`.
  - Languages: `en-US de-DE fr-FR es-ES it-IT`.
- **Release folders:**
  - `dist-release/<v>/`: SHA256SUMS.txt, sbom-rust.cdx.json, sbom-npm.cdx.json.
  - `dist-release/<v>-arm64/`: SHA256SUMS-arm64.txt, sbom-rust-arm64.cdx.json.
  - `dist-release/<v>-macos/`: SHA256SUMS-macos.txt, sbom-rust-macos.cdx.json.
  - The draft has 20 files; 22 after signing.
- **Manifest** (§2):
  - `format: 2`.
  - `assets` holds exactly the 6 x64 Windows files in format-1 shape (no `arch` key).
  - `files` holds all 13 installable files with `arch` `"x64"`/`"arm64"`.
  - `kind` values `windows-msi`, `windows-portable`, `macos-dmg`. Unknown `kind`/`arch` read as `Unknown` and are skipped, never an error.
- **Signature text:** exactly 88 Base64 characters, optionally followed by exactly one `\n`.
- **Upgrade code** pinned in `tauri.conf.json`: `446c5817-e4dc-5f63-bd3b-d1e691ed755e` (today's derived value).
- **Acceptance baseline:** `RAK_1.6.1_x64_en-US.msi` with SHA-256 `f7b2fcc14832970dc0cf224febcedf32551fd441274d2bb1ef7ce9f03c599296`.
- **Locale files** (`src/locales/*.json`): change them only through a Node script (read JSON, set keys, write UTF-8 with the same 2-space format), then `npm run translations`. German uses "Sie".
- **Workflows:**
  - Every `uses:` is pinned to a 40-hex SHA. Only `actions/*` actions.
  - Top-level `permissions: contents: read`. `persist-credentials: false`. No `pull_request_target`.
  - `npm run check:workflows` stays green.
- **Plan-16 boundary** (§ „Abgrenzung"):
  - Outside plan 17's own files, touch only: `src-tauri/Cargo.toml` (feature), `tauri.conf.json` (upgradeCode, `--config` only for arm64), `lib.rs` (one handler), `build.rs`, `capabilities/default.json`, the "Updates" section of `commands.rs`, `AboutDialog` in `SimpleDialogs.tsx`, `StatusBar.tsx` (update hint), and locales.
  - Never touch `settings.rs`, `service.rs`, the vault or the audit code.

## Review Focus

1. **A later release whose `files` list adds a new platform** (e.g. `"kind": "linux-appimage"`, `"arch": "riscv64"`) must not make 1.7 reject the manifest. Windows and macOS still get their file. Test: `unknown_kind_and_arch_are_skipped` (Task 2).
2. **An x64 PC never gets an ARM64 MSI**, even when the ARM64 entries come first in `files`. Test: `x64_never_gets_arm64_whatever_the_order` (Task 2).
3. **Starting RAK without network does not push the next start check 12 h away.** Test: `offline_check_does_not_write_the_check_time` (Task 5).
4. **The TEMP cleanup deletes only RAK's own old folders.** It must not follow a symlink or junction, delete a young folder, or delete a near-miss name. Test: `cleanup_removes_only_old_rak_update_folders` (Task 5).
5. **A half-uploaded manifest** (only `.json`, or a `.sig` in state `starter`) must be offered for deletion on the next `release-finish` run, not dead-end with "nicht genau die 20 Dateien". Tests: `finish_recovers_a_half_uploaded_manifest`, `finish_recovers_a_starter_signature` (Task 8).

---

### Task 1: ARM64 Windows release build and the build probe

**Files:**
- Create: `scripts/use-clang.ps1` (dot-sourced), `scripts/pe-machine.ps1` (dot-sourced)
- Modify: `scripts/release.ps1`, `scripts/verify-release.ps1`, `scripts/test-verify-release.ps1`, `src-tauri/tauri.conf.json` (`bundle.windows.wix.upgradeCode`)
- Conditional create: `src-tauri/wix/main-arm64.wxs`, plus a test in `scripts/test-verify-release.ps1` or `scripts/test-scripts.mjs` (only if Step 6 fails, see Step 7)

**Interfaces:**
- **Produces `scripts/release.ps1 [-Arch x64|arm64] [-AllowDirty]`:**
  - `[ValidateSet("x64","arm64")]`, default `x64`.
  - Builds with `cargo tauri build --target x86_64-pc-windows-msvc|aarch64-pc-windows-msvc`.
  - Takes MSIs from `target\<triple>\release\bundle\msi\*_<v>_<x64|arm64>_<lang>.msi` and the exe from `target\<triple>\release\RAK.exe`.
  - Writes the folder and names of the Global Constraints. The SBOM is `cargo cyclonedx --target <triple>`: `sbom-rust.cdx.json` for x64, `sbom-rust-arm64.cdx.json` for arm64. The npm SBOM is x64 only.
  - Ends with `verify-release.ps1 -Dir <out> -Arch <arch>`.
- **Produces `. scripts/use-clang.ps1`** → function `Use-Clang`:
  - Nothing to do if `clang` is on PATH.
  - Otherwise `vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Llvm.Clang -property installationPath`. Prepends `<path>\VC\Tools\Llvm\<x64|ARM64>\bin` (by `$env:PROCESSOR_ARCHITECTURE`) to `$env:Path` of this process only.
  - Throws `clang not found: install the VS component "C++ Clang Compiler for Windows"` if neither works.
- **Produces `. scripts/pe-machine.ps1`** → function `Get-PeMachine([byte[]]$bytes) -> int`:
  - Reads `e_lfanew` (u32 LE at 0x3C), checks `PE\0\0`, returns the u16 LE at `e_lfanew+4`.
  - Throws on a non-PE input.
- **Produces `scripts/verify-release.ps1 -Dir <d> [-Arch x64|arm64]`:**
  - Checks the arch-specific MSI and ZIP names, the SUMS file (`SHA256SUMS.txt` / `SHA256SUMS-arm64.txt`) and the SBOMs (x64: rust + npm; arm64: `sbom-rust-arm64.cdx.json`).
  - Checks that `RAK.exe` inside the ZIP has machine `0x8664` (x64) or `0xAA64` (arm64).

- [ ] **Step 1: Write failing tests** in `scripts/test-verify-release.ps1`:
  - The fake release writes `RAK.exe` as a minimal PE: `MZ`, `e_lfanew=0x40` at 0x3C, `PE\0\0` at 0x40, machine at 0x44.
  - New cases:
    - `arm64_release_passes` (`-Arch arm64`, arm64 names, `SHA256SUMS-arm64.txt`, machine `0xAA64`);
    - `x64_exe_in_arm64_zip_fails`;
    - `arm64_exe_in_x64_zip_fails`;
    - `arm64_release_without_its_sbom_fails`;
    - `non_pe_exe_fails`.
  - Existing x64 cases keep passing with machine `0x8664`.
- [ ] **Step 2:** Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-verify-release.ps1`. Expected: the new cases FAIL.
- [ ] **Step 3:** Implement `pe-machine.ps1`, `use-clang.ps1`, `verify-release.ps1 -Arch`, `release.ps1 -Arch` as in Interfaces. `release.ps1` calls `Use-Clang` only for arm64. The update-test guard stays the first thing that runs, and `-Arch` must not break the guard tests in `scripts/test-scripts.mjs`.
- [ ] **Step 4:** Run `npm.cmd run test:scripts`. Expected: PASS.
- [ ] **Step 5:** In `src-tauri/tauri.conf.json` set `bundle.windows.wix.upgradeCode` to `446c5817-e4dc-5f63-bd3b-d1e691ed755e`. Then `cd src-tauri; cargo tauri inspect wix-upgrade-code` must still print that value.
- [ ] **Step 6: Probe (local, no push):**
  - Run `$env:CARGO_BUILD_JOBS=4; powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Arch arm64 -AllowDirty`.
  - Expected: `dist-release\1.6.1-arm64\` with 5 `RAK_1.6.1_arm64_<lang>.msi`, the ZIP, `sbom-rust-arm64.cdx.json` and `SHA256SUMS-arm64.txt` (7 lines), and "release … verified".
  - Record the WiX output (warnings about `InstallerVersion`) in the task report.
- [ ] **Step 7 (only if Step 6 fails because WiX rejects `InstallerVersion="450"` for arm64):**
  - Copy `tauri-bundler-2.11.0/src/bundle/windows/msi/main.wxs` from the cargo registry to `src-tauri/wix/main-arm64.wxs`, changing only `InstallerVersion="450"` to `"500"`.
  - `release.ps1 -Arch arm64` passes `--config '{"bundle":{"windows":{"wix":{"template":"wix/main-arm64.wxs"}}}}'`.
  - Add test `arm64_wix_template_differs_from_tauri_only_in_installer_version` (in `scripts/test-verify-release.ps1`):
    - Replace `InstallerVersion="500"` with `InstallerVersion="450"` in the copy (exactly one occurrence). The result must have the SHA-256 of tauri-bundler 2.11.0's `main.wxs`. Compute that hash when you make the copy and pin it in the test.
    - The test needs no cargo registry (CI installs tauri-cli as a binary).
    - Comment: a tauri-cli upgrade means a new copy and a new hash.
  - Re-run Step 6.
- [ ] **Step 8:** If Step 6 fails for any other WiX/arm64 reason, stop and report to the controller with the exact error (spec: back to René with an alternative).
- [ ] **Step 9:** Commit `feat(release): ARM64 Windows build (release.ps1 -Arch), PE machine check, pinned upgrade code`.

### Task 2: `rm-update` format 2 and selection by architecture

**Files:**
- Modify: `crates/rm-update/src/lib.rs`

**Interfaces:**
- **Produces constants:** `pub const FORMAT: u32 = 2;` (other constants unchanged).
- **Produces `pub enum AssetKind { WindowsMsi, WindowsPortable, MacosDmg, Unknown }`:**
  - serde `kebab-case`; `Unknown` is `#[serde(other)]`.
  - The name stays `AssetKind` to limit churn.
- **Produces `pub enum Arch { X64, Arm64, Unknown }`:** serde `lowercase` (`"x64"`, `"arm64"`); `Unknown` is `#[serde(other)]`. Derives `Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize`.
- **Produces `pub struct Asset { name, kind: AssetKind, lang: Option<String>, size: u64, sha256: String }`:** the legacy list, unchanged shape.
- **Produces `pub struct File { name: String, kind: AssetKind, arch: Arch, lang: Option<String>, size: u64, sha256: String }`:** `lang` is skipped when `None`.
- **Produces `Manifest`:** `{ format, product, version, released, notes, #[serde(default)] assets: Vec<Asset>, #[serde(default)] files: Vec<File> }`.
- **Produces `verify_manifest(bytes, sig_b64, keys, tag, running) -> Result<Manifest, UpdateError>`:**
  - Same signature as today.
  - New: the strict signature text rule.
  - New: `format < FORMAT` → `Err(UpdateError::Malformed)`.
  - New: `files.len() > MAX_ASSETS` or `assets.len() > MAX_ASSETS` → `TooLarge`.
- **Produces `pub fn select_file<'a>(m: &'a Manifest, platform: Platform, native: Arch, ui_lang: &str) -> Option<&'a File>`:**
  - The rules table of §3.
  - `None` when `m.format != FORMAT`.
  - Skips entries with `Unknown` kind or arch.
- **Removed:** `select_asset`, no longer used anywhere; Tasks 4 and 5 switch to `select_file`. `msi_lang` and `Platform` are unchanged.

- [ ] **Step 1: Write failing tests** in the `tests` module (the helper `manifest_json` writes format 2 with both lists):
  - `select_file_by_platform_and_arch`: x64 installed `de` → `RAK_x_x64_de-DE.msi`; arm64 installed `de` → `RAK_x_arm64_de-DE.msi`; arm64 installed `pt` → arm64 en-US; portable x64 → x64 ZIP; portable arm64 → arm64 ZIP; macOS arm64 → the DMG; macOS x64 → `None`.
  - `arm64_falls_back_to_x64_only_when_no_arm64_file`: no arm64 MSI → x64 MSI; no arm64 ZIP → x64 ZIP.
  - `x64_never_gets_arm64_whatever_the_order`: only arm64 MSIs listed, or arm64 listed first → x64 installed gets `None` or x64 respectively, never a name containing `arm64`.
  - `unknown_kind_and_arch_are_skipped`: `files` with `{"kind":"linux-appimage","arch":"x64"}` and `{"kind":"windows-msi","arch":"riscv64"}` parses (`verify_manifest` Ok), and selection still returns the right x64/arm64 files.
  - `format_rules`: format 1 → `Err(Malformed)`; format 3 verifies Ok but `select_file` → `None` on every platform.
  - `signature_text_is_strict`: the signature + `"\n"` is OK. Rejected with `BadSignature`: + `"\r\n"`, + `"\n\n"`, + `" "`, a leading `" "`, and 87 or 89 characters.
  - `too_many_files_is_too_large`: 65 `files` → `TooLarge`.
  - Existing tests are adapted to format 2 and keep their meaning (zero key, embedded keys, tag rules).
- [ ] **Step 2:** Run `cargo test -p rm-update` and `cargo test -p rm-update --features update-test`. Expected: FAIL.
- [ ] **Step 3:** Implement as in Interfaces.
- [ ] **Step 4:** Run both commands. Expected: PASS. Then `cargo clippy -p rm-update --all-targets -- -D warnings`. (The workspace does not build until Tasks 3–5 adapt to the removed `select_asset`. That is expected. Commit anyway; Task 5 restores the workspace build.)
- [ ] **Step 5:** Commit `feat(update): manifest format 2 with per-file architecture, strict signature text`.

### Task 3: `rak-sign` builds format 2 from three folders

**Files:**
- Modify: `tools/rak-sign/src/manifest.rs`, `tools/rak-sign/src/cmd.rs`
- Create: `tools/rak-sign/src/legacy_v1.rs` (`#[cfg(test)]`, declared in `main.rs` as `#[cfg(test)] mod legacy_v1;`)

**Interfaces:**
- **Consumes:** `rm_update::{Manifest, Asset, File, AssetKind, Arch, FORMAT, verify_manifest}` (Task 2).
- **Produces `build_manifest(version: &str, dist: &Path, windows_only: bool) -> Result<Manifest>`:**
  - Reads `<v>/SHA256SUMS.txt` (x64), `<v>-arm64/SHA256SUMS-arm64.txt` (arm64, always required) and `<v>-macos/SHA256SUMS-macos.txt` (unless `windows_only`).
  - Requires all 5 languages per Windows arch, both ZIPs, and `RAK_<v>_arm64.dmg`.
  - Any other `.msi`/`.zip`/`.dmg` name (including `_universal.dmg`) is an error naming the file.
  - `assets` = the 6 x64 Windows files (without `arch`); `files` = all 13; `format: FORMAT`.
- **Produces `fn legacy_assets_ok(m: &Manifest) -> bool`:** every `assets` entry is a `windows-msi`/`windows-portable` named `RAK_<v>_x64_…`. `sign` refuses (nothing written) when it is false.
- **DMG question text** (exact): `"{name}\n  SHA-256: {sha}\nStimmt dieser Wert mit der Zeile „DMG SHA-256“ im Log des Jobs build-macos des Release-Laufs überein? (ja/nein)"`
- **`verify` subcommand:** iterates `m.files` instead of `m.assets`.

- [ ] **Step 1: Write failing tests** in `cmd.rs`. The fixture now writes three folders with fake files and SUMS:
  - `keygen_then_sign_then_verify_round_trips` asserts 6 `assets` and 13 `files`, 5 arm64 MSIs with the right `lang`, an arm64 ZIP, one DMG with `arch == Arm64`, and `format == 2`.
  - `missing_arm64_folder_is_an_error`.
  - `universal_dmg_is_an_error`.
  - `hash_confirm_no_signs_nothing`: the question contains the new text (`„DMG SHA-256“`).
  - `legacy_reader_sees_only_x64_files`:
    - Parse the signed bytes with `legacy_v1` (a verbatim copy of 1.6.1's `Manifest`, `Asset`, `AssetKind`, `Platform`, `msi_lang`, `select_asset` from `crates/rm-update/src/lib.rs` at tag `v1.6.1`).
    - Parsing succeeds.
    - `select_asset` gives `RAK_9.9.9_x64_<lang>.msi` for each of `de`, `fr`, `es`, `it`, `en`, `pt`.
    - macOS and portable give `None`.
    - No legacy asset name contains `arm64` or `.dmg`.
  - `legacy_list_invariant_blocks_signing`: a manifest whose `assets` contains an arm64 entry is refused by `sign` before the password prompt.
- [ ] **Step 2:** Run `cargo test -p rak-sign`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test -p rak-sign`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(rak-sign): format 2 manifest from x64, arm64 and macOS folders; 1.6.1 compatibility test`.

### Task 4: `rak-sign` hardening

**Files:**
- Modify: `tools/rak-sign/src/cmd.rs`, `tools/rak-sign/src/keyfile.rs`, `tools/rak-sign/src/prompt.rs`, `tools/rak-sign/Cargo.toml` (`windows-sys` 0.61 with `Win32_Foundation`, `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`, `Win32_System_Threading` under `[target.'cfg(windows)'.dependencies]`; already in `Cargo.lock`)

**Interfaces:**
- **Produces `trait Prompt { fn password(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>>; fn confirm(&mut self, question: &str) -> bool; }`:**
  - `TerminalPrompt` returns `Err` on a terminal read error.
  - `Scripted` gets a way to return an error (e.g. `password_error: bool`).
- **Produces `fn write_atomic(dir: &Path, files: &[(&str, &[u8])]) -> Result<()>`** in `cmd.rs`:
  - Each file goes to `<name>.tmp` (`create_new`, write, `sync_all`).
  - Then rename in order.
  - If a later rename fails, the files already renamed are removed. A failed write leaves no `.tmp` file.
- **Produces `KeyFile::save_new`:**
  - Unix: the file is created with mode `0o600`, the parent folder (when created) with `0o700`.
  - Windows: `CreateFileW(CREATE_NEW)` with `SECURITY_ATTRIBUTES` from SDDL `D:P(A;;FA;;;<current user SID>)`, built from the process token. The builder may choose the API path, but no moment with default rights.

- [ ] **Step 1: Write failing tests:**
  - `terminal_read_error_signs_nothing`: `Scripted` returns `Err` → `sign` errs, no manifest written.
  - `write_atomic_leaves_nothing_on_failure`: target dir where the second name already exists as a folder → error, no `update-manifest.json`, no `*.tmp`.
  - `key_file_is_private`:
    - `#[cfg(unix)]`: mode `0o600`.
    - `#[cfg(windows)]`: read the DACL with `GetNamedSecurityInfoW`; it is protected and has exactly one ACE, for the current user.
  - `no_plain_copies_of_secrets`: a review-style test is not possible. Instead, Step 3 removes `(*key).into()` (use `Key::from_slice(&*key)` or an equivalent borrow) and asserts in a unit test that `SigningKey` implements `ZeroizeOnDrop` (compile-time: `fn assert_zod<T: zeroize::ZeroizeOnDrop>() {}` called with `SigningKey`; enable the `zeroize` feature of `ed25519-dalek` if needed).
- [ ] **Step 2:** Run `cargo test -p rak-sign`. Expected: FAIL.
- [ ] **Step 3:** Implement. `sign` uses `write_atomic(dir, &[(MANIFEST_NAME, &bytes), (SIG_NAME, sig_line.as_bytes())])`.
- [ ] **Step 4:** Run `cargo test -p rak-sign` and `cargo clippy -p rak-sign --all-targets -- -D warnings`. Expected: PASS.
- [ ] **Step 5:** Commit `fix(rak-sign): atomic manifest writes, private key file, zeroized key copies, abort on terminal errors`.

### Task 5: Core updater (selection by CPU, check time, TEMP cleanup, `build_info`)

**Files:**
- Create: `src-tauri/src/update/arch.rs`
- Modify:
  - `src-tauri/src/update/mod.rs`, `src-tauri/src/update/install.rs`
  - `src-tauri/Cargo.toml` (windows-sys feature `Win32_System_Threading`)
  - `src-tauri/src/commands.rs` (Updates section only: `UpdateCheck` construction, `build_info`)
  - `src-tauri/src/lib.rs` (`commands::build_info` in `generate_handler!`), `src-tauri/build.rs` (`"build_info"`), `src-tauri/capabilities/default.json` (`"allow-build-info"`)

**Interfaces:**
- **Consumes:** `rm_update::{select_file, File, Arch, AssetKind, Platform, FORMAT}` (Task 2).
- **Produces in `update/arch.rs`:**
  - `pub fn build_arch() -> Arch` (cfg `target_arch`: `x86_64` → X64, `aarch64` → Arm64).
  - `pub fn arch_of_machine(machine: u16) -> Option<Arch>` (`0x8664` → X64, `0xAA64` → Arm64, else `None`).
  - `pub fn native_arch() -> Arch`: Windows uses `IsWow64Process2(GetCurrentProcess(), …)`'s native machine via `arch_of_machine`; it falls back to `build_arch()` on failure or an unknown value. Other OSes: `build_arch()`.
- **Produces `Checked { manifest: Manifest, file: Option<File>, file_url: Option<String>, action: UpdateAction, page_url: String }`:**
  - `action == Install` only when the platform is not portable, `file` is `Some`, and its name is in the release with an allowed URL.
  - Otherwise `Link`, with `file` kept for display (portable).
- **Produces `UpdateCheck`:** gains `file: Option<FileInfo>` with `#[derive(Serialize)] #[serde(rename_all = "camelCase")] pub struct FileInfo { pub name: String, pub sha256: String }`. It is set only when `action == Link` and a file was selected.
- **`find`/`check_with`/`check`** gain a `native: Arch` parameter after `platform`. `run_check_with` passes `arch::native_arch()`.
- **Produces `install_text(version: &str, platform: Platform, switch_to: Option<Arch>) -> String`.** Text unchanged when `None`. Otherwise one sentence at the end of each paragraph:
  - `Some(Arm64)`: German `" RAK wechselt dabei auf die native ARM64-Version."`, English `" RAK switches to the native ARM64 version."`
  - `Some(X64)`: German `" RAK wechselt dabei auf die x64-Version."`, English `" RAK switches to the x64 version."`
  - The flow passes `Some(file.arch)` when `file.arch != arch::build_arch()`.
- **Produces in `install.rs`:**
  - `pub fn cleanup_downloads(temp: &Path, now: SystemTime, min_age: Duration) -> usize` (count removed).
  - It removes entries named exactly `rak-update-` + 16 chars `[0-9a-f]` that are real directories (`symlink_metadata`, not symlink or junction) with `modified() + min_age <= now`, using `remove_dir_all`. Errors are ignored.
  - `spawn_start_check` calls it first with `std::env::temp_dir()`, `SystemTime::now()` and `Duration::from_secs(3600)` (via `spawn_blocking`), before the delay and regardless of the setting.
- **Behaviour changes in `mod.rs`:**
  - `run_check_with` calls `note_update_check` only when the raw status is not `CheckStatus::Error`.
  - `spawn_start_check` emits `EVENT_AVAILABLE` with the caller-mapped result for every due check (not only `Available`).
- **Produces command `build_info`** in commands.rs: `#[tauri::command] pub fn build_info() -> Res<BuildInfo>` with `#[serde(rename_all = "camelCase")] struct BuildInfo { test_build: bool }` = `cfg!(feature = "update-test")`.
- **`file_name_ok` and `download_and_launch`** match on `AssetKind`; `Unknown` → refuse (`NoAsset`/`false`).

- [ ] **Step 1: Write failing tests:**
  - `arch.rs`:
    - `machine_codes_map_to_arch` (0x8664, 0xAA64, 0x014C → None).
    - `native_arch_on_a_native_runner_is_the_build_arch`: `#[cfg(windows)]` / any.
  - `mod.rs` (fake fetch serves a format-2 manifest with x64 + arm64 MSIs/ZIPs + an arm64 DMG):
    - `x64_on_arm_installs_the_arm64_msi`: platform WindowsInstalled, native Arm64, lang `de` → asset URL of `RAK_1.4.0_arm64_de-DE.msi`, action Install.
    - `x64_pc_installs_the_x64_msi`.
    - `portable_gets_link_and_the_signed_zip_hash`: native Arm64 → action Link, `file == FileInfo { name: "RAK_1.4.0_arm64_portable.zip", sha256 }`.
    - `format_3_is_link_only`.
    - `offline_check_does_not_write_the_check_time`: `NetError::Network` → `update_last_check_ms` stays `None`.
    - Extend `verified_result_is_remembered_and_the_check_time_written`: after its final failed check, `update_last_check_ms` is still `Some(last)` (the earlier result is still forgotten, as today).
    - `invalid_release_writes_the_check_time`: a manifest without a signature still sets it.
  - Existing tests are adapted to the new signatures and the format-2 manifest.
  - `install.rs`:
    - `install_text_names_the_arch_switch`: the exact strings for `Some(Arm64)` and `Some(X64)`; `None` stays as in `install_text_is_exact`.
    - `cleanup_removes_only_old_rak_update_folders`, with `now = SystemTime::now() + 2h`:
      - removed: `rak-update-0123456789abcdef` (dir);
      - kept: `rak-update-0123456789ABCDEF`, `rak-update-0123456789abcde`, a file named `rak-update-fedcba9876543210`, and `other`;
      - with `now = SystemTime::now()` the matching dir is kept (too young);
      - `#[cfg(unix)]` a symlink `rak-update-1111111111111111` → outside dir: link kept or removed as a link, target dir and its file untouched;
      - `#[cfg(windows)]` the same with `std::os::windows::fs::symlink_dir`, skipped when creation fails (no privilege).
    - `unknown_kind_is_never_installed`.
- [ ] **Step 2:** Run `cargo test -p remote-manager --lib -- update` and `cargo test -p remote-manager --features update-test --lib -- update`. Expected: FAIL.
- [ ] **Step 3:** Implement as in Interfaces. Register `build_info` in all three allow-lists.
- [ ] **Step 4:** Run `cargo build --workspace`, both test commands, `cargo clippy --workspace --all-targets --features remote-manager/fuzzing -- -D warnings`, and `cargo build --target aarch64-pc-windows-msvc -p remote-manager` (after `. scripts/use-clang.ps1; Use-Clang`). Expected: all PASS.
- [ ] **Step 5:** Commit `feat(update): choose the file by native CPU, keep the check time on network errors, clean old downloads, build_info`.

### Task 6: Update UI (hint, dialog, progress, portable hash, About)

**Files:**
- Modify:
  - `src/types.ts` (`UpdateCheck.file?: { name: string; sha256: string } | null`; `interface BuildInfo { testBuild: boolean }`), `src/api.ts` (`buildInfo: () => call<BuildInfo>("build_info")`)
  - `src/stores/update.ts`, `src/dialogs/UpdateDialog.tsx`, `src/dialogs/UpdateDialog.test.tsx`
  - `src/layout/StatusBar.tsx` (only if the hint needs it), `src/dialogs/SimpleDialogs.tsx` (`AboutDialog` only) and its existing test file
  - `src/locales/{en,de,fr,es,it}.json`, `docs/translations.html`

**Interfaces:**
- **Consumes:** `UpdateCheck.file` and the `build_info` command (Task 5).
- **Produces `export function applyCheckResult(c: UpdateCheck | null): void`** in `stores/update.ts`: `available = c?.status === "available" ? c : null`. The `update-available` listener and every manual check in the dialog call it.
- **New locale keys:**

  | Key | en | de |
  |---|---|---|
  | `update.check_again` | "Check again" | "Erneut prüfen" |
  | `update.downloading_unknown` | "Downloading…" | "Wird heruntergeladen …" |
  | `update.downloading_mb` | "{{received}} of {{total}} MB" | "{{received}} von {{total}} MB" |
  | `update.file_for_this_pc` | "File for this computer: {{name}}" | "Datei für diesen Computer: {{name}}" |
  | `update.file_sha256` | "SHA-256: {{hash}}" | "SHA-256: {{hash}}" |
  | `update.file_compare` | "After the download, compare this value with Get-FileHash in PowerShell." | "Vergleichen Sie diesen Wert nach dem Download mit Get-FileHash in PowerShell." |

  fr, es and it are translated by the implementer (vous / usted / Lei).

- [ ] **Step 1: Write failing tests** in `UpdateDialog.test.tsx`:
  - `start_check_result_replaces_the_hint`: event `available` sets `useUpdate.available`; a later event `upToDate` clears it.
  - `manual_check_updates_the_hint`: dialog check returning `upToDate` clears a set hint; `available` sets it.
  - `later_hides_the_hint`.
  - `dialog_from_the_hint_can_check_again`: opened with `initial`, button `update.check_again` calls `api.updateCheck(true)`.
  - `install_after_the_core_forgot_rechecks`: `updateInstall` rejects with `ApiError("update.not_checked")` → `updateCheck` is called, and no error text is shown.
  - `progress_is_indeterminate_until_the_first_event`: while installing with `progress === null`, the `<progress>` has no `value` attribute and the text is `update.downloading_unknown`. After a `{received: 1048576, total: 4194304}` event: `value=25`, and the text contains `1.0` and `4.0` (MB, one decimal, locale-formatted).
  - `link_with_file_shows_name_and_hash`.
  - In the About test file: `about_marks_a_test_build_from_build_info`: `api.buildInfo` resolves `{ testBuild: true }` → the heading shows `RAK – Remote Army Knife – TEST-BUILD (Updates)`; `false` → no marker. The window title is no longer read.
- [ ] **Step 2:** Run `npx vitest run src/dialogs`. Expected: FAIL.
- [ ] **Step 3:** Implement. Write the locale keys with a Node script, then run `npm.cmd run translations`.
- [ ] **Step 4:** Run `npx vitest run` and `npx tsc --noEmit`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(update-ui): hint follows each check, check again, honest progress, signed ZIP hash, test-build marker from the core`.

### Task 7: macOS Apple Silicon only

**Files:**
- Modify: `scripts/release-macos.sh`, `scripts/verify-release-macos.sh`, `scripts/test-verify-release-macos.sh`, `rust-toolchain.toml` (`targets = ["aarch64-apple-darwin"]`)

**Interfaces:**
- **Produces:**
  - `release-macos.sh` builds `cargo tauri build --target aarch64-apple-darwin`.
  - It takes `target/aarch64-apple-darwin/release/bundle/dmg/*_<v>_aarch64.dmg` and writes `RAK_<v>_arm64.dmg`.
  - The last line is `DMG SHA-256: <hash>  RAK_<v>_arm64.dmg`.
  - `verify-release-macos.sh` requires `RAK_*_arm64.dmg`, and `lipo -archs` must be exactly `arm64`.

- [ ] **Step 1: Write failing tests** in `test-verify-release-macos.sh`: the fixture uses `RAK_9.9.9_arm64.dmg`, and a new case `universal_dmg_name_fails`. (These run in CI on macOS; locally use Git Bash only for `bash -n` syntax checks.)
- [ ] **Step 2:** Run `bash -n` on all three scripts. Expected: OK.
- [ ] **Step 3:** Implement; update the header comments, which no longer mention x86_64 or universal.
- [ ] **Step 4:** Run `npm.cmd run test:scripts` (Windows part) and `bash -n`. Expected: PASS. The macOS tests are checked in CI (Task 10).
- [ ] **Step 5:** Commit `feat(release): macOS build for Apple Silicon only (arm64 DMG)`.

### Task 8: `release-finish.ps1` for 20 files and half-uploaded manifests

**Files:**
- Modify: `scripts/release-finish.ps1`, `scripts/test-release-finish.ps1`

**Interfaces:**
- **Produces:**
  - File sets: `$winFiles` (9), `$armFiles` (8: 5 arm64 MSIs, the arm64 ZIP, `sbom-rust-arm64.cdx.json`, `SHA256SUMS-arm64.txt`), `$macFiles` (3, `RAK_<v>_arm64.dmg`).
  - Folders: `dist-release\<v>`, `dist-release\<v>-arm64`, `dist-release\<v>-macos`.
  - Hash check against three SUMS files ("alle 17 Dateien passen").
  - The DMG display uses the arm64 name.
- **Recovery:** if the draft holds the 20 files plus a non-empty subset of the two manifest files (any upload state), ask `"Altes oder halbes Manifest im Entwurf löschen und neu signieren? (ja/nein)"`, delete them, and continue. Any other extra or missing file still stops. A `starter` state on one of the 20 files still stops.
- **Upload failure message:** `gh release upload` failing stops with `"Hochladen des Manifests fehlgeschlagen. Skript erneut starten; es bietet an, das halbe Manifest zu löschen. Nie von Hand veröffentlichen."` plus the tool output.

- [ ] **Step 1: Write failing tests:**
  - `New-Draft` serves 20 files.
  - New cases:
    - `finish_publishes_20_files` (happy path, the published draft has 22 files);
    - `finish_recovers_a_half_uploaded_manifest` (only `update-manifest.json` present → question, delete, publish);
    - `finish_recovers_a_starter_signature` (`FAKE_GH_STARTER=update-manifest.json.sig`);
    - `finish_stops_on_a_universal_dmg` (extra `RAK_1.2.3_universal.dmg`);
    - `finish_explains_a_failed_upload` (fake gh fails `release upload` via a new `FAKE_GH_FAIL_UPLOAD`; the output contains "Skript erneut starten").
  - Existing cases are adapted to the new names.
- [ ] **Step 2:** Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/test-release-finish.ps1`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the test script and `npm.cmd run test:scripts`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(release): release-finish for x64, ARM64 and macOS folders; recover a half-uploaded manifest`.

### Task 9: Workflows and CI acceptance

**Files:**
- Create: `scripts/accept-windows-msi.ps1`
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/check-workflows.mjs` (`ALLOWED_WRITES["release.yml"]["attest-windows-arm64"]`), `scripts/test-check-workflows.mjs`

**Interfaces:**
- **Produces `scripts/accept-windows-msi.ps1 -OldMsi <p> -OldSha256 <hex> -NewArm64Msi <p> [-NewX64Msi <p>] -ExpectVersion <x.y.z>`:**
  - Reads the upgrade code from `src-tauri/tauri.conf.json` and dot-sources `pe-machine.ps1`.
  - Steps of §9:
    1. Hash-check the old MSI and install it with `msiexec /i … /qn /l*v <log>`.
    2. Install the new ARM64 MSI over it.
    3. Check via `WindowsInstaller.Installer` COM `RelatedProducts(<upgradeCode>)` that there is exactly 1 product with `VersionString == ExpectVersion`, and that `C:\Program Files\Remote Army Knife\RAK.exe` has machine `0xAA64`.
    4. Only with `-NewX64Msi`: install it, then the ARM64 MSI again; still exactly 1 product.
    5. `RAK.exe` started is still running after 20 s; stop it.
    6. `msiexec /x <ProductCode> /qn` → 0 products.
  - Exit 1 with a clear line per failed step. Logs go to `$env:RUNNER_TEMP\accept-logs\`.
- **Changes to `ci.yml`:**
  - Every cache key gets `${{ runner.arch }}`.
  - New job `check-windows-arm64` (`windows-11-arm`), the same steps as `check-windows`.
  - New job `msi-windows-arm64` (`windows-11-arm`), its own cache key prefix `cargo-msi-`. It runs `npm ci`, `bash scripts/install-ci-tools.sh tauri-cli`, then `. scripts/use-clang.ps1; Use-Clang; cargo tauri build --target aarch64-pc-windows-msvc`.
  - It then runs `gh release download v1.6.1 --repo rensda/remote-army-knife --pattern RAK_1.6.1_x64_en-US.msi` (env `GH_TOKEN: ${{ github.token }}`) and `accept-windows-msi.ps1` with the en-US ARM64 MSI, `-OldSha256` from the Global Constraints, and the version from `tauri.conf.json`.
  - It uploads `accept-logs` as an artifact (`if: always()`).
- **Changes to `release.yml`:**
  - The guard outputs `windows_arm64_files` (the 8 names), and `macos_files` uses `RAK_${v}_arm64.dmg`.
  - New jobs:
    - `build-windows-arm64` (`windows-11-arm`, `scripts/release.ps1 -Arch arm64`, file check on `dist-release/$VERSION-arm64` with 7 SUMS lines, artifact `release-windows-arm64`);
    - `accept-windows-arm64` (`windows-11-arm`, needs `build-windows` and `build-windows-arm64`, checkout, runs the accept script with `-NewX64Msi`; no `if` on `dry_run`);
    - `attest-windows-arm64` (like `attest-windows`).
  - `draft` needs all three attest jobs and `accept-windows-arm64`. It downloads three artifacts to `release/windows`, `release/windows-arm64` and `release/macos`, checks "the 20 files", and passes all three globs to `gh release create`.
  - Timeouts for the ARM jobs: 240 min (builder may tune).

- [ ] **Step 1: Write failing tests** in `test-check-workflows.mjs`: `workflow_policy_allows_attest_windows_arm64_writes`. The existing real-file test must then pass on the new files.
- [ ] **Step 2:** Run `node scripts/test-check-workflows.mjs`. Expected: FAIL.
- [ ] **Step 3:** Implement `accept-windows-msi.ps1`, the workflow changes and the allow-map entry. Run `powershell -NoProfile -Command "[ScriptBlock]::Create((Get-Content -Raw scripts/accept-windows-msi.ps1)) | Out-Null"` as a parse check.
- [ ] **Step 4:** Run `npm.cmd run test:scripts` and `npm.cmd run check:workflows`. Expected: PASS.
- [ ] **Step 5:** Commit `ci: ARM64 check, MSI build and install acceptance on windows-11-arm; release builds and attests ARM64`.

### Task 10: Docs and the full check

**Files:**
- Modify:
  - `README.md` (the §10 list: system requirements, file table, "verify the download" with an ARM64 example, Updates, Building, maintainer section).
  - `scripts/release-notes-header.md` (English file):
    - The first line reads "for Windows 10/11 (x64), Windows 11 (ARM64) and macOS (Apple Silicon)".
    - Three download tables: Windows x64, Windows ARM64, macOS (Apple Silicon).
    - The fixed sentence (spec: „Intel-Macs: 1.6.1 ist die letzte Version.“) in English: `**Intel Macs:** 1.6.1 is the last version ([release 1.6.1](https://github.com/rensda/remote-army-knife/releases/tag/v1.6.1)).`
    - The word "universal" no longer appears.
  - `.cargo/audit.toml` (the target list comment: `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `aarch64-apple-darwin`).
- Not touched: `CHANGELOG.md`. Per spec §10 the section belongs in the version commit, not in this branch. Its wording goes into the PR body (controller step 3).

- [ ] **Step 1:** Run `cargo tree --target aarch64-pc-windows-msvc -i <crate>` for each crate ignored in `.cargo/audit.toml`. Note in the comment whether the rationale holds for ARM64 Windows. Report any crate that is reachable there but not on x64 to the controller.
- [ ] **Step 2: Write the docs.**
  - In the task report, propose the CHANGELOG text for the version commit. It must say:
    - Windows 11 ARM64 is native.
    - macOS is Apple Silicon only, and Intel Macs stay on 1.6.1.
    - Macs on 1.6 download the DMG by hand once.
    - x64 copies on ARM PCs switch with the next update after this one, or by hand at once.
    - The updater fixes (check time, TEMP cleanup, the portable ZIP hash, the update dialog).
  - `scripts/test-release-helpers.mjs` must still pass (`release-notes.mjs` with the new header).
- [ ] **Step 3:** Run the full gate: `$env:CARGO_BUILD_JOBS=4; npm.cmd run check`. Expected: PASS. Then `cargo build --target aarch64-pc-windows-msvc -p remote-manager --release` with `Use-Clang`. Expected: PASS.
- [ ] **Step 4:** Commit `docs: Windows ARM64 and Apple Silicon in README and release notes`.

### Controller steps after Task 10 (René's OK required for each outward step)

1. **Review:** whole-branch review (superpowers:requesting-code-review), then fix findings.
2. **Ask René to push** `feat/plan17-arm64`. Check author, committer and trailer of every commit first: `git log origin/main..HEAD --format='%an <%ae>|%cn <%ce>|%(trailers:key=Co-Authored-By,valueonly)'`.
3. **Ask René to open the PR** (body ends with `🤖 Generated with [Claude Code](https://claude.com/claude-code)`). The PR lists:
   - the small touches of plan-16 files;
   - what CI cannot cover (a real RDP, SSH, serial or Hyper-V session and the UI on ARM64);
   - the Mac acceptance by "RAK - MacOS";
   - the proposed CHANGELOG text for the version commit (from Task 10).
4. **Watch CI** for `check-windows`, `check-windows-arm64`, `msi-windows-arm64` and `check-macos`.
5. **If `msi-windows-arm64` fails because WiX does not run on `windows-11-arm`** (fallback ii, allowed by René):
   - Move `build-windows-arm64` in `release.yml` to `windows-latest`. Make `msi-windows-arm64` cross-build on `windows-latest` and pass the MSI as an artifact to an `accept` job on `windows-11-arm`.
   - Update README and PR text on where it is built.
6. **Optional:** a `release.yml` dry run happens only on `main` after the joint merge with plan 16; it is not part of this branch.
7. **Never merge.** Report the branch, the PR number, and what is left: Mac acceptance, release sequence (one release, CHANGELOG wording), and the joint merge with plan 16.
