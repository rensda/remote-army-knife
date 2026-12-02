# Plan 15: Supply Chain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build RAK releases in GitHub Actions with build-provenance attestations, keep signing local, and warn early about vulnerable dependencies.

**Architecture:** Four workflows under `.github/workflows/` (`ci.yml`, `audit.yml`, `release.yml`) plus `.github/dependabot.yml`. Small Node helper scripts in `scripts/` hold the logic the workflows need (workflow policy check, version/tag guard, release-notes extraction), so they are unit-tested in `npm run test:scripts`. A local PowerShell script `scripts/release-finish.ps1` downloads the draft, verifies attestations and hashes, runs `rak-sign`, uploads the manifest and publishes after a prompt.

**Tech Stack:** GitHub Actions (windows-latest, macos-latest, ubuntu-latest), `actions/attest-build-provenance`, `gh` CLI, Node (ESM scripts, no new npm dependency), PowerShell 5.1, existing `scripts/release.ps1` / `scripts/release-macos.sh` / `tools/rak-sign`.

**Spec:** docs/superpowers/specs/2026-12-02-15-supply-chain-design.md (approved 2026-12-02)

## Global Constraints

- The release signing key and its password never reach GitHub (no secret, log or artifact). `rak-sign` stays unchanged.
- CI only creates a **draft** release; publishing happens locally after an explicit prompt.
- Every `uses:` is pinned to a full 40-hex commit SHA with a version comment; only `actions/*` actions (including `actions/attest-build-provenance`). No other third-party actions.
- Workflow-level `permissions: contents: read`; extra rights only per job. No `pull_request_target`. `actions/checkout` with `persist-credentials: false`.
- Rust toolchain pinned by `rust-toolchain.toml` to `1.100.1`; tools installed with `cargo install --locked` at `tauri-cli 2.13.0`, `cargo-audit 0.23.0`, `cargo-deny 0.22.2`, `cargo-cyclonedx 0.5.10`.
- `release.yml` refuses: a tag whose version differs from `src-tauri/tauri.conf.json` / `Cargo.toml`; a tag commit not an ancestor of `origin/main`; a commit without a green `ci.yml` run; an existing release or draft for the tag.
- `dry_run` (workflow_dispatch) builds both platforms but creates no attestation and no draft.
- All 12 release files get an attestation; `release-finish.ps1` verifies every one with `gh attestation verify <file> --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml` and re-hashes every file against `SHA256SUMS*.txt` before signing.
- Release caches: none in `release.yml`.
- Commits: identity `Rene <199370694+rensda@users.noreply.github.com>`, message ends with exactly `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no GitHub settings change by implementers; those are controller steps with the user's OK.

## Review Focus

1. A workflow file that a later edit un-pins (`uses: actions/checkout@v4`) must fail `npm run test:scripts`: pinned by `workflow_policy_rejects_unpinned_uses` (Task 1).
2. A tag `v1.6.0` pushed while `tauri.conf.json` still says `1.5.1` must stop the release before any build: pinned by `release_guard_rejects_version_mismatch` (Task 3).
3. A CHANGELOG section with sub-headings and a `>` box must come out whole and stop at the next `## ` heading: pinned by `release_notes_extracts_one_section` (Task 3).
4. A downloaded file whose hash does not match `SHA256SUMS.txt` must stop `release-finish` before `rak-sign` runs: pinned by `finish_refuses_a_hash_mismatch` (Task 4).
5. A `release.yml` job that asks for `contents: write` outside the draft job must fail the policy check: pinned by `workflow_policy_limits_write_permissions` (Task 1).

---

### Task 1: Toolchain pin, workflow policy check, `ci.yml`

**Files:**
- Create: `rust-toolchain.toml`, `.github/workflows/ci.yml`, `scripts/check-workflows.mjs`, `scripts/install-ci-tools.sh`
- Modify: `scripts/test-scripts.mjs` (run the policy tests), `package.json` (script `check:workflows`)
- Test: `scripts/test-check-workflows.mjs`

**Interfaces:**
- Produces: `node scripts/check-workflows.mjs [dir]` → exit 0 or exit 1 with one line per violation `<file>:<line>: <rule>`; exported `checkWorkflow(text: string, file: string): string[]` (violations). Rules: `unpinned-uses` (ref not 40 hex), `foreign-action` (owner not `actions`), `missing-top-permissions` (no top-level `permissions:` block with exactly `contents: read`), `write-outside-allowed-job` (any `write` permission in a job not listed in a per-file allow-map: `release.yml` → `draft` may have `contents: write`, `attest-windows`/`attest-macos` may have `id-token: write` and `attestations: write`; `audit.yml` → `audit` may have `issues: write`), `pull-request-target`, `checkout-persists-credentials` (checkout step without `persist-credentials: false`).
- Produces: `scripts/install-ci-tools.sh <tool...>` installing the pinned versions with `cargo install --locked` (skips one already at the exact version).

- [ ] **Step 1: Write failing tests** in `scripts/test-check-workflows.mjs` (plain Node asserts): `workflow_policy_accepts_a_compliant_file`, `workflow_policy_rejects_unpinned_uses` (`uses: actions/checkout@v4` → `unpinned-uses`), `workflow_policy_rejects_foreign_action` (`uses: some/action@<40hex>` → `foreign-action`), `workflow_policy_limits_write_permissions` (`contents: write` in job `build` of `release.yml` → `write-outside-allowed-job`), `workflow_policy_rejects_pull_request_target`, `workflow_policy_requires_checkout_without_credentials`. Plus one test that runs `checkWorkflow` on every real file in `.github/workflows/` and expects no violations.
- [ ] **Step 2:** Run `node scripts/test-check-workflows.mjs`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `scripts/check-workflows.mjs` with a line-based reader (no YAML dependency): track the current job by 2-space keys under `jobs:` and the permissions blocks by indentation.
- [ ] **Step 4:** Create `rust-toolchain.toml` (`channel = "1.100.1"`, `components = ["clippy"]`, `targets = ["x86_64-apple-darwin", "aarch64-apple-darwin"]`) and `scripts/install-ci-tools.sh`.
- [ ] **Step 5:** Create `.github/workflows/ci.yml` per spec §1. Triggers: push to `main`, `pull_request` to `main`, `workflow_dispatch`. Jobs `check-windows`, `check-macos`: checkout, `actions/setup-node` (Node version from the one the repo uses; `npm ci`), `actions/cache` for `~/.cargo/registry`, `~/.cargo/bin` and `target` keyed on `Cargo.lock` + `rust-toolchain.toml`, `bash scripts/install-ci-tools.sh cargo-audit cargo-deny`, `npm run check`.
- [ ] **Step 6:** Add `"check:workflows": "node scripts/check-workflows.mjs .github/workflows"` and call the test file from `test-scripts.mjs`. Run `npm run test:scripts`. Expected: all pass, including the real-file test.
- [ ] **Step 7:** Commit `feat(ci): pinned toolchain, workflow policy check, CI on Windows and macOS`.

### Task 2: Weekly audit and Dependabot

**Files:**
- Create: `.github/workflows/audit.yml`, `.github/dependabot.yml`

**Interfaces:**
- Consumes: `scripts/install-ci-tools.sh` (Task 1); `check-workflows.mjs` allow-map entry `audit.yml` → job `audit` with `issues: write`.

- [ ] **Step 1:** Create `audit.yml` per spec §2: `schedule: cron "0 5 * * 1"`, `workflow_dispatch`; one job `audit` on `ubuntu-latest` with `contents: read`, `issues: write`; runs the three audits with `continue-on-error` per step and collects their output; when any failed, `gh issue list --label security-audit --state open` → comment on the existing issue or `gh issue create --label security-audit` (create the label if missing), then fail the job.
- [ ] **Step 2:** Create `dependabot.yml`: ecosystems `cargo` (`/`), `npm` (`/`), `github-actions` (`/`), `interval: weekly`, group `minor-and-patch` per ecosystem (`update-types: [minor, patch]`), `ignore` nothing for actions; for cargo add `exclude-paths`/ignore rules so `third_party/patched/**` crates are not updated (they are path dependencies; confirm Dependabot skips them and note it in a comment).
- [ ] **Step 3:** Run `npm run check:workflows`. Expected: no violations.
- [ ] **Step 4:** Commit `feat(ci): weekly dependency audit with issue, Dependabot`.

### Task 3: Release workflow with guards, attestations and draft

**Files:**
- Create: `.github/workflows/release.yml`, `scripts/release-guard.mjs`, `scripts/release-notes.mjs`
- Test: `scripts/test-release-helpers.mjs` (called from `test-scripts.mjs`)

**Interfaces:**
- Produces: `node scripts/release-guard.mjs <tag>` → exit 0 when `tag === "v" + version` of `tauri.conf.json` and the workspace `Cargo.toml`; else exit 1 with the reason. Exported `checkVersion(tag, confVersion, cargoVersion): string | null`.
- Produces: `node scripts/release-notes.mjs <version> [changelog] [template-header]` → prints the release body: a header (intro + download tables + verify box, version substituted; template text taken from the 1.5.1 release notes, stored as `scripts/release-notes-header.md`) followed by the `## <version> – <date>` section's body up to the next `## `. Exported `changelogSection(text, version): string` (throws if missing).
- Consumes: `install-ci-tools.sh` (Task 1).

- [ ] **Step 1: Write failing tests:** `release_guard_accepts_matching_tag`, `release_guard_rejects_version_mismatch` (`checkVersion("v1.6.0","1.5.1","1.5.1")` → message naming both), `release_guard_rejects_cargo_mismatch`, `release_notes_extracts_one_section` (fixture with `## 1.5.1 – …` including `###` and `>` lines, then `## 1.5.0` → only 1.5.1 body, no trailing heading), `release_notes_throws_for_missing_version`.
- [ ] **Step 2:** Run `node scripts/test-release-helpers.mjs`. Expected: FAIL.
- [ ] **Step 3:** Implement both scripts and `scripts/release-notes-header.md` (placeholders `{{version}}`).
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Create `release.yml` per spec §4 and the decisions section:
  - triggers `push: tags: ['v*']` and `workflow_dispatch` with input `dry_run` (boolean, default true);
  - job `guard` (ubuntu): checkout with full history; `release-guard.mjs` on the tag (skipped for dry run, which uses the version from `tauri.conf.json`); `git merge-base --is-ancestor $GITHUB_SHA origin/main`; `gh run list --workflow ci.yml --commit $GITHUB_SHA --status success` must list a run; `gh release view <tag>` must fail (no existing release);
  - jobs `build-windows` (`windows-latest`, `scripts/release.ps1`) and `build-macos` (`macos-latest`, `scripts/release-macos.sh`), both with `bash scripts/install-ci-tools.sh tauri-cli cargo-audit cargo-deny cargo-cyclonedx`, no cache, uploading `dist-release/<v>/` and `dist-release/<v>-macos/` as artifacts and writing each file's SHA-256 to `$GITHUB_STEP_SUMMARY`;
  - jobs `attest-windows`, `attest-macos` (skipped on dry run): download the artifact, `actions/attest-build-provenance` with `subject-path` covering every file; permissions `id-token: write`, `attestations: write`, `contents: read`;
  - job `draft` (skipped on dry run, needs both attest jobs): `contents: write`; `release-notes.mjs` → `gh release create <tag> --draft --title "RAK <v>" --notes-file …` with all 12 files.
- [ ] **Step 6:** Run `npm run check:workflows` and `npm run test:scripts`. Expected: PASS.
- [ ] **Step 7:** Commit `feat(release): build, attest and draft releases in GitHub Actions`.

### Task 4: Local release finish

**Files:**
- Create: `scripts/release-finish.ps1`
- Modify: `package.json` (`"release:finish": "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release-finish.ps1"`)
- Test: `scripts/test-release-finish.ps1` (called from `test-scripts.mjs` on win32), using a fake `gh` (a `gh.cmd` in a temp dir first on `PATH`) and a fake `rak-sign` step injected by a `-SignCommand` parameter.

**Interfaces:**
- Consumes: the draft created by Task 3 (12 files), `npm run release:sign -- <v>` (unchanged `rak-sign`).
- Produces: `release-finish.ps1 -Version <v> [-SignCommand <scriptblock>]`. Steps in order: refuse a dirty tree or a local `HEAD` not at the tag; `gh release download v<v> --dir dist-release/<v>` and sort the three macOS files into `dist-release/<v>-macos/`; `gh attestation verify` for each of the 12 files (stop on the first failure); re-hash all files against `SHA256SUMS.txt` / `SHA256SUMS-macos.txt` (stop on mismatch); print the run-summary URL of the release run (`gh run list --workflow release.yml --branch v<v>`); run the sign command (default `npm.cmd run release:sign -- <v>`); `gh release upload v<v> update-manifest.json update-manifest.json.sig`; ask `Veröffentlichen? (ja/nein)` and only on `ja` run `gh release edit v<v> --draft=false --latest`.

- [ ] **Step 1: Write failing tests:** `finish_happy_path_publishes_after_ja` (fake gh records calls; answer `ja` via piped stdin → upload then edit called), `finish_stops_when_attestation_fails` (fake `gh attestation verify` exits 1 for one file → no sign, no upload), `finish_refuses_a_hash_mismatch` (alter one byte of a downloaded file → stop before sign), `finish_does_not_publish_without_ja` (answer `nein` → upload done, no edit).
- [ ] **Step 2:** Run the test. Expected: FAIL.
- [ ] **Step 3:** Implement `release-finish.ps1`; non-ASCII prompt text written with UTF-8 BOM so PowerShell 5.1 reads it.
- [ ] **Step 4:** Run `npm run test:scripts`. Expected: PASS.
- [ ] **Step 5:** Commit `feat(release): release:finish verifies attestations and hashes, signs, publishes on ja`.

### Task 5: SECURITY.md, README, CHANGELOG

**Files:**
- Create: `SECURITY.md`
- Modify: `README.md` (new section "Verify a download" after "Install"; "Release signing (maintainers)" rewritten for the new flow, old flow kept as "Emergency: local build"; tool versions listed), `CHANGELOG.md` (new `## Unreleased` section: supply chain)

- [ ] **Step 1:** Write `SECURITY.md` per spec §6 (English; supported: latest release; report via GitHub "Report a vulnerability" on the Security tab; no e-mail address; best-effort response; links to README "Security model in short" and honest limits).
- [ ] **Step 2:** README "Verify a download": `gh attestation verify RAK_<v>_x64_de-DE.msi --repo rensda/remote-army-knife` and the DMG equivalent, what a pass proves (built by `release.yml` from the tagged commit of this repository) and what it does not (that the code is free of bugs), and the SHA-256 check as before.
- [ ] **Step 3:** README maintainer section: tag → CI draft → `npm.cmd run release:finish -- <v>`; dry run via Actions → release → "Run workflow"; the tag ruleset; the pinned versions; emergency local flow (`npm run release`, `release:mac`, LAN transfer, `release:sign`).
- [ ] **Step 4:** Run `npm run test:scripts` (README is copied into the portable zip; nothing else to test). Commit `docs: SECURITY.md, verifying downloads, new release flow`.

### Task 6 (controller, with the user): GitHub settings and first live runs

Not for an implementer subagent: each step changes GitHub and needs the user's OK at that moment (the tag ruleset is already approved).

- [ ] Create the tag ruleset via `gh api repos/rensda/remote-army-knife/rulesets` (target `tag`, include `refs/tags/v*`, rules `creation`, `update`, `deletion`, bypass actor RepositoryRole admin) and read it back.
- [ ] Ask, then enable private vulnerability reporting (`gh api -X PUT repos/rensda/remote-army-knife/private-vulnerability-reporting`).
- [ ] Ask, then push `feat/plan15`, open a PR → `ci.yml` must pass on both OSes; fix in the branch until green.
- [ ] After the merge to `main` (user's OK): run `release.yml` with `dry_run=true` from the Actions tab or `gh workflow run release.yml -f dry_run=true`; both builds must pass.
- [ ] Run `audit.yml` once by hand; it must pass (or open its issue correctly).
- [ ] The first real CI release is the next real version (1.6.0 from plan 14, or 1.5.2).
