# Plan 15: rulings and deferred minors

Collected from the SDD ledger before deleting it (2026-12-02).

## Rulings

- Pre-flight: Ruling: T3 dry_run uses tauri.conf version and skips guard tag/ancestor/ci checks except build — workflow_dispatch has no tag — cost: dry run can build unmerged ref (harmless, no attest/draft).
- Pre-flight: Ruling: T6 is controller-only with the user (GitHub settings, push, PR).
- Task 1: Ruling: accept one-time rustup download of 1.100.1 (+clippy, apple targets) on first cargo call; offline first run fails until installed — documented in README later (T5) — cost: a confused first build offline.
- Task 1: Ruling: ci.yml concurrency cancels only PR runs, never main pushes — release.yml needs a green ci run per tag commit — cost: none.
- Task 2: fix round 2 (070e67c) — Ruling: controller verified the 11-line Minor fence fix directly (diff + policy check) instead of a subagent re-review — Minor-only, logic evidenced in report — cost if wrong: a malformed issue body.
- Task 3: Ruling: no `overwrite: true` on artifact upload — nothing in a run may silently replace an artifact; a rerun 409 is acceptable (new run instead) — cost: occasional manual re-trigger.
- Task 3: Ruling: carry implementer suggestion into Task 4 — release-finish also verifies the attested source ref is the tag and the tag commit is an ancestor of origin/main (local git) — the in-workflow ancestor check is from the tagged workflow file, so only a local check is authoritative — cost: one more check.
- Task 5: Ruling: docs describe the tag ruleset and private reporting as existing — Task 6 enables both before the branch merges/publishes, so the docs are true when public — cost if wrong: docs briefly ahead of settings if Task 6 is skipped (then Task 6 is a merge precondition).
- Final: Ruling: re-grade ci.yml `bash` without `shell: bash` (Windows pwsh may resolve WSL bash) and 90-min timeout on uncached first run to Important by effect — either could keep CI red forever — fixed by controller in 2 lines (shell: bash, timeout 150), policy check + test:scripts green — cost if wrong: none.

## Deferred minors and things to verify at the first real release

- Task 1: complete (commits 1443960..351f240, review clean after 3 fix rounds). Minors deferred: cache size; node-version "26" has no source of truth in repo; install-ci-tools.sh has no automated test (stub-checked by hand); uses: inside run bodies flagged (false positive, fail-safe).
- Task 3: minor (deferred): read token may not see drafts in guard (costly rerun, draft job stops it); `## ` inside fenced block in changelog; CLI main() paths untested.
- Task 4: open user decision for Task 6: GitHub immutable releases (assets cannot change after publish).
- Task 4: minor (deferred): partial manifest upload (one file or unfinished state) dead-ends without recovery hint.
- Task 4: minor (deferred): origin check reads remote.origin.url, not effective URL (insteadOf); attestation pins commit anyway.
- Task 4: verify at first real release: gh finds draft by tag (view/download/delete-asset), draft assets carry digest, rak-sign prompts visible.
- Final: minor (deferred): half-manifest dead-end hint (release-finish.ps1:160); Mac rustc vs 1.100.1 pin and plan-14 CHANGELOG merge with ## Unreleased — tell Mac session.
