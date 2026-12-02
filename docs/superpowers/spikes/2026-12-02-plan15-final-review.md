# Plan 15 (supply chain): final whole-branch review

Range: 35b9fc9..65a02e8 (16 commits, branch `feat/plan15`, 21 files, +2276/-17).
Reviewed in passes: spec, plan and ledger first, then the final versions of every workflow and
script (`release.yml`, `ci.yml`, `audit.yml`, `dependabot.yml`, `check-workflows.mjs`,
`install-ci-tools.sh`, `release-guard.mjs`, `release-notes.mjs`, `release-notes-header.md`,
`release-finish.ps1`, `test-release-finish.ps1`, `test-check-workflows.mjs`,
`test-release-helpers.mjs`, `test-scripts.mjs`), the README/SECURITY/CHANGELOG diff, and the
unchanged code the new pieces depend on (`release.ps1`, `release-macos.sh`,
`verify-release-macos.sh`, `tools/rak-sign` manifest and sign paths, `.gitattributes`,
`.gitignore`, the tauri-bundler DMG code in the local cargo registry).
Spot checks I ran (read-only): `node scripts/check-workflows.mjs .github/workflows` (exit 0),
`release-notes.mjs 1.5.1`, `release-guard.mjs v1.5.1`, `git ls-files --eol`, `rustup` state,
`gh release view v1.5.1 --json assets` (assets carry `digest` and `state`), and read-only
`gh api` for rulesets and private vulnerability reporting. I did not re-run the full suites.

## Strengths

- **The key stays local, and the chain holds end to end.** I followed a file from build to
  publish. `build-*` (no write rights, no OIDC) builds it. `attest-*` (OIDC, no build code)
  re-checks the names and SHA256SUMS and attests it. `draft` (contents: write, no
  npm/cargo code) re-checks the 12 names and the sums, the tag→commit binding and that no
  release exists, then uploads. `release-finish.ps1` verifies each file with `--repo`,
  `--signer-workflow`, `--source-ref refs/tags/v<v>`, `--source-digest <tag commit>` and
  `--deny-self-hosted-runners`. It re-hashes against the sums and checks locally (the
  authoritative check, as the ledger ruled) that the tag commit is on `origin/main`. It
  re-reads every draft asset's `size` and `digest` twice before `gh release edit`, the second
  time right after the "ja". So a published asset is byte-identical to a file attested by
  `release.yml` from a tag commit on main, and the manifest pair is byte-identical to what
  `rak-sign` wrote here. Only someone with contents:write could change it in the gap between the
  last check and the edit, and the policy lets only the `draft` job have that right (it refuses
  when a release exists).
- **The artifact ruling pays off.** Without `overwrite: true`, a malicious build dependency in
  `build-windows` that pre-uploads a `release-macos` artifact makes `build-macos` fail with a 409.
  The attest and draft jobs then never run: the run fails safe.
- **The policy checker is properly fail-closed.** It rejects non-ASCII and lone CR, enforces a
  strict global grammar first (quoted or spaced keys, flow style, anchors, tags, merge keys and
  unknown top-level keys), and reports block-scalar `uses:` as unpinned. The real-file test runs
  inside `npm run test:scripts`, so un-pinning any real workflow turns `npm run check` red on CI.
  I tried bypasses (duplicate `permissions:`, inline `write-all`, `uses: >-`, `uses :`,
  `- "uses": x`, deeper or odd indentation, reusable `uses: ./…`). Each one is flagged.
- **Untrusted text never enters `run:` through an expression.** The tag, the inputs and the
  audit output reach the scripts only through `env:` or files. The audit issue fence is longer
  than any backtick run in the output.
- **The guard ordering is right.** The ancestor check runs before any checkout script. The version
  guard and the CHANGELOG section are checked before any build. The draft job checks the tag again
  through the API (it peels annotated tags), so a moved tag cannot produce a draft.
- **`release-finish.ps1` is thorough about recovery.** It handles a re-run after "nein", a half
  upload (`state`), foreign local files, a published release, a moved tag, a foreign origin and a
  dirty tree, and each case has a test. It never captures `rak-sign`'s stdin.
- **Environment issues are handled up front.** `.gitattributes` forces LF on the Windows runners,
  the checker accepts CRLF only as CR+LF, the PS1 has a BOM, and the test repos set their own git
  identity and `core.autocrlf false`. None of these will surprise CI.
- **The docs are honest.** The README states what an attestation proves and what it does not,
  marks the emergency path as unattested, and warns against publishing a draft by hand.
  SECURITY.md has no e-mail address, as the spec asks.

## Review Focus

| # | Requirement | Result |
|---|---|---|
| 1 | un-pinned real workflow fails `npm run test:scripts` | Holds. The real-file test in `test-check-workflows.mjs` runs from `test-scripts.mjs:122`, which `npm run check` calls on CI and inside `release.ps1`. |
| 2 | tag/tauri.conf mismatch stops before any build | Holds. `release.yml:88` runs in `guard`, and both build jobs `needs: guard`. |
| 3 | CHANGELOG section with `###` and `>` comes out whole and stops at the next `## ` | Holds. `release-notes.mjs:71-81`, tested with a `1.5.10` decoy. A known limit (deferred): a `## ` line inside a fenced block ends the section early. |
| 4 | hash mismatch stops before rak-sign | Holds. `release-finish.ps1:208-211`, and the test asserts no sign, no upload and no edit. |
| 5 | `contents: write` outside `draft` fails the policy | Holds. `check-workflows.mjs:97-98` and `:108-109`, with the per-file allow map. |

## Issues

### Critical (Must Fix)

None.

### Important (Should Fix)

1. **Merge precondition: the tag ruleset and private vulnerability reporting do not exist yet,
   but the docs describe both as active.**
   - Files: `SECURITY.md:12-17` ("Report a vulnerability" on the Security tab);
     `README.md:383-385` (the **Tag ruleset** paragraph).
   - Checked read-only: `gh api repos/rensda/remote-army-knife/rulesets` returns an empty list, and
     `.../private-vulnerability-reporting` returns `{"enabled":false}`.
   - Why it matters: the repo is public. Merged as is, SECURITY.md sends reporters to a button
     that is not there, and they may fall back to a public issue. Without the ruleset, anyone
     with write access (today only `rensda`) can move a `v*` tag. `release-finish` would still
     catch a moved tag (ls-remote, `--source-digest`), but the README claims a protection that
     does not exist.
   - Fix: the ledger's Task 5 ruling makes this a merge precondition. Do Task 6's ruleset step
     (already approved) and the PVR step (ask first) before the merge, then read both back. This
     needs no code change.

### Minor (Nice to Have)

1. **The first uncached CI run may never turn green.** `ci.yml:66` and `:89` set
   `timeout-minutes: 90`, and `actions/cache` saves only after a successful job. `npm run check`
   compiles the dependency tree several times on a cold cache: clippy (check), `cargo test
   --release` (twice, with and without `fuzzing`), and two debug `update-test` builds. If the
   first Windows run goes over 90 minutes, no cache is ever saved, every later run times out, and
   the release guard (`release.yml:118-129`) can never find a green run. Watch the first PR run in
   Task 6. If it comes close, raise the timeout, or split the cache into `actions/cache/restore`
   plus `actions/cache/save` with `if: always()`.
2. **`ci.yml:84` runs `bash` without `shell: bash`.** On Windows the default shell is pwsh, so
   `bash` resolves through PATH. If a runner image ever has `System32\bash.exe` (WSL), that bash
   wins. `release.yml:159` already sets `shell: bash`, so do the same in ci.yml for consistency.
3. **`ci.yml:78` caches the whole `~/.cargo/bin`.** That includes the runner's rustup proxies
   (`rustup`, `cargo`, `rustc`). With the prefix `restore-keys`, an old cache can put an older
   rustup back over a newer runner image. This is low risk, but `~/.cargo/bin/cargo-audit*` and
   `~/.cargo/bin/cargo-deny*` would be enough. Cache size was already deferred.
4. **Release notes have no attestation hint.** `scripts/release-notes-header.md:24-30` shows only
   `Get-FileHash`. The release page is where most people look, so one line pointing to
   `gh attestation verify … --repo rensda/remote-army-knife` (or the README anchor
   `#verify-a-download`) would make the new feature visible. The spec only requires it in the
   README.
5. **CI DMGs have no Finder layout.** tauri-bundler passes `--skip-jenkins` when `CI` is set
   (tauri-bundler `dmg/mod.rs:185-188`, checked in the local registry), so the CI DMG has no
   custom window layout or icon positions. The DMG still works (the Applications link and app are
   there, and `verify-release-macos.sh` mounts it, checks the ad-hoc signature and runs `lipo`).
   It only looks different from 1.5.1. Accept it and mention it, or check it once on the dry-run
   DMG. Do not set `TAURI_BUNDLER_DMG_IGNORE_CI`: Finder scripting fails headless.
6. **The toolchain pin and the Mac session (plan 14).** `rust-toolchain.toml:2` switches every
   checkout to 1.100.1 once the branch merges. Before plan 14 merges, check `rustc --version` on
   the MacBook. If it runs a newer Rust, code that uses newly stabilized APIs or passes a newer
   clippy can fail on 1.100.1 (or the other way round). If Rust there comes from Homebrew rather
   than rustup, the file is ignored completely, so the emergency `release:mac` would not use the
   pinned version. Auto-install also needs rustup ≥ 1.28.1 (1.28.0 disabled it). One more point:
   plan 14's version section and the `## Unreleased` section in `CHANGELOG.md` must merge into a
   single `## <v> – <date>` section, or both `release-notes.mjs` and `rak-sign` fail. That fail is
   safe, but it happens at release time.
7. **Dry run deviates from the pre-flight ruling.** The ruling was "dry run skips
   tag/ancestor/ci checks". The implementation still runs the ancestor and green-CI checks on a
   dry run (`release.yml:50-57` and `:118-129` have no `dry_run` condition), so a dry run works
   only on a main commit with green CI. This is stricter and documented (`README.md:375-377`),
   and it fits Task 6, which runs the dry run after the merge. The ledger should record it as an
   accepted deviation, because a release PR cannot be dry-run before it merges.
8. **Deferred T4: a half manifest dead-ends.** If the draft holds only one of the two manifest
   files, `release-finish.ps1:160-161` stops with "nicht genau die 12", with no hint that
   `gh release delete-asset v<v> update-manifest.json[.sig]` is the fix. A one-line hint in that
   message would keep the maintainer from improvising on the web page, which the README forbids
   for publishing.

### Triage of the ledger's deferred minors

| Deferred item | Fix before merge? | Reason |
|---|---|---|
| T1 cache size | No | Covered by Minor 3; only a cost issue. |
| T1 node-version "26" has no source of truth | No | README says Node ≥ 22 and CI uses 26, so CI is stricter. If wanted, add `engines`/`.nvmrc` later. |
| T1 install-ci-tools.sh untested | No | The first CI run and the release jobs exercise it; a failure is loud. |
| T1 `uses:` inside run bodies flagged | No | False positive, fail-safe. |
| T2 Dependabot ignore behaviour, audit workflow unverified | No | Can only be verified on GitHub; Task 6 runs audit by hand. |
| T3 CI runs only for head commits; second real path via dispatch | Already done | Both are documented in the README (`:352-353`, `:379-381`). |
| T3 guard's read token may not see drafts | No | The draft job re-checks with the write token; the cost is a wasted build. |
| T3 `## ` inside a fenced block in CHANGELOG | No | The current CHANGELOG has none. Fix when a section needs one. |
| T3 CLI `main()` paths untested | No | The guard step runs them on every real release and dry run. |
| T4 half-manifest dead end | Not blocking | Recommend the one-line hint before the first real release (Minor 8). |
| T4 origin check reads the configured URL, not the effective one | No | Attestation pins repo and commit independently. |
| T4 verify at first release: gh finds draft by tag, digests, rak-sign prompts | Verify in Task 6 | I confirmed that published assets carry `digest` and `state` (gh 2.106.0 here). Draft lookup by tag goes through gh's draft fallback and must be seen once. |
| T5 docs ahead of settings | **Yes** | Important 1. |

## What the first real runs depend on (verify in Task 6, in this order)

1. PR run of `ci.yml`: the headless `cargo test --workspace --release` on both OSes, the 90-minute
   timeout (Minor 1), and toolchain auto-install with the apple targets on the runners.
2. Dry run after the merge: Windows MSI through WiX (tauri downloads the WiX 3 binaries from
   GitHub at build time, so the network matters; light.exe ICE validation on the windows-2025
   image); `hdiutil create` on macOS (occasionally fails with "Resource busy" on hosted runners,
   so re-run once before debugging); the CI DMG layout (Minor 5); both builds within 150 minutes.
3. First real tag: wait for the green push run of `ci.yml` before tagging. Then the draft
   lookup by tag in `gh release view/download/delete-asset`, `digest` on draft assets, the
   `rak-sign` prompts in the terminal, and that the "Release-Lauf" URL appears
   (`gh run list --branch v<v>`).

## Fit with the emergency path

`release.ps1` and `release-macos.sh` are unchanged, and their update-test guards run on CI
too. `release:sign` is unchanged. An emergency release has no attestation, so
`release-finish.ps1` refuses it, as it should. The README labels it as such. Side effect: a tag
pushed during an emergency release still starts `release.yml`. That run stops harmlessly at the
guard or the draft job once the release exists (or fails if CI is red). Worth one sentence in
the emergency section, nothing more.

## Declined to judge

- Whether `cargo test --workspace` passes on hosted runners (GUI, network, credential store).
  That is existing app test code outside this plan; the Task 6 PR run decides.
- The `--signer-workflow` matching semantics inside `gh` (prefix or regex). Abusing it needs
  write access to the repo, which is outside the threat model; the source-ref and digest pins
  remain.
- The time window between the second `Assert-DraftAsChecked` and `gh release edit`. Only a
  contents:write actor can use it (the maintainer, or the draft job, which refuses existing
  releases). That is outside the threat model.
- `npx @cyclonedx/cyclonedx-npm@7.0.1` fetched at build time in `release.ps1`. This is existing
  code and not a workflow `uses:`; npm versions are immutable.
- The immutable-releases decision (open user decision, Task 4). The flow works either way,
  because the manifest goes up before publishing.
- Cosmetic wording of `rak-sign`'s DMG question ("den der Mac … angezeigt hat"). The spec keeps
  `rak-sign` unchanged, and `release-finish` prints the right comparison next to it.

## Recommendations

- Run Task 6 strictly in the order above. Each step is the first real test of the next one.
- After the first real release, add a line to the ledger confirming the three "verify at first
  release" items, so plan 16 does not re-open them.
- When plan 14 merges, merge its CHANGELOG section with `## Unreleased` and check the MacBook's
  rustup/rustc before rebasing onto main.

## Assessment

**Ready to merge? With fixes.** The only fix is a precondition: create the tag ruleset and turn
on private vulnerability reporting (Task 6, Important 1) before the merge. No code change is
required.

**Reasoning:** The code meets the spec, its anti-goals and all five Review Focus points. The
attest/draft/finish chain guarantees that every published file is a file attested by
`release.yml` from a tag commit on main, and the key never leaves the PC. What remains is GitHub
settings that the docs already describe, plus first-run risks that only real runners can confirm.
