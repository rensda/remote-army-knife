# Releasing (maintainers)

> **Never publish a draft release by hand** (on the web page or with `gh release edit`). That skips
> the attestation, checksum and signature checks. Only `release-publish.yml` or, in an emergency,
> `node scripts/release-finish.mjs` publishes a draft.

A release runs in GitHub Actions and needs no computer of the maintainer, only two actions in the
browser: start it, and approve it. GitHub builds and attests the files, creates a **draft** and then
waits. **Nothing is signed and nothing is published before the maintainer approves.** Without
`update-manifest.json` and `update-manifest.json.sig` RAK does not offer a release.

The workflows (in `.github/workflows/`):

- `ci.yml` runs `npm run check` on Windows x64 and macOS for every push to `main` and every pull
  request. On `windows-11-arm` it runs the full `npm run check` natively (`check-windows-arm64`) and
  builds the ARM64 MSI (`msi-windows-arm64`).
- `audit.yml` runs `cargo audit`, `cargo deny` and `npm audit` every day at 04:17 UTC (and on
  demand). It opens or updates one issue labelled `security-audit`; a person closes it.
- `release-tag.yml` starts a release (below): it checks version, CHANGELOG and CI, sets the tag and
  starts `release.yml` on it. Started by hand only.
- `release.yml` builds and attests a release (below), creates the draft and starts
  `release-publish.yml`.
- `release-publish.yml` signs and publishes the draft (below) after the maintainer's approval. By
  hand it also does a [rehearsal](#rehearsal).
- `ci.yml` also runs `npm run check` on Linux (`check-linux`, ubuntu-22.04 for glibc
  compatibility of the AppImage).
- `coverage.yml` uploads Rust (cargo-llvm-cov) and UI (Vitest V8) coverage reports as the
  `coverage` artifact with a job summary; report only. Locally: `npm run test:coverage`.
- `fuzz.yml` runs every cargo-fuzz target 10 minutes with AddressSanitizer each week and fails on a
  crash (inputs in the `fuzz-artifacts` artifact). A manual run can set the seconds per target. To
  bump the nightly, change `NIGHTLY` in `fuzz.yml`. To refresh `fuzz/Cargo.lock`, copy `Cargo.lock`
  into `fuzz/` and run `cargo metadata --manifest-path fuzz/Cargo.toml`.
- `e2e.yml` builds a Windows debug build and drives it with Edge WebDriver (create a vault,
  lock, unlock). The debug-only variables `RAK_E2E=1` and `RAK_E2E_VAULT_PATH` are documented in
  `e2e/README.md`; release builds ignore them.
- Runner images are pinned (`ubuntu-26.04`, `ubuntu-22.04` for Linux builds, `windows-2025`,
  `macos-26`, `windows-11-arm`); `check:workflows` accepts only one such label, written out on the
  `runs-on:` line, and rejects `-latest`, expressions (`${{ matrix.os }}`), lists and maps. Bump them
  by hand following the comment in `.github/dependabot.yml`.
- `.github/dependabot.yml` proposes weekly updates for cargo, npm and GitHub Actions. New release
  lines of `picky-krb`, `ironrdp-displaycontrol` and `windows-core` are ignored, because they must
  stay on the version another crate uses; the comment there says which.
- `scripts/check-workflows.mjs` (part of `npm run test:scripts`) keeps the workflows pinned to full
  commit SHAs and least-privilege. Workflow files must be plain ASCII block YAML and may only run
  on `push`, `pull_request`, `workflow_dispatch` and `schedule`. `secrets` may only be used in the
  job `sign` of `release-publish.yml`; that job has to name the environment `release-signing` and may
  not use an action. The `release*.yml` workflows may not use `actions/cache` or a `cache` input, and
  `actions/setup-node` needs `package-manager-cache: false` there: no cache of a CI run may get into a
  release.
- `scripts/check-action-pins.mjs` (in `check-linux`, by hand `npm run check:action-pins`) asks
  github.com whether each pinned SHA is the tag in its comment. The comment has to name a full version
  (`# v7.0.1`), not a moving `v7`.
- `scripts/check-lockfiles.mjs` runs before every `npm ci` in the workflows and the release scripts:
  every package comes from the npm registry under its own name, `package.json` leads to it (not only
  through an optional peer dependency), its entry has only known fields (`hasShrinkwrap`, for
  example, makes npm install what a file inside the package names, from any address, and is
  refused), and it brings only the commands listed for it in the script. An `.npmrc` beside a lock
  file is refused, because many of its keys can make npm fetch from somewhere else, and so is the
  mark `dev` on a package that ships with the app, because `npm audit --omit=dev` would leave that
  one out. `npm run` looks for commands in `node_modules/.bin` first, so a package with a command
  `node` or `vite` could take their place. When an update brings a new command, the check fails
  until somebody adds it to `COMMANDS` there. With `--installed` it runs again right after `npm ci`,
  compares version, dependencies and commands of each installed package with the lock file and
  refuses folders that the lock file does not name; packages for another system are compared in the
  job on that system. Both are started with `node`, because `npm run` would take a `node` that a
  package installed. Install scripts of packages do not run (`npm ci --ignore-scripts`); no package
  needs one.

**What CI does not cover on ARM64:** a real RDP, SSH, serial or Hyper-V session and the UI. The unit
tests of `npm run check` do run natively on ARM64 (`check-windows-arm64`).

## Steps for a release

1. **Version pull request.** Set the version in `src-tauri/tauri.conf.json` and `Cargo.toml`, refresh
   `fuzz/Cargo.lock` (see `fuzz.yml` above; `audit.yml` checks that file), add the
   `## <version> – <date>` section to `CHANGELOG.md` (it becomes the release notes), and merge to
   `main`. This has to be the **last** merge before the release: the tag is set on the newest commit
   of `main`. Wait until the `ci.yml` run for that commit is green.
2. **Start.** Actions → "Release tag" → "Run workflow" on `main`, with the version (`X.Y.Z`).
   `release-tag.yml` stops when
   - the version differs from the one in `tauri.conf.json` or `Cargo.toml`,
   - the CHANGELOG section is missing, empty or larger than about 56 KB, or its heading is not
     exactly `## <version> – YYYY-MM-DD` (with an en dash; the signed manifest takes the date and the
     text from it),
   - there is no green `ci.yml` **push** run on `main` for that commit,
   - a release or draft for the version already exists, or
   - the version is not higher than the latest release.

   Then it sets the tag `v<v>` on that commit and starts `release.yml` on the tag.
3. **Build** (`release.yml`, nothing to do). It refuses to run when
   - the tag differs from the version in `tauri.conf.json` or `Cargo.toml`,
   - the tag commit is not on `main`,
   - there is no green `ci.yml` **push** run on `main` for that commit (so a tag on an
     intermediate commit of a multi-commit push is refused),
   - a release for the tag already exists, or
   - the CHANGELOG section does not fit (as in step 2).

   A forgotten **draft** is noticed only in the last job, `draft`, after the builds and attestations:
   the first job has no right to see drafts.

   It then builds Windows x64 on `windows-2025`, Windows ARM64 on `windows-11-arm`, macOS on
   `macos-26` and Linux on `ubuntu-22.04`, attests all 24 files and creates the draft (four groups:
   Windows x64, Windows ARM64, macOS, Linux). Each build job hands on the SHA-256 of its `SHA256SUMS`
   file, and the attest job compares it before it attests, so files swapped in between are noticed.
   An acceptance job on `windows-11-arm` installs the x64 1.6.1 MSI, then the new ARM64 MSI over it,
   and checks that exactly one product remains and that `RAK.exe` is ARM64. The checksums of all
   files are in the summary of the run. The last job, `request-approval`, starts `release-publish.yml`
   on `main`.
4. **Check** (`release-publish.yml`, job `check`, nothing to do). It checks that the environment
   `release-signing` is protected as described [below](#one-time-settings-on-github), that no equal or
   higher version is published, that the tag commit has a green `ci.yml` **push** run on `main`, and
   the draft: exactly the 24 files, `gh attestation verify` for each one (repository, signer workflow
   `release.yml`, `refs/tags/v<v>`, the tag commit, no self-hosted runners), and the 20 files listed in
   the four `SHA256SUMS*.txt` against their SHA-256. It also builds the manifest once and throws it
   away, so that an error in its content (for example a CHANGELOG section that makes it larger than
   64 KiB) stops the run before the approval. The summary of the run then shows version, commit, a link
   to the draft and the commit of `main` that the signing scripts come from, and the run waits at the
   job `sign` (shown as "Sign RAK <v>").
5. **Test by hand, if you want.** Download the files from the draft (Releases page, signed in) and
   try them. The run waits for the approval for up to 30 days.
6. **Approve.** Open the run of "Release publish" in the browser, "Review deployments", select
   `release-signing`, "Approve and deploy". The GitHub app can do it too; if it shows no button, use
   the browser, also on the phone. **Approving signs the release and publishes it for all users**, so
   approve only a version and commit that you expect. The approval counts for that commit only: `sign`
   and `publish` stop if the tag is on another one by then. The signing scripts are not taken from the
   tag but from the commit of `main` that the "Release publish" run was started on, and only in the
   version whose SHA-256 are written in the job `sign`. "Reject" signs nothing and keeps the draft.
7. **Sign, verify, publish** (nothing to do). The job `sign` checks the draft once more, signs the
   manifest and uploads it with its signature. `verify` checks both with the code of the updater
   (`rak-sign verify`), without the key and without write permission. `publish` checks all 26 files
   again (names and SHA-256, the attestations of the 24 built files, the signature of the manifest, and
   that the manifest lists exactly the 15 packages with their size and SHA-256) and publishes the
   release as the latest one. The manifest and its signature have no attestation, because they are made
   after the build.

An admin can still push the tag from a computer (`git tag v<v>`, `git push origin v<v>`) instead of
step 2; that starts `release.yml` as well.

**Dry run:** Actions → Release → "Run workflow" on `main` (leave `dry_run` on). It needs a
`## <version>` section in `CHANGELOG.md` for the version in `src-tauri/tauri.conf.json` and a green
push `ci.yml` run for that commit. It builds all four platforms and runs the MSI acceptance, but
creates no attestation and no draft, so nothing lands in the public Sigstore log.

### Rehearsal

Actions → "Release publish" → "Run workflow" on `main`, leave `rehearsal` on and the version empty. It
checks the protection of the environment, waits for the approval like a release, reads the key, signs
a fixed text and checks that signature against the public key built into RAK. No draft, no upload, no
release. Do it once after the settings below, and again after every change to them, to the two secrets
or to the signing scripts. **A rehearsal reads the real key too, so approve one only if you expect
it.**

### When a step fails

Everything can be repeated in the browser. "Re-run jobs" → "Re-run failed jobs" in a run repeats what
failed, with the same commit, up to 30 days after the run was started. For `release.yml` it is 14 days,
because the built files are deleted then; after that use "Re-run all jobs". If something on `main` had to
be fixed first, start a new run instead ("Run workflow").

| What stopped | What to do |
|--------------|------------|
| "Release tag", before the tag | Fix the cause (for a red or cancelled `ci.yml` run: re-run that one and wait until it is green) and start "Release tag" again. If `main` has moved on, use "Run workflow", not a re-run: a re-run stays on the old commit. |
| "Release tag", tag set, `release.yml` not started | Re-run the failed job. It goes on with the tag if it is on the same commit. |
| `release.yml`, no draft yet | Re-run the failed jobs. If the code has to change, the release needs a new version, because the tag stays where it is. |
| `release.yml`, draft incomplete or wrong | See "Rebuild" below. |
| `release.yml`, job `request-approval` (the draft is complete) | Re-run the failed job, or start "Release publish" by hand: "Run workflow" on `main`, with the version and `rehearsal` **off**. |
| "Release publish", job `check` | The message says what is wrong. For a setting: correct it and re-run the job. For the draft: see "Rebuild" below. |
| "Release publish", job `sign` (also after "Reject") | For a wrong key or password, correct the secret first. Then re-run the failed jobs and approve again. A manifest that an earlier attempt left in the draft, also half of one, is deleted and made again. |
| "Release publish", job `verify` or `publish` | Re-run the failed jobs; the signed manifest is still there and no new approval is needed. If that does not help, start a new run with the version and `rehearsal` **off**, and approve again. |

If publishing in GitHub Actions does not work at all, use the
[first emergency path](#emergency-finish-on-the-pc). Never publish by hand.

**After 30 days** without an approval GitHub lets the waiting job fail. Nothing was signed, and the
draft is still there. To publish it after all, start "Release publish" again on `main`, with the version
and `rehearsal` off. If a higher version is out by then, the run refuses; delete the old draft.

**Two runs for one version:** the second one waits until the first has ended. To start over while a run
still waits for the approval, cancel that run first.

**Rebuild:** if a draft was deleted (a failed run, or a wrong build), start "Release" with "Run
workflow" on the **tag** with `dry_run` off. It has the same guards as a tag push. The draft has to be
deleted first, because the run refuses a tag that already has a release or draft.

## One-time settings on GitHub

Only the owner of the repository can change these, in the browser. They are not in the repository.

1. Settings → Environments → "New environment", name `release-signing`:
   - "Required reviewers": the maintainer. Leave "Prevent self-review" off, or nobody can approve
     a run that the maintainer started.
   - "Allow administrators to bypass configured protection rules": off.
   - "Deployment branches and tags": "Selected branches and tags" with exactly one rule, the
     **branch** `main`.
   - Two environment secrets: `RAK_SIGNING_KEY` with the whole text of `update-key.enc`, unchanged, and
     `RAK_SIGNING_PASSWORD` with the password of that file. Not as repository secrets: every workflow
     could read those.
2. Settings → Rules → Rulesets, the ruleset for the tags `v*`: "Restrict creations" off, "Restrict
   updates" and "Restrict deletions" stay on.
3. Do a [rehearsal](#rehearsal).

Create the environment before anything runs that names it: GitHub creates a missing environment by
itself, without any protection. The job `check` looks for that and stops the run before the job
`sign` when the environment is missing, when it has no required reviewer (it does not check who that
is) or when it accepts anything but the branch `main`. If administrators can bypass the protection, it
only prints a warning. It does not notice "Prevent self-review"; the rehearsal does.

**Tag ruleset:** the ruleset for the tags `v*` forbids moving or deleting them, except for repository
admins. If an admin moves the tag after the draft was checked, the jobs `sign` and `publish` stop,
because it is no longer on the commit shown for the approval. Creating a tag is allowed, because the
token of `release-tag.yml` is not an admin.

**What a `v*` tag does not prove:** that the maintainer set it, or that its commit is on `main`.
Everybody with write access can create one, also with a stolen token. Such a tag does not lead to the
key: the environment accepts only runs on `main`, and `release-publish.yml` and `release-finish.mjs` refuse
a tag whose commit is not on `main`. The same check in `release.yml` is no barrier, because GitHub runs
the `release.yml` of the tagged commit, and that one can be changed. Files built that way have an
attestation that fits the repository, the workflow and the tag, and only the commit gives them away.
RAK does not offer them as an update, because the signed manifest is missing; whoever downloads by hand
has to check the commit as well (step 2 in
[Verify a download](../user/install.md#verify-a-download)).

**Immutable releases:** published releases are immutable on GitHub. Once a release is out, its
files and its tag can no longer be changed or deleted; a broken release needs a new version. A
draft stays editable, which is why the manifest is uploaded before publishing.

## Keys

- The **release key** is in the environment `release-signing`. Only the job `sign` can read it, and only
  after the approval. That job uses no action, no npm and no cargo, only `git`, `gh` and Node from the
  runner image, so no package code comes near the key. It runs three scripts of this repository, and
  their SHA-256 are written in the job. It copies them to a folder that holds nothing else, checks the
  copies and runs those, so no other file of the repository can be loaded with them. After a change of
  `ci-sign.mjs`, `release-ci.mjs` or `release-finish.mjs`, `node scripts/test-release-ci.mjs` fails and
  prints the lines to put there. So look closely at a pull request that changes `release-publish.yml`:
  what is merged there runs next to the key after the next approval. The key file itself
  (`~/.rak-release/update-key.enc`, encrypted with a password) stays on the maintainer's computer for
  the emergency paths.
- The **reserve key** is a second encrypted key file kept offline from the release PC (in cloud
  storage), with its own long password kept on paper. **Never upload it to GitHub**, not even for a
  test. It has to stay safe when the GitHub account is not; the scripts refuse it as
  `RAK_SIGNING_KEY`.
- If the release key is lost or stolen, an update signed with the reserve key brings in a new key
  pair. Neither GitHub's way nor `release-finish.mjs` takes that key: use the
  [local build](#emergency-local-build) and sign there with
  `cargo run --release --locked -p rak-sign -- sign <v> --key <path>/rak-reserve-key.enc`.
- Whoever takes over the maintainer's GitHub account can approve a release or remove the protection. An
  access token with the maintainer's rights is enough to approve one through the API, without a password
  or a second factor. The `gh` login on the maintainer's computer can be such a token, so log out
  (`gh auth logout`) when an emergency path is done. After a takeover or a stolen token treat the release
  key as stolen.

## Tools

**Pinned tools:** `rust-toolchain.toml` pins Rust 1.100.1 (with the target `aarch64-apple-darwin`); the first
local cargo call downloads it once, so a first build without network fails. The tools are
installed with `cargo install --locked` at fixed versions by `scripts/install-ci-tools.sh`:
tauri-cli 2.13.0, cargo-audit 0.23.0, cargo-deny 0.22.2 and cargo-cyclonedx 0.5.10. Dependabot
does not touch the toolchain file or these versions; raising them is a deliberate change.

All three build scripts (`release.ps1`, `release-macos.sh`, `release-linux.sh`) refuse to build with the
test feature `update-test`. It does not compile in a release build either, neither in the app nor in
`rm-update`, which holds the keys.

## Emergency: finish on the PC

For when GitHub Actions has built the draft but cannot sign or publish it. All checks and the
attestations stay as they are; only signing and publishing move to the maintainer's computer (macOS
or Windows), which needs the key file `~/.rak-release/update-key.enc`.

1. Cancel a "Release publish" run that still waits for the approval.
2. With `gh` logged in, in a clean checkout:

   ```bash
   git fetch origin tag v<v>
   git checkout v<v>
   node scripts/release-finish.mjs <v>
   ```

   Start it like this and not with `npm run`: that looks for commands in `node_modules/.bin` first, so
   a package installed earlier could answer in place of `node` and ask for the key password.

   The script checks that `origin` is the GitHub repository and that the tag commit is on
   `origin/main`, downloads the 24 draft files into four folders (`dist-release/<v>/`,
   `dist-release/<v>-arm64/`, `dist-release/<v>-macos/` and `dist-release/<v>-linux/`), and runs
   `gh attestation verify` on each one (repository, signer workflow `release.yml`, `refs/tags/v<v>`,
   the tag commit, no self-hosted runners). It re-hashes the 20 files against `SHA256SUMS.txt`,
   `SHA256SUMS-arm64.txt`, `SHA256SUMS-macos.txt` and `SHA256SUMS-linux.txt`, shows the release run and
   the SHA-256 of the DMG, the AppImage and the `.deb`, and starts `rak-sign`.
   Unlike GitHub's way it does not check whether a higher version is already published; do not
   finish an older draft then, because it would become the latest release.
3. `rak-sign` asks two questions and then for the key password. Answer "ja" if
   - the DMG hash is the one in the line "DMG SHA-256" in the log of the `build-macos` job, and
   - the Linux hashes are the ones in the lines "AppImage SHA-256" and "deb SHA-256" in the log of the
     `build-linux` job of the release run.
4. The script uploads the manifest and its signature, checks that every asset in the draft still has
   the SHA-256 it checked, and publishes only after you answer "ja". If it stops or you answer "nein",
   or an upload breaks off, run it again; it asks before it deletes anything (for example a
   half-uploaded manifest).
5. Log out with `gh auth logout`: that login may be able to approve a release (see [Keys](#keys)).

If anything fails, fix the cause and run the script again; do not publish by hand.

## Emergency: local build

For when GitHub Actions is not available. **These releases have no attestation**, so nobody can
verify where the files were built; say so in the release notes.

1. Build Windows (`powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1`, and the same
   with `-Arch arm64` for ARM64), macOS (`bash scripts/release-macos.sh`, on the Mac) and Linux
   (`bash scripts/release-linux.sh`, on Ubuntu 22.04). Start them like this and not with `npm run`: that
   looks for commands in `node_modules/.bin` first, so a package installed earlier could answer in place
   of the lock file check. The Mac script ends with a line
   `DMG SHA-256: <hash>  RAK_<v>_arm64.dmg`, the Linux script with the lines
   `AppImage SHA-256: <hash>  RAK_<v>_x64.AppImage` and `deb SHA-256: <hash>  RAK_<v>_x64.deb`; note
   the hashes.
2. Copy the folders `dist-release/<v>-macos/` and `dist-release/<v>-linux/` to the Windows PC,
   preferably over the local network.
3. Run `cargo run --release --locked -p rak-sign -- sign <v>`, not `npm run`, for the same reason (default
   key `%USERPROFILE%\.rak-release\update-key.enc`). It shows the SHA-256 of the DMG and of the
   Linux files and signs only if you answer "ja" to both questions because they equal the hashes the Mac
   and Linux scripts showed. Then it asks for the key password and writes the manifest and its signature
   to `dist-release/<v>/`. `--windows-only` signs without the Mac and Linux files (emergency only).
4. Publish the GitHub release with all files, including the manifest and the signature
   (`gh release create v<v> ...`), then log out with `gh auth logout` (see [Keys](#keys)).
