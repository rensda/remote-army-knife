# Releasing (maintainers)

> **Never publish a draft release by hand** (on the web page or with `gh release edit`). That skips
> the attestation and checksum checks. Always finish a release with `npm run release:finish`.

Releases are built by GitHub Actions and finished on the maintainer's computer (macOS or Windows).
GitHub builds and attests the files and creates a **draft**; the signing key stays on that computer
(`~/.rak-release/update-key.enc`, encrypted with a password) and is never in CI or on GitHub. Without `update-manifest.json` and `update-manifest.json.sig` RAK does not offer a
release.

The workflows (in `.github/workflows/`):

- `ci.yml` runs `npm run check` on Windows x64 and macOS for every push to `main` and every pull
  request. On `windows-11-arm` it runs the full `npm run check` natively (`check-windows-arm64`) and
  builds the ARM64 MSI (`msi-windows-arm64`).
- `audit.yml` runs `cargo audit`, `cargo deny` and `npm audit` every Monday at 05:00 UTC (and on
  demand). It opens or updates one issue labelled `security-audit`; a person closes it.
- `release.yml` builds and attests a release (below). It creates only a draft.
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
  on `push`, `pull_request`, `workflow_dispatch` and `schedule`.
- `npm run check:action-pins` (last step of `check-linux`) asks github.com whether each pinned SHA is
  the tag in its comment. The comment has to name a full version (`# v7.0.1`), not a moving `v7`.

**What CI does not cover on ARM64:** a real RDP, SSH, serial or Hyper-V session and the UI. The unit
tests of `npm run check` do run natively on ARM64 (`check-windows-arm64`).

Steps for a release:

1. Set the version in `src-tauri/tauri.conf.json` and `Cargo.toml`, refresh `fuzz/Cargo.lock` (see
   `fuzz.yml` above; `audit.yml` checks that file), add the `## <version> – <date>` section to
   `CHANGELOG.md` (it becomes the release notes), and merge to `main`. Wait until the `ci.yml` run
   for that commit is green.
2. Tag exactly that commit and push the tag (`git tag v<v>`, `git push origin v<v>`). The tag
   starts `release.yml`. It refuses to run when
   - the tag differs from the version in `tauri.conf.json` or `Cargo.toml`,
   - the tag commit is not on `main`,
   - there is no green `ci.yml` **push** run on `main` for that commit (so a tag on an
     intermediate commit of a multi-commit push is refused),
   - a release or draft for the tag already exists, or
   - the CHANGELOG section is missing or empty.

   It then builds Windows x64 on `windows-2025`, Windows ARM64 on `windows-11-arm` and macOS,
   attests all 20 files and creates the draft (three groups: Windows x64, Windows ARM64, macOS).
   An acceptance job on `windows-11-arm` installs the x64 1.6.1 MSI, then the new ARM64 MSI over it,
   and checks that exactly one product remains and that `RAK.exe` is ARM64. The checksums of all
   files are in the summary of the run.
3. On macOS or Windows, with `gh` logged in, in a clean checkout at the tag, run:

   ```bash
   npm run release:finish -- <v>
   ```

   The script checks that `origin` is the GitHub repository and that the tag commit is on
   `origin/main`, downloads the 20 draft files into three folders (`dist-release/<v>/`, `dist-release/<v>-arm64/`
   and `dist-release/<v>-macos/`), and runs `gh attestation verify` on each one (repository, signer workflow `release.yml`,
   `refs/tags/v<v>`, the tag commit, no self-hosted runners). It re-hashes the 17 files
   against `SHA256SUMS.txt`, `SHA256SUMS-arm64.txt` and `SHA256SUMS-macos.txt`, shows the release run
   and the DMG SHA-256, and starts `rak-sign`: you type the key password and answer "ja" if the DMG
   hash is the one in the line "DMG SHA-256" in the log of the `build-macos` job of the release run. Then it uploads the manifest and its signature, checks that every asset in the
   draft still has the SHA-256 it checked, and publishes only after you answer "ja". If it stops
   or you answer "nein", or an upload breaks off, run it again; it asks before it deletes anything
   (for example a half-uploaded manifest).
4. If anything fails, fix the cause and run the script again; do not publish by hand.

**Dry run:** Actions → release → "Run workflow" on `main` (leave `dry_run` on). It needs a `## <version>` section in `CHANGELOG.md` for the version in
`src-tauri/tauri.conf.json` and a green push `ci.yml` run for that commit. It builds all
three platforms but creates no attestation and no draft, so nothing lands in the public Sigstore log.

**Rebuild:** if a draft was deleted (a failed run, or a wrong build), run "Run workflow" on the
tag with `dry_run` off. That is the second real path; it has the same guards as a tag push. The
release has to be deleted first, because the run refuses a tag that already has a release or draft.

**Tag ruleset:** a GitHub ruleset for the tags `v*` allows only repository admins to create them
and forbids moving or deleting them. A release tag therefore cannot be silently repointed. The
setting is on GitHub (Settings → Rules → Rulesets), not in the repository.

**Immutable releases:** published releases are immutable on GitHub. Once a release is out, its
files and its tag can no longer be changed or deleted; a broken release needs a new version. A
draft stays editable, which is why `release:finish` uploads the manifest before publishing.

**Pinned tools:** `rust-toolchain.toml` pins Rust 1.100.1 (with the target `aarch64-apple-darwin`); the first
local cargo call downloads it once, so a first build without network fails. The tools are
installed with `cargo install --locked` at fixed versions by `scripts/install-ci-tools.sh`:
tauri-cli 2.13.0, cargo-audit 0.23.0, cargo-deny 0.22.2 and cargo-cyclonedx 0.5.10. Dependabot
does not touch the toolchain file or these versions; raising them is a deliberate change.

The reserve key is a second encrypted key file kept offline from the release PC (in cloud storage),
with its own long password kept on paper. If the release key is lost or stolen, an update signed
with the reserve key (`--key <path>\rak-reserve-key.enc`) brings in a new key pair. Both release scripts refuse to
build with the test feature `update-test`.

## Emergency: local build

For when GitHub Actions is not available. **These releases have no attestation**, so nobody can
verify where the files were built; say so in the release notes.

1. Build Windows (`npm run release`, and `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Arch arm64` for ARM64) and macOS (`npm run release:mac`, on the Mac). The Mac script
   ends with a line `DMG SHA-256: <hash>  RAK_<v>_arm64.dmg`; note the hash.
2. Copy the Mac folder `dist-release/<v>-macos/` to the Windows PC, preferably over the local network.
3. Run `npm.cmd run release:sign -- <v>` (default key `%USERPROFILE%\.rak-release\update-key.enc`). It
   shows the DMG's SHA-256 and signs only if you answer "ja" because it equals the hash the Mac
   showed. Then it asks for the key password and writes the manifest and its signature to
   `dist-release/<v>/`. `--windows-only` signs without the Mac files (emergency only).
4. Publish the GitHub release with all files, including the manifest and the signature
   (`gh release create v<v> ...`).
