# Install

**Download:** [latest release](https://github.com/rensda/remote-army-knife/releases/latest) (Windows 10/11 x64, Windows 11 ARM64, macOS 11 or newer on Apple Silicon).
**Intel Macs** stay on [1.6.1](https://github.com/rensda/remote-army-knife/releases/tag/v1.6.1), the last version for them.

Every release provides:

| File | What it is |
|------|------------|
| `RAK_<version>_x64_<language>.msi` | Installer (en-US, de-DE, fr-FR, es-ES, it-IT). Settings in `%APPDATA%\RAK`. |
| `RAK_<version>_x64_portable.zip` | Unzip anywhere (also a USB stick). Everything stays in `.\data` next to `RAK.exe`. |
| `RAK_<version>_arm64_<language>.msi` | The same installer, native for Windows 11 on ARM64 (en-US, de-DE, fr-FR, es-ES, it-IT). |
| `RAK_<version>_arm64_portable.zip` | The portable version, native for Windows 11 on ARM64. |
| `RAK_<version>_arm64.dmg` | macOS disk image for Apple Silicon. Settings in `~/Library/Application Support/RAK`. |
| `RAK_<version>_x64.deb` | Linux package for Debian 12+ / Ubuntu 22.04+ (recommended there: uses the system's WebKitGTK and its security updates). Settings in `~/.config/RAK`. |
| `RAK_<version>_x64.AppImage` | Linux, other distributions; carries its own WebKitGTK until the next RAK release. Needs FUSE 2; on a computer shared with other people do not start it with `--appimage-extract-and-run` instead (see [Linux](platforms.md#linux)). |
| `SHA256SUMS.txt` | Checksums of the Windows x64 files. |
| `SHA256SUMS-arm64.txt` | Checksums of the Windows ARM64 files. |
| `SHA256SUMS-macos.txt` | Checksums of the macOS files. |
| `SHA256SUMS-linux.txt` | Checksums of the Linux files. |
| `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | Software bill of materials (CycloneDX). |
| `sbom-rust-arm64.cdx.json` | Software bill of materials of the Windows ARM64 build. |
| `sbom-rust-macos.cdx.json` | Software bill of materials of the macOS build. |
| `sbom-rust-linux.cdx.json` | Software bill of materials of the Linux build. |
| `update-manifest.json`, `update-manifest.json.sig` | Signed list of all files that RAK checks before it installs an update (see [Updates](updates.md)). |

Which one is yours: a Windows PC with an x64 CPU takes the `x64` files, a Windows 11 PC with an ARM64
CPU takes the `arm64` files, and a Mac with Apple Silicon takes the DMG.

**RAK is not code-signed.** Windows SmartScreen will warn about an unknown publisher on the first
start ("More info" → "Run anyway"). Check the download against `SHA256SUMS.txt` first:

```powershell
Get-FileHash .\RAK_1.9.4_x64_de-DE.msi -Algorithm SHA256
```

The hash must equal the line for that file in `SHA256SUMS.txt` (`SHA256SUMS-arm64.txt` for the
ARM64 files).

RAK needs the Microsoft Edge WebView2 Runtime, which is part of Windows 10/11. The installer adds it
if it is missing; the portable version shows a message with the download link.

Vaults (`*.rmvault`) are files you choose; uninstalling RAK never deletes them. Settings of
earlier builds named "RemoteManager" are taken over on first start.

## macOS: first start

The DMG is ad-hoc signed only: **RAK is neither notarized nor signed with an Apple Developer ID.**
Check the download against `SHA256SUMS-macos.txt` first:

```sh
shasum -a 256 RAK_<version>_arm64.dmg
```

Open the DMG in Finder and drag "Remote Army Knife" (Remote Army Knife.app) to Applications. On the
first start macOS refuses to open it. Either right-click Remote Army Knife → Open → Open, or go to
System Settings → Privacy & Security and click "Open Anyway" next to the message about Remote Army
Knife. This is needed once per version.

To update, quit RAK first (⌘Q). While RAK is running from Applications, Finder silently refuses the
drop: the icon springs back and nothing is copied.

macOS also asks once for access to the Documents folder (session recordings go to
`~/Documents/RAK/Logs`) and to network volumes (a team vault under `/Volumes/…`). Allow both if you use
them. With ad-hoc signing macOS does not recognize a new version as the same app, so after an
update it may ask again.

## Verify a download

Releases built by GitHub Actions carry a **build provenance attestation** for every built file (not
for `update-manifest.json` and its signature, which RAK checks itself). It is a statement signed
through Sigstore that the file was built by the workflow `release.yml` of this repository from one
tagged commit. Checking it takes two steps with the [GitHub CLI](https://cli.github.com/) (`gh`).

**1. The file comes from this repository:**

```powershell
gh attestation verify .\RAK_<version>_x64_de-DE.msi --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

```powershell
gh attestation verify .\RAK_<version>_arm64_de-DE.msi --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

```sh
gh attestation verify RAK_<version>_arm64.dmg --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml --source-ref refs/tags/v<version>
```

- `--repo` accepts only attestations of this repository.
- `--signer-workflow` accepts only files built by the workflow `release.yml`, not by any other workflow.
- `--source-ref` accepts only files built from the tag of that version.

**2. The tagged commit is on `main`.** The tag alone does not show that the maintainer set it, and
GitHub builds with the `release.yml` of the tagged commit, whatever is in there. With two more
options the command from step 1 checks the same and shows the commit:

```sh
gh attestation verify <file> --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml --source-ref refs/tags/v<version> --format json --jq ".[].verificationResult.signature.certificate.sourceRepositoryDigest"
```

Then compare that commit with `main`:

```sh
gh api repos/rensda/remote-army-knife/compare/<commit>...refs/heads/main --jq .status
```

`ahead` or `identical` means that `main` contains the commit. Do not install the file if the answer is
anything else (`diverged`, `behind` or an error).

**What a pass of both steps proves:** the file is byte for byte what `release.yml` built from that
tagged commit of this repository, the commit is part of `main`, and nobody changed the file since.
**What it does not prove:** that the code is free of bugs or that the source is harmless. Read the
source or trust the project for that.

Releases built before this flow existed (up to 1.5.1) were built on the maintainer's own PCs and
have no attestation; use the SHA-256 check from [Install](#install) for them. A release built by
the [emergency path](../dev/releasing.md#emergency-local-build) has none either.

The SHA-256 check works as before: `Get-FileHash` (Windows) or `shasum -a 256` (macOS) must give
the line for that file in `SHA256SUMS.txt`, `SHA256SUMS-arm64.txt` or `SHA256SUMS-macos.txt`. Update installation does
not depend on this: RAK installs an update only after checking the Ed25519 signature of the file
list and the size and SHA-256 of the download, see [Updates](updates.md).
