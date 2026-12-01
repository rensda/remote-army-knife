# RAK – Remote Army Knife

A free, open-source connection manager for **SSH, Telnet, SCP/SFTP, RDP and VNC** with tabs,
in the spirit of SecureCRT. All connections, credentials and trusted host keys live in **one
encrypted vault file** protected by a master password, so you can carry it anywhere.

- Windows (MSI installer or portable ZIP) and macOS (universal DMG, Apple silicon and Intel); the architecture is ready for Linux
- UI languages: English, Deutsch, Français, Español, Italiano
- No telemetry, no account, no cloud (the optional update check only asks GitHub for the latest version)

## Features

- **SSH terminal**
  - Checks host keys.
  - Logs in with a password, keyboard-interactive, OpenSSH or PuTTY keys, or the SSH agent.
  - Offers legacy algorithms only when you enable them per session.
- **SFTP file transfer**, with SCP as a fallback
  - Browse, upload by drag & drop from Explorer/Finder, download, rename and delete.
  - Shows progress and asks what to do on conflicts.
- **Telnet**: always marked as unencrypted. A stored password is sent only when you ask for it.
- **RDP** (IronRDP)
  - Login with NLA/CredSSP.
  - Certificates are checked against a system CA, otherwise a pinned fingerprint.
  - Resolution follows the window; text clipboard; Ctrl+Alt+End for Ctrl+Alt+Del.
- **VNC**: RFB 3.3–3.8 with ZRLE, an optional SSH tunnel through a stored SSH session, and view-only mode.
- **Vault**
  - Encryption: Argon2id with XChaCha20-Poly1305.
  - Writes are atomic and keep a `.bak` copy.
  - Locks automatically when idle, on Win+L / screen lock (⌃⌘Q) on macOS, and on sleep.
  - "Copy password" clears the clipboard after 30 s and stays out of clipboard history.
- **Central credentials:** a user name and password entered once and chosen in many sessions; a change applies to all of them. Sessions storing identical credentials can be merged into one entry.
- **Tab menu:** right-click a tab to end the session, reconnect, send Ctrl+Alt+Del, duplicate, edit, or close other tabs.
- **Session recording (SSH, Telnet):** readable text files named after host and time, stored passwords masked.
- **Zoom:** Ctrl+mouse wheel or Ctrl +/−/0 in terminal tabs (⌘ on macOS).
- **macOS:** Mac shortcuts with ⌘ (⌘L lock, ⌘T search, ⌘W close tab, ⌃Tab switch tab; in the terminal ⌘C/⌘V/⌘F, while Ctrl+C still goes to the server), Mac-style ⌘ in RDP/VNC (⌘C/V/X/A/Z/F act as Ctrl+…, ⌘ alone opens the Start menu), and a native app menu.

## Install

**Download:** [latest release](https://github.com/rensda/remote-army-knife/releases/latest) (Windows 10/11, x64; macOS 11 or newer, universal).

Every release provides:

| File | What it is |
|------|------------|
| `RAK_<version>_x64_<language>.msi` | Installer (en-US, de-DE, fr-FR, es-ES, it-IT). Settings in `%APPDATA%\RAK`. |
| `RAK_<version>_x64_portable.zip` | Unzip anywhere (also a USB stick). Everything stays in `.\data` next to `RAK.exe`. |
| `RAK_<version>_universal.dmg` | macOS disk image (Apple silicon and Intel). Settings in `~/Library/Application Support/RAK`. |
| `SHA256SUMS.txt` | Checksums of the Windows files. |
| `SHA256SUMS-macos.txt` | Checksums of the macOS files. |
| `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | Software bill of materials (CycloneDX). |
| `sbom-rust-macos.cdx.json` | Software bill of materials of the macOS build. |

**RAK is not code-signed.** Windows SmartScreen will warn about an unknown publisher on the first
start ("More info" → "Run anyway"). Check the download against `SHA256SUMS.txt` first:

```powershell
Get-FileHash .\RAK_1.4.0_x64_de-DE.msi -Algorithm SHA256
```

The hash must equal the line for that file in `SHA256SUMS.txt`.

RAK needs the Microsoft Edge WebView2 Runtime, which is part of Windows 10/11. The installer adds it
if it is missing; the portable version shows a message with the download link.

Vaults (`*.rmvault`) are files you choose; uninstalling RAK never deletes them. Settings of
earlier builds named "RemoteManager" are taken over on first start.

### macOS: first start

The DMG is ad-hoc signed only: **RAK is neither notarized nor signed with an Apple Developer ID.**
Check the download against `SHA256SUMS-macos.txt` first:

```sh
shasum -a 256 RAK_1.4.0_universal.dmg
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

## Updates

From version 1.4 RAK can update itself.

- **Check on start:** about 10 seconds after the start RAK asks GitHub in the background for the
  latest release, at most once every 12 hours. If there is a newer version, the status bar shows
  "Version … available" with "View". Nothing pops up, and errors stay silent. You can also check by
  hand: Help → "Check for updates…".
- **Setting:** "Check for updates on start" in the Settings (on by default). Switch it off and
  RAK only checks when you ask it to.
- **What is sent:** a normal HTTPS request to GitHub (`api.github.com`, and `github.com` and its
  download servers), with the user agent `RAK-Updater/<version>`. No cookie, no login, no user or computer
  name, nothing from your vault or settings. Like any website, GitHub sees your IP address.
- **Verification:** RAK only offers a release whose file list (`update-manifest.json`) is signed with
  the release key, whose public half is built into RAK. The secret key is never on GitHub, so a
  taken-over GitHub account cannot ship an update that RAK installs. The version in the signed list must be newer
  than the running one (no downgrade), and every downloaded file must match its size and SHA-256
  from the list, otherwise it is deleted and nothing is started. A release that cannot be verified
  is reported as "The new version could not be verified." and never installed.
- **Install:** "Install now" asks once more in a window of RAK itself. On Windows RAK then downloads
  the MSI in your UI language, starts the installer (Windows asks for administrator rights as
  usual), locks the vault, closes all connections and quits. Unsaved changes end up in the recovery
  copy, as with every lock. On macOS RAK opens the downloaded DMG in Finder and quits; drag Remote
  Army Knife to Applications as usual.
- **Portable version:** RAK only shows the new version and opens the download page; it never
  replaces the files next to `RAK.exe`.
- **Coming from 1.3:** RAK 1.3 and older have no updater. Install 1.4 once by hand; from then on
  RAK offers the next versions itself.
- **Limits:**
  - Portable users follow the release page and download a zip that RAK does not verify. The
    `SHA256SUMS` they could check against is also hosted on GitHub.
  - A taken-over GitHub account can withhold or delete releases, or mark an older one as latest
    ("freeze"), but it cannot make RAK install anything.
  - Between starting the installer (`msiexec` on Windows, `open` on macOS) and the installer reading
    the file there is a short window in which another program running as the same user could swap
    the file. On macOS there is no file lock and no quarantine flag.
  - Anyone who steals the release key file and its password can sign updates. The reserve key is
    for replacing the release key.

## Team vault on a network drive

Several people can open the same vault from a shared folder (SMB share or mapped drive; on macOS an SMB share mounted under `/Volumes/…`, for example with Finder → Connect to Server) and work at the same time.

- Put the vault file on the share and open it in RAK as usual, each with the master password.
- A change by a colleague appears after at most 3 seconds. Open tabs keep running.
- Saves are merged per session, folder, credential and known host. If you both changed the same record, RAK shows a dialog and you choose whose version to keep.
- Favorites, saved font sizes and the Telnet warning confirmation are personal: they stay in your local settings.
- On the first save with RAK 1.2, RAK asks once to convert the vault for team use. Everyone in the team needs RAK 1.2 once the vault is converted; RAK 1.1 and older refuse to open it.
- Next to the vault RAK keeps the `.bak` copy, a `.lock` file (which PC or Mac has it open) and, briefly while saving, a `.writing` file. None of them contains secrets.
- **Share permissions:** give write access on the share to your team only, never to "Everyone" ("Jeder"). Anyone who can write there can block saving by holding the write lock, and can put an older copy of the vault in place.
- **Rollback protection (RAK 1.3):** each PC remembers the newest state of the vault it has seen. If the file on the share is older (an old copy put back, a restored snapshot), RAK does not take it over and does not merge with it. You can write your own state back ("Meinen Stand zurückschreiben"), or restore a backup on purpose (File → "Aus Sicherung wiederherstellen…"). A file that uses an earlier master password is not opened at all. The only way past that is deliberate: "Gemerkten Stand dieser Datei vergessen" (forget the remembered state of this file), which RAK confirms in a window of its own. Use it only if the file was replaced legitimately. This only takes full effect once everyone in the team runs RAK 1.3; RAK 1.2 does not check.
- **Confirmations from RAK itself:** five steps ask in a window of RAK's core, not in the page: forgetting a remembered state, opening an older file, restoring a backup, trusting a changed SSH host key, and sending a stored password to a target a colleague created or changed. A compromised page cannot do these five alone. It can still do what the page offers anyway: show or copy a stored password, edit a session (a target you change in the editor counts as confirmed, so a page can also confirm a colleague's target by saving twice), write your state back after a rollback, and accept a changed RDP certificate or an unknown host key. Saving a colleague's session in the editor confirms nothing unless you change its target.

## Security model in short

- The vault is the only place where secrets are stored, always encrypted. A test checks that no
  password reaches the disk in clear text.
- New or changed SSH host keys and RDP certificates are shown to you before anything is sent.
  A changed SSH key is refused.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar.
- Parsers for server data are fuzzed (`fuzz/`). Dependencies are checked with `cargo audit`,
  `cargo deny` and `npm audit` on every build.
- Details: [`docs/superpowers/specs/2026-11-28-remote-manager-design.md`](docs/superpowers/specs/2026-11-28-remote-manager-design.md),
  review: [`docs/superpowers/security/2026-11-29-review.md`](docs/superpowers/security/2026-11-29-review.md).

## Building

Windows requirements: Rust (stable, MSVC toolchain), Node.js ≥ 22, Visual Studio C++ Build Tools, and

```powershell
cargo install --locked tauri-cli cargo-deny cargo-audit cargo-cyclonedx
```

Then:

```powershell
npm install
npm run dev       # run the app
npm run check     # all tests, smoke fuzzing, licences, advisories, clippy, type check
npm run release   # MSI x5, portable ZIP, SBOMs, SHA256SUMS -> dist-release\<version>\
```

### macOS

Requirements: Xcode Command Line Tools (`xcode-select --install`), Rust (stable) with both targets,
Node.js ≥ 22, and the same cargo tools as above:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo install --locked tauri-cli cargo-deny cargo-audit cargo-cyclonedx
npm install
npm run dev           # run the app
npm run check         # all tests, licences, advisories, clippy, type check
npm run release:mac   # universal DMG, SBOM, SHA256SUMS-macos.txt -> dist-release/<version>-macos/
```

### Release signing (maintainers)

Every release carries `update-manifest.json` and `update-manifest.json.sig`. Without them RAK does
not offer the release. The signing key stays on the maintainer's Windows PC; it is never in CI or
on GitHub.

1. Build Windows (`npm run release`) and macOS (`npm run release:mac`, on the Mac). The Mac script
   ends with a line `DMG SHA-256: <hash>  RAK_<v>_universal.dmg`; note the hash.
2. Copy the Mac folder `dist-release/<v>-macos/` to the Windows PC, preferably over the local network.
3. Run `npm run release:sign -- <v>` (default key `%USERPROFILE%\.rak-release\update-key.enc`). It
   shows the DMG's SHA-256 and signs only if you answer "ja" because it equals the hash the Mac
   showed. Then it asks for the key password and writes the manifest and its signature to
   `dist-release/<v>/`. `--windows-only` signs without the Mac files (emergency only).
4. Publish the GitHub release with all files, including the manifest and the signature.

The reserve key is a second encrypted key file kept offline from the release PC (in cloud storage),
with its own long password kept on paper. If the release key is lost or stolen, an update signed
with the reserve key (`--key <path>\rak-reserve-key.enc`) brings in a new key pair. Both release scripts refuse to
build with the test feature `update-test`.

Plans and design notes: [`docs/superpowers/`](docs/superpowers/).

## Support and wishes

RAK is free. If it helps you, you can support it voluntarily via [PayPal](https://paypal.me/reneleitner)
(also in RAK under Help → About, with a QR code). You get nothing extra for it; RAK stays the same for everyone.

Missing a feature or found a Bug? Write to [rene@leitner.live](mailto:rene@leitner.live?subject=RAK%20Feature%20Request)
or use "Send a feature request" in Help → About.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
