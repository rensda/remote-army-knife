# RAK – Remote Army Knife

A free, open-source connection manager for **SSH, Telnet, serial console, SCP/SFTP, RDP, Hyper-V console and VNC** with tabs,
in the spirit of SecureCRT. All connections, credentials and trusted host keys live in **one
encrypted vault file** protected by a master password, so you can carry it anywhere.

- Windows 10/11 on x64, Windows 11 on ARM64 (native) and macOS on Apple Silicon (MSI installer, portable ZIP or DMG); the architecture is ready for Linux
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
  - With a domain user and a host name, RDP signs in with Kerberos and falls back to NTLM when the domain controller is unreachable. A rejected login is shown as such, without a second try.
  - Per-PC setting "Kerberos-Server" (`host` or `host:port`); empty means DNS SRV lookup.
- **Hyper-V console:** the basic console of a VM, over RDP to the host on port 2179. The session holds the VM GUID (`Get-VM | Select-Object Name, Id` on the host, with a copy button in the editor). The certificate is confirmed once per host. Uses Kerberos or NTLM like RDP. The enhanced session is not supported.
- **Serial console:** a serial port (switches, routers, USB adapters) in the terminal, with line settings such as "9600 8N1", Break (300 ms) and send password in the tab menu. The port is stored per PC, never in the vault, and chosen from a port picker (`/dev/cu.*` on macOS, `COM` on Windows).
- **VNC**: RFB 3.3–3.8 with ZRLE, an optional SSH tunnel through a stored SSH session, and view-only mode.
  - Apple Screen Sharing (security type 30) with user and password; macOS machines that offer only type 2 use that. The password is protected against eavesdroppers, the picture is not encrypted, so use the SSH tunnel on untrusted networks.
- **Vault**
  - Encryption: Argon2id with XChaCha20-Poly1305.
  - Writes are atomic and keep a `.bak` copy.
  - Locks automatically when idle, on Win+L / screen lock (⌃⌘Q) on macOS, and on sleep.
  - "Copy password" clears the clipboard after 30 s and stays out of clipboard history.
- **Team vault:** several people work in the same vault on a network share at the same time. Changes are merged per record and appear on the other PCs within 3 seconds, and conflicts ask whose version to keep. Rollback protection refuses an older copy put back on the share. See [Team vault on a network drive](#team-vault-on-a-network-drive).
- **Change log:** who changed what and when, inside the encrypted vault, protected by a hash chain that warns when entries this PC has seen are rewritten or deleted. Filters, a history per session, and CSV/JSON export. Secrets appear only as "changed". See [Change log (audit)](#change-log-audit).
- **Session tree:** folders with 10 icons and 8 colours shared with the team, a personal "Favoriten" folder at the top, collapsed folders remembered, and a sidebar you hide with one button or Ctrl+Shift+B (⌘⇧B).
- **XML import and export:** edit larger network structures in a plain text editor and import them in one go, with a preview, line-numbered errors and an optional sync that also deletes. The file never holds passwords or keys. See [Import and export (XML)](#import-and-export-xml).
- **Signed updates:** RAK checks GitHub for new versions and installs them only after verifying an Ed25519-signed file list, also from the unlock screen. See [Updates](#updates).
- **Central credentials:** a user name and password entered once and chosen in many sessions; a change applies to all of them. Sessions storing identical credentials can be merged into one entry.
- **Ping:** right-click a session and choose "Ping" to watch in a tab of its own whether its host answers, once a second, by ICMP or, when ICMP is blocked, by TCP to the session's port. Shows a live chart, min/avg/max and lost pings; no admin rights needed. Not for serial sessions or VNC through an SSH tunnel.
- **Tab menu:** right-click a tab to end the session, reconnect, send Ctrl+Alt+Del, duplicate, edit, or close other tabs.
- **Session recording (SSH, Telnet, serial):** readable text files named after host and time, stored passwords masked.
- **Windows 11 and Mac look:** RAK follows the system: Windows 11 surfaces and switches on Windows, and on macOS the real menu bar, a title bar with a toolbar and Mac shortcuts. Settings has an Appearance choice (System, Light or Dark) that is saved on this PC.
- **Zoom:** Ctrl+mouse wheel or Ctrl +/−/0 in terminal tabs (⌘ on macOS).
- **macOS:** Mac shortcuts with ⌘ (⌘L lock, ⌘T search, ⌘W close tab, ⌃Tab switch tab; in the terminal ⌘C/⌘V/⌘F, while Ctrl+C still goes to the server), Mac-style ⌘ in RDP/VNC (⌘C/V/X/A/Z/F act as Ctrl+…, ⌘ alone opens the Start menu), and a native app menu.

## Install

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
| `SHA256SUMS.txt` | Checksums of the Windows x64 files. |
| `SHA256SUMS-arm64.txt` | Checksums of the Windows ARM64 files. |
| `SHA256SUMS-macos.txt` | Checksums of the macOS files. |
| `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | Software bill of materials (CycloneDX). |
| `sbom-rust-arm64.cdx.json` | Software bill of materials of the Windows ARM64 build. |
| `sbom-rust-macos.cdx.json` | Software bill of materials of the macOS build. |
| `update-manifest.json`, `update-manifest.json.sig` | Signed list of all files that RAK checks before it installs an update (see [Updates](#updates)). |

Which one is yours: a Windows PC with an x64 CPU takes the `x64` files, a Windows 11 PC with an ARM64
CPU takes the `arm64` files, and a Mac with Apple Silicon takes the DMG.

**RAK is not code-signed.** Windows SmartScreen will warn about an unknown publisher on the first
start ("More info" → "Run anyway"). Check the download against `SHA256SUMS.txt` first:

```powershell
Get-FileHash .\RAK_1.8.1_x64_de-DE.msi -Algorithm SHA256
```

The hash must equal the line for that file in `SHA256SUMS.txt` (`SHA256SUMS-arm64.txt` for the
ARM64 files).

RAK needs the Microsoft Edge WebView2 Runtime, which is part of Windows 10/11. The installer adds it
if it is missing; the portable version shows a message with the download link.

Vaults (`*.rmvault`) are files you choose; uninstalling RAK never deletes them. Settings of
earlier builds named "RemoteManager" are taken over on first start.

### macOS: first start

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

Releases built by GitHub Actions carry a **build provenance attestation** for every file. It is a
statement signed through Sigstore that the file was built by the workflow `release.yml` of this
repository from one tagged commit. With the [GitHub CLI](https://cli.github.com/) (`gh`):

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

The output names the tagged commit the file was built from.

**What a pass proves:** the file is byte for byte what `release.yml` built from that tagged commit
of this repository, and nobody changed it since. **What it does not prove:** that the code is free
of bugs or that the source is harmless. Read the source or trust the project for that.

Releases built before this flow existed (up to 1.5.1) were built on the maintainer's own PCs and
have no attestation; use the SHA-256 check from [Install](#install) for them. A release built by
the [emergency path](#emergency-local-build) has none either.

The SHA-256 check works as before: `Get-FileHash` (Windows) or `shasum -a 256` (macOS) must give
the line for that file in `SHA256SUMS.txt`, `SHA256SUMS-arm64.txt` or `SHA256SUMS-macos.txt`. Update installation does
not depend on this: RAK installs an update only after checking the Ed25519 signature of the file
list and the size and SHA-256 of the download, see [Updates](#updates).

## Updates

From version 1.4 RAK can update itself.

- **Check on start:** about 10 seconds after the start RAK asks GitHub in the background for the
  latest release, at most once every 12 hours. If there is a newer version, the status bar shows
  "Version … available" with "View". Nothing pops up, and errors stay silent. You can also check by
  hand: Help → "Check for updates…".
- **Before unlocking (1.5.1):** the unlock screen has "Check for updates…" next to "Open other
  vault…", shows "Version … available" when the start check found one, and offers "Update now…"
  right below the message "This vault was created by a newer version…". So a vault that a colleague
  already saved with a newer RAK never locks you out of the update.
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
- **Your CPU:** the signed list names each file with its platform (Windows x64, Windows ARM64,
  macOS arm64), and RAK picks the file for the native CPU of the PC, not for the CPU it is running
  as. An x64 RAK 1.7 or newer on a Windows 11 ARM64 PC therefore switches to the native ARM64
  version with its next update (the install question says so), and the ARM64 installer replaces
  the x64 one: exactly one RAK stays installed. Copies on 1.4 to 1.6 keep working; they only ever
  see the x64 Windows files, so on an ARM64 PC they first update to x64 1.7 and switch to ARM64
  with the following update. Or install the ARM64 MSI by hand.
- **Install:** "Install now" asks once more in a window of RAK itself. On Windows RAK then downloads
  the MSI in your UI language, starts the installer (Windows asks for administrator rights as
  usual), locks the vault, closes all connections and quits. Unsaved changes end up in the recovery
  copy, as with every lock. On macOS RAK opens the downloaded DMG in Finder and quits; drag Remote
  Army Knife to Applications as usual.
- **Portable version:** RAK only shows the new version and opens the download page; it never
  replaces the files next to `RAK.exe`. The update dialog shows the name and the signed SHA-256 of
  the ZIP that matches your CPU. After the download, compare it with
  `Get-FileHash .\<name>.zip -Algorithm SHA256`.
- **Macs on 1.6:** RAK 1.6 on a Mac shows only a link to this release. Download
  `RAK_<v>_arm64.dmg` by hand once; from then on RAK updates itself as described above. Intel
  Macs stay on 1.6.1.
- **Coming from 1.3:** RAK 1.3 and older have no updater. Install 1.4 once by hand; from then on
  RAK offers the next versions itself.
- **Limits:**
  - Portable users follow the release page and download a zip that RAK does not verify itself.
    The update dialog shows its signed SHA-256 for a manual comparison.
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
- Favorites, saved font sizes, the Telnet warning confirmation, collapsed folders and the sidebar state are personal: they stay in your local settings.
- On the first save with RAK 1.2, RAK asks once to convert the vault for team use. Everyone in the team needs RAK 1.2 once the vault is converted; RAK 1.1 and older refuse to open it.
- Next to the vault RAK keeps the `.bak` copy, a `.lock` file and, briefly while saving, a `.writing` file. None of them contains secrets.
- The `.lock` file names the PC or Mac that has the vault open and the time; RAK renews it every 5 minutes while the vault stays unlocked. On unlocking, a lock renewed in the last 15 minutes shows "This vault is also open on …". An older one was left behind (a PC switched off, a crash, or a cloud sync that never removed it) and shows only "Last opened on … at …". A lock written by RAK 1.7 or older has no time and still shows the warning, with the time the file was written.
- **Share permissions:** give write access on the share to your team only, never to "Everyone" ("Jeder"). Anyone who can write there can block saving by holding the write lock, and can put an older copy of the vault in place.
- **Rollback protection (RAK 1.3):** each PC remembers the newest state of the vault it has seen. If the file on the share is older (an old copy put back, a restored snapshot), RAK does not take it over and does not merge with it. You can write your own state back ("Meinen Stand zurückschreiben"), or restore a backup on purpose (File → "Aus Sicherung wiederherstellen…"). A file that uses an earlier master password is not opened at all. The only way past that is deliberate: "Gemerkten Stand dieser Datei vergessen" (forget the remembered state of this file), which RAK confirms in a window of its own. Use it only if the file was replaced legitimately. This only takes full effect once everyone in the team runs RAK 1.3; RAK 1.2 does not check.
- **Confirmations from RAK itself:** these steps ask in a window of RAK's core, not in the page: forgetting a remembered state, opening an older file, restoring a backup, trusting a changed SSH host key, sending a stored password to a target a colleague (or an import) created or changed, an import that deletes sessions or removes stored passwords or keys, lowering the change-log retention, "Hinweis gesehen" in the change log, and installing an update. A compromised page cannot do these alone. It can still do what the page offers anyway: show or copy a stored password, edit a session (a target you change in the editor counts as confirmed, so a page can also confirm a colleague's target by saving twice), write your state back after a rollback, and accept a changed RDP certificate or an unknown host key. Saving a colleague's session in the editor confirms nothing unless you change its target.

## Sidebar

- A button at the left of the tab row hides and shows the session tree. It is always in the same place, whether the sidebar is open or closed. Keyboard: Ctrl+Shift+B (⌘⇧B on macOS). The View menu entry still works.
- While a terminal, RDP or VNC tab has the keyboard focus, the shortcut does not act (same as Ctrl+L, Ctrl+T and Ctrl+W). The button always works.
- RAK remembers whether the sidebar was open and starts the way you left it.

## Favorites

- A "Favoriten" folder at the top of the tree lists the sessions you marked as favourites. It appears only when you have at least one. The real tree below does not change.
- Favourites are personal (your local settings), so the folder is too. Drag a session onto the folder to make it a favourite; remove a favourite via the context menu as before.

## Folder icons

- Each folder can have one of 10 icons (folder, company, site, data centre, cloud, network, customer, lab, security, home) and one of 8 colours (red, orange, yellow, green, teal, blue, purple, gray) or none.
- Right-click a folder and choose "Symbol und Farbe…", or use the same choice in the folder dialog.
- Icons and colours are stored in the vault, so the whole team sees the same. If two people change the same folder differently, the normal conflict dialog appears.

## Change log (audit)

File → "Änderungsprotokoll…" shows who changed what in the vault, and when.

- **What is recorded:** creating, changing, deleting and moving folders, sessions, credentials and known hosts; and vault events (master password changed, restore from backup, "Meinen Stand zurückschreiben", switch to format 4, import, pruning of the log, "Hinweis gesehen"). A change lists the names of the changed fields and, for harmless fields, old → new (for example `host`). Passwords, keys and passphrases only appear as "changed", never with a value, hash or length.
- **Not recorded:** favourites, reading, unlocking, exports. Changes you took over from a colleague are not logged again; each entry comes from the PC that made the change.
- **Dialog:** columns for time, user@PC, action, kind, name and fields; filters for user and period, plus a text filter over names, users, actions and field names; export as CSV or JSON (the export follows the user and period filters, not the text filter).
- **History of one session:** right-click a session → "Verlauf…" shows only that session's entries, also those from before a rename; its export holds only that session.
- **Retention:** by default 730 days and 50,000 entries; older entries are pruned in batches (a tenth of the limit at a time), and each pruning is logged. The log never shrinks below 1,000 entries, and age counts from the team's newest entry, so one PC with a wrong clock cannot erase the history. "Aufbewahrung…" in the dialog changes this; the minimum is 90 days and 1,000 entries. Lowering a limit asks in a window of RAK itself and is logged.
- **Integrity check:** the entries form a hash chain inside the encrypted vault. Each PC remembers the newest entry it has seen. If an entry this PC already saw is rewritten or deleted, the dialog and the status bar show a warning. The remembered mark does not move until you press "Hinweis gesehen" (confirmed in a window of RAK itself), which writes a "check acknowledged" entry. Each PC acknowledges for itself.
- **Honest limits:**
  - `user@PC` is self-reported by each RAK. It is not an identity check.
  - Anyone with the master password can forge new entries, or fake a plausible pruning (at least 1,000 entries remaining). What the check detects is deleting or rewriting entries that this PC has already seen.
  - It is a tool for traceability in a team that trusts each other, not proof in a dispute.

## Import and export (XML)

File → "Sitzungsliste exportieren…" writes the session tree as a readable XML file; "Sitzungsliste importieren…" reads one back. A folder's context menu has "Diesen Ordner exportieren…" and "In diesen Ordner importieren…" for one subtree. This lets you build large structures in a text editor such as Notepad and bring them in at once.

- **Never in the file:** passwords, keys, passphrases, the contents of credentials (only the credential's name), known hosts, fingerprints, favourites, personal settings. The export is still a map of your network (host names, addresses, user names), so RAK shows a hint. Keep the file safe.
- **Preview first:** before anything changes, RAK shows how many sessions are new, changed, to be deleted and unchanged, plus errors with their line numbers. With errors, nothing is imported (all or nothing).
- **Two modes:** "merge" (the default) adds and changes; what is missing from the file stays. "Sync" also deletes sessions and empty folders in the imported scope that are missing from the file (for a folder import, only inside that folder). Deleting asks again in a window of RAK itself, with the count and the first names. The same window appears when an import would remove stored passwords or keys.
- **An import never confirms a target.** If it changes host, port, protocol or user of a session with a stored secret (or its credential), or adds a session with `credential`, RAK asks at the next connect, as it does for a colleague's change. This stops a crafted file from redirecting a stored admin password.
- If a change is still waiting to be saved, the import is refused (`import.unsaved`). Save first.

### Format reference

```xml
<?xml version="1.0" encoding="UTF-8"?>
<rak-sessions version="1">
  <folder id="..." name="Customer A" icon="company" color="blue">
    <folder name="Site Vienna" icon="site">
      <session name="core-sw01" protocol="ssh" host="10.1.0.1" port="22" user="admin" credential="Network-Admin"/>
      <session name="fw01" protocol="ssh" host="10.1.0.254" user="admin" auth="password"/>
      <session name="dc01" protocol="rdp" host="dc01.customer-a.local"/>
    </folder>
  </folder>
  <!-- comments are allowed -->
  <session name="Test lab" protocol="vnc" host="192.0.2.10" notes="view only"/>
</rak-sessions>
```

| Element | Attribute | Meaning |
|---------|-----------|---------|
| `rak-sessions` | `version` | Root element, must be `1`. |
| `folder` | `id` | Optional, written by the export. Matches exactly this folder, even if renamed or moved. |
| | `name` | Required. |
| | `icon`, `color` | Optional keys from the lists above. Missing = default. |
| `session` | `id` | Optional, written by the export. |
| | `name`, `protocol`, `host` | Required. `protocol` is `ssh`, `telnet`, `sftp`, `rdp` or `vnc`. |
| | `port` | 1 to 65535. Missing = the protocol's default. |
| | `user` | Optional. |
| | `credential` | Name of a central credential in the vault. It must exist exactly once. |
| | `auth` | `none`, `agent`, `password` or `key`. Not together with `credential`. |
| | `notes` | Optional. |

- **Matching:** with `id`, exactly that record. Without it, folder path plus name: if exactly one session of that name is there, it is meant, otherwise a new one is created. An `id` the vault does not know counts as no `id`.
- **Login:** neither `credential` nor `auth` leaves the login of an existing session unchanged (a new session gets `none`). `auth="password"` or `"key"` only keeps a secret that already exists in that session. A file cannot set one, so otherwise it is an error ("enter it in RAK"). `auth="agent"` or `"none"` set that kind; if that removes a stored password or key, the preview says so.
- **Session options** (font size, RDP resolution, tunnels and so on) are not in the file. Existing sessions keep them; new sessions get the defaults.
- **Strict reading:** UTF-8 with or without BOM; no `<!DOCTYPE`, only the five predefined entities; at most 10 MiB, 20,000 sessions, 5,000 folders and depth 32. Unknown elements and attributes are errors with a line number, so a typo like `prot="ssh"` does not pass silently. Comments (`<!-- -->`) are allowed.

## Upgrading the team to 1.5

RAK 1.5 writes vault format 4, which holds folder icons and colours and the change log. Every save in 1.5 writes format 4, for team and personal vaults alike.

- **Update everyone in the team to 1.5 first** („Alle im Team zuerst auf 1.5 aktualisieren“). RAK 1.4 and older cannot open a format-4 vault. They show "This vault was created by a newer version of Remote Army Knife. Please update." (in German: „Dieser Tresor wurde mit einer neueren Version von Remote Army Knife erstellt. Bitte aktualisieren.“).
- A team vault still below format 4 asks once before the first 1.5 save. The same question comes before writing your state back, restoring a backup or changing the master password, and the confirmation for opening an older file mentions it. If you decline, nothing is written and the change waits (shown as unsaved in the status bar). RAK 1.5 never writes an older format that would lose icons or log entries.
- RAK 1.5 still opens vaults of format 1 to 3.
- RAK 1.4 can fetch 1.5 itself with Help → "Check for updates…". Earlier versions are installed by hand once.

## Security model in short

- The vault is the only place where secrets are stored, always encrypted. A test checks that no
  password reaches the disk in clear text.
- New or changed SSH host keys and RDP certificates are shown to you before anything is sent.
  A changed SSH key is refused.
- Deleting a known SSH host key and trusting a changed RDP certificate each ask in a native
  dialog that the web page cannot answer on its own.
- RAK runs only once per data folder: a second start brings the open window to the front instead
  of starting another process that could overwrite its settings.
- Links open only through the core, never from the web page itself. A link in terminal output
  with its own target (OSC 8) always asks first and shows the real address; plain links in the
  text open directly.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar.
- Parsers for server data and the XML import are fuzzed (`fuzz/`).
- Dependencies are checked with `cargo audit`, `cargo deny` and `npm audit` on every build, in CI
  on every push and pull request (Windows x64, Windows ARM64 and macOS), and once a week
  even without changes; Dependabot proposes updates, which are merged only by hand.
- Updates are installed only with a valid Ed25519 signature from a key that never leaves the
  maintainer's PC. From the first CI-built release on, every file also carries a build provenance
  attestation, see [Verify a download](#verify-a-download).
- To report a vulnerability, see [SECURITY.md](SECURITY.md).
- Details: [`docs/superpowers/specs/2026-11-28-remote-manager-design.md`](docs/superpowers/specs/2026-11-28-remote-manager-design.md),
  review: [`docs/superpowers/security/2026-11-29-review.md`](docs/superpowers/security/2026-11-29-review.md).

### Known limits

- The web page tells the core whether a link was an OSC 8 link, so a compromised page could
  still open an http(s) address without the question; the protection is aimed at output of a
  malicious server, not at a compromised page.
- The first time a PC sees a vault (a new `vault_id` at a path it does not know), it takes over
  all connection targets as they are, without asking; only later changes to a target ask.
- A new RDP certificate or SSH host key (first contact) is asked about on the page only; a
  native dialog backs only a changed RDP certificate and the deletion of a known key.
- "Open anyway and adopt this state" (an older vault file) keeps that file's older change log,
  so every PC then shows that the change log was altered or shortened.
- Locking while an import, upgrade or restore event is waiting keeps the change but loses the
  summary entry of that event in the change log.
- In the rare case that two PCs reach the same revision with different content after a backup
  was restored, the waiting PC loses its newest entries at its next own save.
- The installed and the portable RAK cannot run at the same time on one PC.

## Architecture

![RAK architecture: React frontend, Tauri IPC, Rust core with protocol modules and services, own crates and external systems](docs/architecture/architecture.png)

Source: [`docs/architecture/architecture.drawio`](docs/architecture/architecture.drawio) (open it in draw.io). After a change, `node scripts/render-architecture.mjs` writes the PNG again.

## Building

Windows requirements: Rust (MSVC toolchain), Node.js ≥ 22, Visual Studio C++ Build Tools, and

```powershell
cargo install --locked tauri-cli --version 2.13.0
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-deny --version 0.22.2
cargo install --locked cargo-cyclonedx --version 0.5.10
```

`rust-toolchain.toml` pins Rust 1.100.1; rustup downloads it on the first cargo call. For the
versions CI uses, see [Releasing (maintainers)](#releasing-maintainers).

Then:

```powershell
npm install
npm run dev       # run the app
npm run check     # all tests, smoke fuzzing, licences, advisories, clippy, type check
npm run release   # emergency only (see below): MSI x5, portable ZIP, SBOMs, SHA256SUMS -> dist-release\<version>\
```

`npm run release` builds Windows x64. The ARM64 version is built with

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/release.ps1 -Arch arm64   # -> dist-release\<version>-arm64\
```

On an x64 PC this is a cross-build. It needs the Visual Studio Build Tools components "MSVC ARM64
build tools" and "C++ Clang Compiler for Windows" (the script finds clang through `vswhere`), and
`rustup target add aarch64-pc-windows-msvc`. On a Windows 11 ARM64 PC it builds natively.

### macOS

Requirements: Xcode Command Line Tools (`xcode-select --install`), Rust with the Apple Silicon
target, Node.js ≥ 22, and the same cargo tools as above:

```sh
rustup target add aarch64-apple-darwin
cargo install --locked tauri-cli --version 2.13.0
cargo install --locked cargo-audit --version 0.23.0
cargo install --locked cargo-deny --version 0.22.2
cargo install --locked cargo-cyclonedx --version 0.5.10
npm install
npm run dev           # run the app
npm run check         # all tests, licences, advisories, clippy, type check
npm run release:mac   # emergency only: arm64 DMG, SBOM, SHA256SUMS-macos.txt -> dist-release/<version>-macos/
```

`npm run release:mac` builds `RAK_<version>_arm64.dmg` for Apple Silicon only and prints the line
`DMG SHA-256: <hash>  RAK_<version>_arm64.dmg`.

### Releasing (maintainers)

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
- `.github/dependabot.yml` proposes weekly updates for cargo, npm and GitHub Actions. `sspi`,
  `picky` and `winscard` are ignored because they are patched copies in `third_party/patched/`.
- `scripts/check-workflows.mjs` (part of `npm run test:scripts`) keeps the workflows pinned to full
  commit SHAs and least-privilege. Workflow files must be plain ASCII block YAML.

**What CI does not cover on ARM64:** a real RDP, SSH, serial or Hyper-V session and the UI. The unit
tests of `npm run check` do run natively on ARM64 (`check-windows-arm64`).

Steps for a release:

1. Set the version in `src-tauri/tauri.conf.json` and `Cargo.toml`, add the `## <version> – <date>`
   section to `CHANGELOG.md` (it becomes the release notes), and merge to `main`. Wait until the
   `ci.yml` run for that commit is green.
2. Tag exactly that commit and push the tag (`git tag v<v>`, `git push origin v<v>`). The tag
   starts `release.yml`. It refuses to run when
   - the tag differs from the version in `tauri.conf.json` or `Cargo.toml`,
   - the tag commit is not on `main`,
   - there is no green `ci.yml` **push** run on `main` for that commit (so a tag on an
     intermediate commit of a multi-commit push is refused),
   - a release or draft for the tag already exists, or
   - the CHANGELOG section is missing or empty.

   It then builds Windows x64 on `windows-latest`, Windows ARM64 on `windows-11-arm` and macOS,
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

### Emergency: local build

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

Plans and design notes: [`docs/superpowers/`](docs/superpowers/).

## Support and wishes

RAK is free. If it helps you, you can support it voluntarily via [PayPal](https://paypal.me/reneleitner)
(also in RAK under Help → About, with a QR code). You get nothing extra for it; RAK stays the same for everyone.

Missing a feature or found a bug? For security problems, please use [SECURITY.md](SECURITY.md) instead. Otherwise write to [rene@leitner.live](mailto:rene@leitner.live?subject=RAK%20Feature%20Request)
or use "Send a feature request" in Help → About.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
