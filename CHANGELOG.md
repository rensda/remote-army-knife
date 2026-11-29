# Changelog

## 1.1.0 – 2026-11-29

### Credentials

- **Tools → Credentials…**: enter a user name and password once and choose the entry in any number of sessions.
  - Changing the entry changes it for all of them; before a password change RAK lists exactly which sessions are affected.
  - The password exists once in the vault; sessions only refer to it.
- **Identical credentials:** "Find identical credentials" merges sessions that store the same user name and password into one entry. Saving an entry that equals an existing one points to it.
- **Login prompt:** a password saved after a failed login updates the entry, and the prompt says how many sessions use it.
- **Format version:** vaults that use entries are written as format version 2, so RAK 1.0 refuses them with a clear message instead of dropping the entries. Vaults without entries stay readable by 1.0.

### Tabs and windows

- **Right-click menu on tabs:**
  - End session
  - Reconnect
  - Send Ctrl+Alt+Del and Full screen (F11) for RDP and VNC (the toolbar above RDP/VNC is gone)
  - Start/Stop Session Log
  - Save font size
  - Duplicate
  - Edit session
  - Open in new window
  - Close
  - Close other tabs
- **Windows of their own:** "Connect in new window" in the session list, and the session option "Always open in its own window", e.g. to spread sessions over several monitors.
- **Zoom in SSH/Telnet tabs:** Ctrl+mouse wheel or Ctrl +/−, Ctrl+0 to reset.

### Session Log (SSH, Telnet)

- **Turning it on:** per session ("Session Log on every connection" in the editor) or with "Start Session Log" in the tab menu, which asks for the folder.
- **File:**
  - readable text as shown on screen, one file per connection named `<host>_<date>_<time>.txt`;
  - default folder `Documents\RAK\Logs` (portable: `.\logs`).
- **Passwords:** stored passwords are masked in the file.
- **While logging:** a red dot on the tab and a status-bar line.

### About

- **Help → About** has "Support RAK" (PayPal link and a QR code, drawn by RAK itself, nothing is loaded from the internet) and "Send a feature request" (opens a new mail with the RAK version).

### Security

- curve25519-dalek 5.1.0 (RUSTSEC-2026-0620; the affected AVX-512 backend was not used by RAK).

## 1.0.0 – not published (release candidate)

First release, under the new name **RAK – Remote Army Knife** (formerly "RemoteManager").

### Connections

- **SSH terminal**: host-key checking; password, keyboard-interactive, OpenSSH/PuTTY keys and
  agent login; legacy algorithms per session.
- **SFTP and SCP**: file browser with drag & drop upload, download, rename, delete, a progress
  list and conflict handling.
- **Telnet**: always marked as unencrypted, with a warning on the first connect.
- **RDP**:
  - NLA/CredSSP; certificates checked against a system CA, otherwise a pinned fingerprint.
  - Clear text when the certificate is issued for another host name.
  - Dynamic resolution and text clipboard; Ctrl+Alt+End stands for Ctrl+Alt+Del.
- **VNC**: RFB 3.3–3.8, ZRLE, SSH tunnel through a stored SSH session, and view-only mode.
  A keyboard mode for QEMU sends physical keys.

### Vault and security

- One encrypted vault file per user: Argon2id and XChaCha20-Poly1305, atomic writes with `.bak`.
- Locks automatically when idle, on Win+L and on sleep.
- Changes that cannot be saved (conflict, file gone) are kept in an encrypted recovery copy
  when the vault locks.
- "Copy password" clears the clipboard after 30 s and stays out of history. RDP and VNC never
  send such a secret to the server.
- A test checks that no secret reaches the disk.
- Parsers are fuzzed.
- A security review was done before release:
  [`docs/superpowers/security/2026-11-29-review.md`](docs/superpowers/security/2026-11-29-review.md).
- `SSLKEYLOGFILE` is ignored.

### Packaging

- MSI in five languages, a portable ZIP, `SHA256SUMS.txt` and CycloneDX SBOMs.
- Clear message with a download link when the WebView2 Runtime is missing.
- New icon.

### Known limits

- Not code-signed: SmartScreen warns on first start.
- The clipboard carries text only (no files) in RDP and VNC.
- The translations still need review by native speakers.
