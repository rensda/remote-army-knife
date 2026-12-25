# Features

- **SSH terminal**
  - Checks host keys.
  - Logs in with a password, keyboard-interactive, OpenSSH or PuTTY keys, or the SSH agent. If a server that offers only keyboard-interactive login asks for more than the stored password, for example a one-time code, RAK asks you.
  - Offers legacy algorithms only when you enable them per session. One exception: an RSA key signs with SHA-1 if the server names nothing better, see [Security model](security-model.md).
- **SFTP file transfer**, with SCP as a fallback. A folder listing shows at most 100,000 entries, and one download takes at most 1,000,000 files and folders.
  - Browse, upload by drag & drop from Explorer/Finder, download, rename and delete.
  - Shows progress and asks what to do on conflicts.
- **Telnet**: always marked as unencrypted. A stored password is sent only when you ask for it.
- **RDP** (IronRDP)
  - Login with NLA/CredSSP. Servers with a CredSSP version from before March 2018 (CVE-2018-0886) are refused; they need their Windows updates. This also applies to the Hyper-V console.
  - Certificates are checked against a system CA, otherwise a pinned fingerprint.
  - Resolution follows the window; text clipboard; Ctrl+Alt+End for Ctrl+Alt+Del.
  - With a domain user and a host name, RDP signs in with Kerberos and falls back to NTLM when the domain controller is unreachable. A rejected login is shown as such, without a second try.
  - Per-PC setting "Kerberos server" (`host` or `host:port`); empty means DNS SRV lookup.
- **Hyper-V console:** the basic console of a VM, over RDP to the host on port 2179. The session holds the VM GUID (`Get-VM | Select-Object Name, Id` on the host, with a copy button in the editor); an imported one may hold the name of the VM instead. The certificate is confirmed once per host. Uses Kerberos or NTLM like RDP. The enhanced session is not supported; RAK does not connect to a VM with an option for it (`;EnhancedMode=1`).
- **Serial console:** a serial port (switches, routers, USB adapters) in the terminal, with line settings such as "9600 8N1", Break (300 ms) and send password in the tab menu. The port is stored per PC, never in the vault, and chosen from a port picker (`/dev/cu.*` on macOS, `COM` on Windows). On macOS and Linux RAK asks once before it uses a port that is not in the picker, such as a name under `/dev/serial/by-id`, and at every connect for a terminal named by its number (`/dev/pts/3`).
- **VNC**: RFB 3.3–3.8 with ZRLE, an optional SSH tunnel through a stored SSH session, and view-only mode.
  - Apple Screen Sharing (security type 30) with user and password; macOS machines that offer only type 2 use that. The password is protected against eavesdroppers, the picture is not encrypted, so use the SSH tunnel on untrusted networks.
- **Vault**
  - Encryption: Argon2id with XChaCha20-Poly1305.
  - Writes are atomic and keep a `.bak` copy.
  - Locks automatically when idle, on Win+L / screen lock (⌃⌘Q) on macOS, and on sleep.
  - Optional unlock with Windows Hello or Touch ID, see [Platforms](platforms.md).
  - "Copy password" clears the clipboard after 30 s and stays out of clipboard history.
- **Team vault:** several people work in the same vault on a network share at the same time. Changes are merged per record and appear on the other PCs within 3 seconds, and conflicts ask whose version to keep. Rollback protection refuses an older copy put back on the share. See [Team vault on a network drive](team-vault.md).
- **Change log:** who changed what and when, inside the encrypted vault, protected by a hash chain that warns when entries this PC has seen are rewritten or deleted. Filters, a history per session, and CSV/JSON export. Secrets appear only as "changed". See [Change log (audit)](audit-log.md).
- **Session tree:** folders with 10 icons and 8 colours shared with the team, a personal "Favorites" folder at the top, collapsed folders remembered, and a sidebar you hide with one button or Ctrl+Shift+B (⌘⇧B).
- **XML import and export:** edit larger network structures in a plain text editor and import them in one go, with a preview, line-numbered errors and an optional sync that also deletes. The file never holds passwords or keys. See [Import and export (XML)](import-export.md).
- **Signed updates:** RAK checks GitHub for new versions and installs them only after verifying an Ed25519-signed file list, also from the unlock screen. See [Updates](updates.md).
- **Central credentials:** a user name and password entered once and chosen in many sessions; a change applies to all of them. Sessions storing identical credentials can be merged into one entry.
- **Ping:** right-click a session and choose "Ping" to watch in a tab of its own whether its host answers, once a second, by ICMP or, when ICMP is blocked, by TCP to the session's port. Shows a live chart, min/avg/max and lost pings; no admin rights needed. Not for serial sessions or VNC through an SSH tunnel.
- **Tab menu:** right-click a tab to end the session, reconnect, send Ctrl+Alt+Del, duplicate, edit, or close other tabs.
- **Session recording (SSH, Telnet, serial):** readable text files named after host and time, stored passwords masked. On macOS and Linux only you can read a new recording. A session's own recording folder must be a full path on this PC (on Windows with a drive letter, also that of a mapped drive); network paths (`\\server\share`) are refused. If somebody else set the folder in the shared vault, RAK asks once before it records there and uses the default folder until you agree.
- **Windows 11 and Mac look:** RAK follows the system: Windows 11 surfaces and switches on Windows, and on macOS the real menu bar, a title bar with a toolbar and Mac shortcuts. Settings has an Appearance choice (System, Light or Dark) that is saved on this PC.
- **Zoom:** Ctrl+mouse wheel or Ctrl +/−/0 in terminal tabs (⌘ on macOS).
- **macOS:** Mac shortcuts with ⌘ (⌘L lock, ⌘T search, ⌘W close tab, ⌃Tab switch tab; in the terminal ⌘C/⌘V/⌘F, while Ctrl+C still goes to the server), Mac-style ⌘ in RDP/VNC (⌘C/V/X/A/Z/F act as Ctrl+…, ⌘ alone opens the Start menu), and a native app menu.

## Sidebar

- A button at the left of the tab row hides and shows the session tree. It is always in the same place, whether the sidebar is open or closed. Keyboard: Ctrl+Shift+B (⌘⇧B on macOS). The View menu entry still works.
- While a terminal, RDP or VNC tab has the keyboard focus, the shortcut does not act (same as Ctrl+L, Ctrl+T and Ctrl+W). The button always works.
- RAK remembers whether the sidebar was open and starts the way you left it.

## Favorites

- A "Favorites" folder at the top of the tree lists the sessions you marked as favourites. It appears only when you have at least one. The real tree below does not change.
- Favourites are personal (your local settings), so the folder is too. Drag a session onto the folder to make it a favourite; remove a favourite via the context menu as before.

## Folder icons

- Each folder can have one of 10 icons (folder, company, site, data centre, cloud, network, customer, lab, security, home) and one of 8 colours (red, orange, yellow, green, teal, blue, purple, gray) or none.
- Right-click a folder and choose "Icon and colour…", or use the same choice in the folder dialog.
- Icons and colours are stored in the vault, so the whole team sees the same. If two people change the same folder differently, the normal conflict dialog appears.
