# Security model in short

- The vault is the only place where secrets are stored, always encrypted. A test checks that no
  password reaches the disk in clear text.
- New or changed SSH host keys and RDP certificates are shown to you before anything is sent.
  A changed SSH key is refused.
- Trusting a new SSH host key or RDP/Hyper-V certificate (first contact), trusting a changed RDP
  certificate and deleting a known SSH host key each ask in a native dialog of RAK's core that the
  web page cannot answer on its own. The dialog shows host, port and the whole fingerprint to
  compare. Like RAK's other own confirmations, it is in German and English, and Enter, Space,
  Escape and closing the window never mean yes: click the button, or move to it with Tab (macOS:
  with "Keyboard navigation" turned on in the system settings). On macOS, Escape may do nothing;
  the question then stays open. A yes in the first one and a half seconds does not count, because
  it was probably typed for something else: RAK shows the question again.
- RAK runs only once per data folder: a second start brings the open window to the front, or says
  that RAK is already running, instead of starting another process that could overwrite its
  settings.
- Links open only through the core, never from the web page itself. A link in terminal output
  with its own target (OSC 8) always asks first and shows the real address; plain links in the
  text open directly, unless the link may not be what you see: part of it is hidden (concealed, in
  about the colour of its background, scrolled out of view, or under the text cursor), it contains
  characters outside ASCII or a second address, a bidi control stands before it on the line, it is
  not drawn in its place in the line, other text of the line covers it or could cover it
  (combining marks right next to it or piled up on a character), it ends a full or almost full
  line and the next one goes on after a line break, the server holds the screen back, or the
  server has changed the terminal's colours. Then RAK asks first as well.
- While a dialog is open, a server cannot take the keyboard: its login prompts wait. A terminal
  whose login finishes meanwhile gets the keyboard after the last dialog is closed, an RDP or VNC
  tab only when you click it.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar.
- Parsers for server data and the XML import are fuzzed (`fuzz/`).
- Dependencies are checked with `cargo audit`, `cargo deny` and `npm audit` on every build, in CI
  on every push and pull request (Windows x64, Windows ARM64 and macOS), and once a week
  even without changes; the weekly check also covers the npm build tools. Dependabot proposes
  updates, which are merged only by hand.
- Updates are installed only with a valid Ed25519 signature from a key that never leaves the
  maintainer's PC. From the first CI-built release on, every file also carries a build provenance
  attestation, see [Verify a download](install.md#verify-a-download).
- To report a vulnerability, see [SECURITY.md](../../SECURITY.md).
- Details: [`docs/superpowers/specs/2026-11-28-remote-manager-design.md`](../superpowers/specs/2026-11-28-remote-manager-design.md),
  review: [`docs/superpowers/security/2026-11-29-review.md`](../superpowers/security/2026-11-29-review.md).

## Known limits

- The web page tells the core whether a link was an OSC 8 link, so a compromised page could
  still open an http(s) address without the question; the protection is aimed at output of a
  malicious server, not at a compromised page.
- The first time a PC sees a vault (a new `vault_id` at a path it does not know), it takes over
  all connection targets as they are, without asking; only later changes to a target ask.
- "Open anyway and adopt this state" (an older vault file) keeps that file's older change log,
  so every PC then shows that the change log was altered or shortened.
- Locking while an import, upgrade or restore event is waiting keeps the change but loses the
  summary entry of that event in the change log.
- In the rare case that two PCs reach the same revision with different content after a backup
  was restored, the waiting PC loses its newest entries at its next own save.
- The installed and the portable RAK cannot run at the same time on one PC.
- A session's own recording folder is stored in the vault, so in a team vault a colleague can
  set it. Network paths (`\\server\share`) are refused, but a drive letter that points to a
  network share on your PC (for example `Z:\Team\logs`) is accepted: your recordings of that
  session then land where whoever can read that share can read them. The same goes on Windows for
  a local folder that other accounts of the PC can read (for example `C:\Users\Public`). On
  macOS and Linux a new recording gets permissions for your account only (0600); a network share or
  a FAT/exFAT drive may ignore them.
- Deleting a folder over SFTP takes many steps. RAK checks before each one that the folder is still
  in its place and stops if not, but SFTP cannot do both in one step. Some servers do not follow
  links in their answer, among them the OpenSSH server built into Windows: there the check has no
  effect. That server also shows a junction (`mklink /J`) as an ordinary folder, so deleting a
  folder that contains one deletes what is in the junction's target too. Take care when you delete
  a folder on a server that others may change meanwhile, above all when you are signed in as root
  or as an administrator.
