# Security model in short

- The vault is the only place where secrets are stored, always encrypted. A test checks that no
  password reaches the disk in clear text.
- New or changed SSH host keys and RDP certificates are shown to you before anything is sent.
  A changed SSH key is refused.
- Known host keys and certificates are shared in the vault, but each PC also remembers the one it
  last trusted at each host and port, whether the session has a stored password or not. If a
  colleague puts another one in the vault, RAK asks before it connects and shows both fingerprints
  and who changed it. This also holds for the SSH session a VNC session tunnels through, but not
  for a quick connect (see "Known limits").
  Deleting a known host key also makes this PC forget it: the next connection asks as for a new
  host. Another PC that already trusted the key asks only when the host shows a different one.
- Trusting a new SSH host key or RDP/Hyper-V certificate (first contact), trusting a changed RDP
  certificate and deleting a known SSH host key each ask in a native dialog of RAK's core that the
  web page cannot answer on its own. The dialog shows host, port and the whole fingerprint to
  compare. Like RAK's other own confirmations, it is in German and English, and Enter, Space,
  Escape and closing the window never mean yes: click the button, or move to it with Tab (macOS:
  with "Keyboard navigation" turned on in the system settings). On macOS, Escape may do nothing;
  the question then stays open. A yes in the first one and a half seconds does not count, because
  it was probably typed for something else: RAK shows the question again.
- Serial ports on macOS and Linux are paths, so a path could also be another terminal of yours.
  RAK opens a port from its own list, the one the port picker shows; any other needs a yes in such
  a native dialog, which shows the path and the device behind it. The yes counts for this port on
  this PC, for a terminal named by its number (`/dev/pts/3`) only for one connect. Files, folders,
  pipes, devices outside `/dev` and names without their full path are refused; links are followed.
  On Windows a port is a device name, never a path.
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
  line and the next one goes on after a line break, it is wrapped and one of its further lines
  starts like the address of another host (`bank.example/login`) or the break is inside the host
  name and the line before it ends like a whole one (`https://bank.com`, then `munity/login`), its
  lines changed on screen less than a second before the click or during it, the server holds the
  screen back, or the server has changed the terminal's colours. Then RAK asks first as well.
- While a dialog is open, a server cannot take the keyboard: its login prompts wait. A terminal
  whose login finishes meanwhile gets the keyboard after the last dialog is closed, an RDP or VNC
  tab only when you click it.
- A server cannot keep the window busy with a few bytes: the terminal repeats, inserts, deletes
  and scrolls at most as much as fits on the screen, ignores lists with more colours than the
  palette has, and takes output in small pieces. Hyperlinks of the server (OSC 8) are kept up to
  about 10 MB per tab, then the oldest no longer open.
- SSH works in one direction only: RAK opens channels on the server (also the tunnel for VNC), never
  the other way round. It does not use remote port, agent or X11 forwarding and refuses a server
  that tries to open a channel.
- The key press that opens a dialog never answers it, also while the key is held down. Warnings
  that can come up while you type have the focus on the safe answer, so an Enter meant for
  something else confirms nothing.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar.
- Parsers for server data and the XML import are fuzzed (`fuzz/`).
- Dependencies are checked with `cargo audit`, `cargo deny` and `npm audit` on every build, in CI
  on every push and pull request (Windows x64, Windows ARM64, macOS and Linux), and once a day
  even without changes; the daily check also covers the npm build tools. Dependabot proposes
  updates; its pull requests are merged only by hand.
- Updates are installed only with a valid Ed25519 signature. GitHub Actions makes it with a key in a
  protected GitHub environment, which only the signing job can read, and only after the maintainer
  has approved that release. Someone who takes over the maintainer's GitHub account, or steals an
  access token with the maintainer's rights, could approve one and so ship an update that RAK
  installs; a stolen token without those rights cannot approve one. The reserve key, for replacing the
  release key, is not on GitHub. See [Updates](updates.md).
- From the first CI-built release on, every built file also carries a build provenance attestation,
  see [Verify a download](install.md#verify-a-download).
- To report a vulnerability, see [SECURITY.md](../../SECURITY.md).
- Details: [`docs/superpowers/specs/2026-11-28-remote-manager-design.md`](../superpowers/specs/2026-11-28-remote-manager-design.md),
  review: [`docs/superpowers/security/2026-11-29-review.md`](../superpowers/security/2026-11-29-review.md).

## Known limits

- The web page tells the core whether a link was an OSC 8 link, so a compromised page could
  still open an http(s) address without the question; the protection is aimed at output of a
  malicious server, not at a compromised page.
- A server can replace a link in the terminal earlier than a second before your click; RAK then
  opens the new one without a question, as it stands there for you to read. In a wrapped link, a
  further line does not count as a host if it starts with something like a file name without a
  path or port after it (`README.md`, `install.sh`), or with a name in the middle of a query
  (`bank.example&x=1`).
- The first time a PC sees a vault (a new `vault_id` at a path it does not know), it takes over
  all connection targets as they are, without asking; only later changes to a target ask. The same
  goes for host keys and certificates: the first one a PC meets at a host and port is the one it
  remembers.
- A change of the host, port or user of a session without a stored password or key is followed
  without a question, because RAK has nothing to protect there: what you type at the login goes to
  the new target. A new host key at that target is still shown to you, unless the vault already
  holds it.
- A quick connect compares the host key or certificate with the vault's list alone: one that a
  colleague replaced there is accepted without a question. Save the server as a session if that
  matters.
- "Open anyway and adopt this state" (an older vault file) keeps that file's older change log,
  so every PC then shows that the change log was altered or shortened.
- Locking while an import, upgrade or restore event is waiting keeps the change but loses the
  summary entry of that event in the change log.
- In the rare case that two PCs reach the same revision with different content after a backup
  was restored, the waiting PC loses its newest entries at its next own save.
- The installed and the portable RAK cannot run at the same time on one PC.
- A session's own recording folder is stored in the vault, so in a team vault a colleague can
  set it. Network paths (`\\server\share`) are refused, and RAK records to any other folder only
  after you allowed it on this PC: by setting it in the session editor here, or in a question that
  RAK asks once for each session and folder (also for one that was there when this PC first saw the
  vault). Until then, and after a "no", recordings go to the default folder of this PC. The question
  shows the folder but not who can read it: a drive letter that points to a network share on your PC
  (for example `Z:\Team\logs`) is accepted, and whoever can read that share can then read your
  recordings of that session. The same goes on Windows for a local folder that other accounts of the
  PC can read (for example `C:\Users\Public`). On macOS and Linux a new recording gets permissions
  for your account only (0600); a network share or a FAT/exFAT drive may ignore them.
- Deleting a folder over SFTP takes many steps. RAK checks before each one that the folder is still
  in its place and stops if not, but SFTP cannot do both in one step. Some servers do not follow
  links in their answer, among them the OpenSSH server built into Windows: there the check has no
  effect. That server also shows a junction (`mklink /J`) as an ordinary folder, so deleting a
  folder that contains one deletes what is in the junction's target too. Take care when you delete
  a folder on a server that others may change meanwhile, above all when you are signed in as root
  or as an administrator.
- A server can send more of a file than the size it shows. Files grow, and some sizes are only
  estimates, so RAK, like other programs, saves what comes until the server says that the file ends.
  An endless file would therefore fill the disk; RAK deletes the unfinished file when the disk is
  full. A download that shows far more than 100 %, or goes on and on at 0 % because the server gave
  no size, is a sign of this; cancel it then. Over SCP the server has to name the size right before
  each file, and RAK takes no more than that.
