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
  An RDP certificate that a certificate authority of the system confirms needs no question, also
  after a renewal. Once a PC met one at a host and port, it asks there about another certificate
  that only the vault vouches for.
  Deleting a known host key also makes this PC forget it: the next connection asks as for a new
  host. Another PC that already trusted the key asks only when the host shows a different one.
- Trusting a new SSH host key or RDP/Hyper-V certificate (first contact), trusting a changed RDP
  certificate and deleting a known SSH host key each ask in a native dialog of RAK's core that the
  web page cannot answer on its own. The dialog shows host, port and the whole fingerprint to
  compare. Like RAK's other own confirmations, it is in German and English, and Enter, Space,
  Escape and closing the window never mean yes: click the button, or move to it with Tab (macOS:
  with "Keyboard navigation" turned on in the system settings). On macOS, Escape may do nothing;
  the question then stays open. A yes in the first one and a half seconds does not count, because
  it was probably typed for something else: RAK shows the question again. The same goes for a yes
  within one and a half seconds after another of these questions, a file dialog or a window of RAK
  has closed, or a window of RAK has changed its size: it may have covered this question, and the
  second click of a double click would answer it.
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
- A server cannot keep the window busy with a few bytes (except while you search in its tab, see
  "Known limits"): the terminal repeats, inserts, deletes and scrolls at most as much as fits on the
  screen, keeps at most about 32 characters in one cell (a letter with its marks; real text needs
  far fewer), ignores lists with more colours than the palette has, and takes output in small pieces.
  Hyperlinks of the server (OSC 8) are kept up to about 10 MB per tab, then the oldest no longer
  open. A session recording takes about 10 million characters at once and 64 more for each byte of
  output, more than ordinary output needs. A server that goes beyond that, by having the same rows
  recorded over and over, gets `[lines left out]` in their place. If the disk is slower than an SSH
  or Telnet server, the server waits. A serial line cannot be made to wait, so there the lines wait
  in memory.
- A private key says itself how much memory and time its passphrase takes, and in a team vault a
  colleague can have put it there. RAK uses keys raised by hand as well, but refuses, with a message,
  one that asks for far more: over 2,048 rounds (`ssh-keygen -a`), 10 million PBKDF2 iterations, or
  1 GiB of memory or 8 GiB over all passes together (scrypt, Argon2). It opens at most two keys at a
  time; further tabs wait.
- When an SSH server asks its own questions (keyboard-interactive), RAK answers only the first one
  with the stored password, and only if it is a single question whose answer is hidden. You are asked
  everything else.
- SSH works in one direction only: RAK opens channels on the server (also the tunnel for VNC), never
  the other way round. It does not use remote port, agent or X11 forwarding and refuses a server
  that tries to open a channel.
- The key press that opens a dialog never answers it, also while the key is held down. Warnings
  that can come up while you type have the focus on the safe answer, so an Enter meant for
  something else confirms nothing.
- An upload goes to a new hidden file next to the target (its name ends in `.rmpart`) and gets the real
  name only when it is complete. RAK never writes into a file, or through a link, that somebody else put
  there meanwhile. Over SCP a gap remains on some servers when the file gets its real name, see "Known
  limits".
- An upload that overwrites a file keeps the file's permissions (mode), without setuid, setgid and
  sticky bits. Nobody may do more than before, also not while the upload runs; access control lists
  are an exception, see "Known limits". Owner and group stay the same if the server lets RAK's login
  set them. If the group cannot stay, the new file's group and everybody else may only do what both
  could do before: 0640 becomes 0600. A new file gets the default permissions of the server.
- On macOS and Linux a downloaded file or new folder is at least as private as on the server, already
  while it is downloaded: a file with 0600 there has 0600 here. What only its group may do on the
  server, nobody else may do here, because your group has other members: 0640 becomes 0600. Your umask
  still applies. You can always read and write the file yourself, and a server cannot make it
  executable. A file that a download overwrites does not become more open either. A folder that is
  already there keeps its permissions.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar. RAK warns
  before the first such connection of a session, and again when its host or port has changed, also
  by a colleague. It connects only to the address the warning named. What you confirmed is kept on
  this PC, not taken from the vault file.
- The status bar and the login prompts show the address RAK really connects to, not only the name of
  the session, which a colleague can choose. This includes reconnected and duplicated tabs, windows
  of their own, and the SSH session a VNC session tunnels through.
  In `user@host:port` the host stands behind the last `@`: a user name from the vault can look like
  an address itself. RAK reads the numbers of an IPv4 address as decimal, as you do: `192.168.1.010`
  is `192.168.1.10`.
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
- The search in a terminal takes longer the longer a line without a break is. A server can send one
  that holds up the window for seconds with each key you type in the search field.
- The first time a PC sees a vault (a new `vault_id` at a path it does not know), it takes over
  all connection targets as they are, without asking; only later changes to a target ask. It also
  takes over the confirmed Telnet and VNC warnings such a file may hold from before team use. The
  same goes for host keys and certificates: the first one a PC meets at a host and port is the one
  it remembers.
- A change of the host, port or user of a session without a stored password or key is followed
  without a question, because RAK has nothing to protect there: what you type at the login goes to
  the new target. A new host key at that target is still shown to you, unless the vault already
  holds it. Look at the address in the login prompt before you type a password.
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
- Over SCP, the server's `mv` command renames files and folders and gives a finished upload its real
  name. If that `mv` does not know the option `-T`, somebody else who may write in the same folder can
  put a folder, or a link to one, at the new name at the right moment. The file then lands in there, and
  RAK reports success. An upload has its hidden name there and overwrites nothing; what you rename keeps
  its old name and replaces a file of that name. On Linux `mv` usually knows `-T`, but not in older
  versions of BusyBox, as on some routers and NAS devices.
- An upload that overwrites a file loses its access control list (ACL), because RAK sees and sets only
  the mode. With an ACL the group's permissions in the mode are the most that the ACL allows anybody.
  Afterwards the file's whole group has them, and accounts named in an ACL that the folder passes on to
  new files can get them too. That may be more than before: check the permissions after you overwrite a
  file where ACLs are used. Over SCP, if the server's `ls` shows the ACL with a `+`, RAK gives the group
  only what everybody may do.
- Servers that do not let RAK set a mode, such as the OpenSSH server built into Windows, give an
  overwritten file what new files get in that folder. Over SCP, RAK cannot give the file back to its
  owner or group: there it keeps the group's permissions only if new files in that folder surely get
  the same group, and the server's umask applies. A service that owns the file, or reads it through
  its group (0640), can then lose access to it, for example when you overwrite the file as root. Over
  SFTP this can happen too, if your login may not set the owner or group. Check the permissions after
  such an upload.
- On macOS and Linux, a network share or a FAT/exFAT drive may ignore the permissions of a download, and
  an ACL that the folder passes on to new files can allow more. A file that is overwritten here loses
  its ACL as well, on Linux with the same consequences as on the server. On Windows a downloaded file
  gets the permissions of its folder.
- A server can send more of a file than the size it shows. Files grow, and some sizes are only
  estimates, so RAK, like other programs, saves what comes until the server says that the file ends.
  An endless file would therefore fill the disk; RAK deletes the unfinished file when the disk is
  full. A download that shows far more than 100 %, or goes on and on at 0 % because the server gave
  no size, is a sign of this; cancel it then. Over SCP the server has to name the size right before
  each file, and RAK takes no more than that.
