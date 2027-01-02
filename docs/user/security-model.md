# Security model in short

- The vault is the only place where secrets are stored, always encrypted. A test checks that no
  password reaches the disk in clear text.
- New or changed SSH host keys and RDP certificates are shown to you before anything is sent.
  A changed SSH key is refused. An SSH connection makes new encryption keys from time to time: if
  the server then shows another key than at the start, the session ends without a question.
- Known host keys and certificates are shared in the vault, but each PC also remembers the one it
  last trusted at each host and port, whether the session has a stored password or not. If you accept
  a new one in one session, it replaces the old one for every session at that host and port. If this
  PC remembers different ones there and cannot tell which is newer (for example because the vault had
  another `vault_id` in between), it asks once more about these. If a colleague puts any other one in
  the vault, RAK asks before it connects and shows both fingerprints and who changed it. This also
  holds for the SSH session a VNC session tunnels through, but not for a quick connect (see "Known
  limits"). If an RDP server shows the certificate this PC trusts and only the vault holds another
  one, RAK asks as well and says exactly that; an SSH key is refused then. An entry counts for its
  host and key even if somebody spelled it another way in the vault: capitals, blanks around it and
  hidden characters make no other host. Blanks around it and hidden characters make no other
  fingerprint either, nor do capitals in that of a certificate (in that of an SSH key they do). Text
  that is no fingerprint is not shown as one: RAK says that the entry is invalid.
  An RDP certificate that a certificate authority of the system confirms needs no question, also
  after a renewal. Once a PC met one at a host and port, it asks there about another certificate
  that only the vault vouches for.
  Deleting a known host key also makes this PC forget it: the next connection asks as for a new
  host. This also holds if the vault has another key for that host and port, or gets one later: until
  you trust one there, this PC asks before it accepts the key the vault holds, for quick connects too.
  In both cases the question says that you deleted the known key or that this PC knows several, not
  that this is the first connection.
  An SSH key that differs from the vault's is still refused as changed: if the list has another entry
  for that host and port that is out of date, delete it as well. If you delete a key that a colleague
  put in place of the one this PC trusts, sessions keep to the trusted one, and only quick connects
  ask. The question before you delete says so then, and shows the key that this PC goes on trusting:
  compare the two, for they may differ by a single letter. Another PC that already trusted the key
  asks only when the host shows a different one.
- Trusting a new SSH host key or RDP/Hyper-V certificate (first contact), trusting a changed RDP
  certificate and deleting a known SSH host key each ask in a native dialog of RAK's core that the
  web page cannot answer on its own. The dialog shows host, port and the whole fingerprint to
  compare. A question about a key or certificate may have to wait for another one, and you may leave
  it open. RAK therefore looks again at what the vault and this PC know when it shows the question,
  and once more after your yes. If the key is trusted by then, RAK does not ask. If another one is, an
  SSH key is refused, and for a certificate RAK asks again and shows both. Like RAK's other own
  confirmations, the dialog is in German and English, and Enter, Space, Escape and closing the window
  never mean yes: click the button, or move to it with Tab (macOS: with "Keyboard navigation" turned
  on in the system settings). On macOS, Escape may do nothing; the question then stays open. A yes in
  the first one and a half seconds does not count, because it was probably typed for something else:
  RAK shows the question again. The same goes for a yes
  within one and a half seconds after another of these questions, a file dialog or a window of RAK
  has closed, or a window of RAK has changed its size: it may have covered this question, and the
  second click of a double click would answer it. On Linux this includes the small windows of RAK's
  page, such as a tooltip, a menu or an open list: RAK hides one that lies over a question, and then
  the time starts anew. And it goes for a yes less than one and a half seconds after RAK's window
  hung for over half a second, because the question may have come up late or the click may have
  waited. Of a shorter hang, at most 0.2 seconds count as time to read. The answer right after one
  refused for a hang counts by the time since RAK asked again, so that a busy PC cannot keep you
  from answering. See also "Known limits".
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
- The web engine downloads no files, so a script in the page cannot put one into your download folder
  without a question. Nor can the script load another page in RAK's window and send data along in its
  address, except for some specially made addresses (see "Known limits").
- While a dialog is open, a server cannot take the keyboard: its login prompts wait. A terminal
  whose login finishes meanwhile gets the keyboard after the last dialog is closed, an RDP or VNC
  tab only when you click it.
- A server cannot keep the window busy with a few bytes (except while you search in its tab or while
  it has a full screen drawn over and over, see "Known limits"): the terminal repeats, inserts,
  deletes and scrolls at most as much as fits on the screen, keeps at most about 32 characters in one
  cell (a letter with its marks; real text needs far fewer), of these at most 10 that are no common
  accents (joiners and marks of other scripts take longer to draw), measures characters that draw
  nothing once and not again with every redraw, ignores lists with more colours than the palette has,
  and takes output in small pieces.
  Hyperlinks of the server (OSC 8) are kept up to about 10 MB per tab, then the oldest no longer
  open. A session recording takes about 10 million characters at once and 64 more for each byte of
  output, more than ordinary output needs; each line counts as one character more, also a blank one.
  A server that goes beyond that, by having the same rows recorded over and over or by sending on and
  on while you still choose the folder, gets `[lines left out]` in their place. If the disk is slower
  than an SSH or Telnet server, the server waits. A serial line cannot be made to wait, so there the
  lines wait in memory.
- The reason that an SSH server gives when it ends the connection is shown on one line, without hidden
  characters and up to 300 characters. In a file tab, the list and the transfers show up to 1,000
  characters of a name, without the end of a longer one, and the question before a deletion and the
  note where dropped files go show up to 1,000 of a folder, without the start of a longer one. The
  list is sorted by the first 255 characters of the names. RAK still works with the whole name, and
  the fields where you change a path or a name hold all of it.
- A private key says itself how much memory and time its passphrase takes, and in a team vault a
  colleague can have put it there. RAK uses keys raised by hand as well, but refuses, with a message,
  one that asks for far more: over 2,048 rounds (`ssh-keygen -a`), 10 million PBKDF2 iterations, or
  1 GiB of memory or 8 GiB over all passes together (scrypt, Argon2). It opens at most two keys at a
  time; further tabs wait.
- When an SSH server asks its own questions (keyboard-interactive), RAK answers only the first one
  with the stored password, and only if it is a single question whose answer is hidden. You are asked
  everything else. If the server asks more than 32 questions at once, RAK ends the login with a message
  instead of asking you.
- An RSA key signs the SSH login with the best algorithm that the server names: SHA-512, then SHA-256,
  and the outdated SHA-1 only if the server names nothing better for RSA keys. If the server names no
  algorithm for them, RAK uses SHA-256, or SHA-1 if the session allows outdated algorithms.
- SSH works in one direction only: RAK opens channels on the server (also the tunnel for VNC), never
  the other way round. It does not use remote port, agent or X11 forwarding and refuses a server
  that tries to open a channel.
- The key press that opens a dialog never answers it, also while the key is held down. Warnings
  that can come up while you type have the focus on the safe answer, so an Enter meant for
  something else confirms nothing.
- Uploading a folder sends only what lies in it. RAK leaves out links that lead to a file outside the
  folder, also over further links. The list of transfers names the first ones and counts the rest.
  Otherwise a folder that somebody prepared could send along your private SSH key. RAK checks this again
  right before it sends a file, also whether what you chose is still in its place. Links to files in the
  same folder are uploaded as files, links to folders never. RAK reads where a link leads before it
  follows it, one link after the other. RAK does not even look where a link leads to another drive or a
  network share on Windows, or below `/net` or `/Network` on macOS and Linux, where the system would
  connect to another computer by itself: it leaves these links out, because on Windows a look alone would
  sign in at the other computer with your account. Drives, shares and computers on the way to the folder
  you chose are an exception. On macOS and Linux RAK also leaves out links to other drives and shares that
  are mounted, but there it looks at what they lead to. RAK also leaves out a link if it cannot find out
  where it leads, for example on some virtual drives, and on Windows whatever has a name that ends in a
  space or a dot, because Windows takes it for its neighbour without them. A link to a file that you
  choose yourself is uploaded. This also goes for a selection: if you open a folder, select everything in
  it and upload that, RAK follows the links among the selected files, also to another computer. If you did
  not fill a folder yourself, upload the folder and not its content.
- An upload goes to a new hidden file next to the target (its name ends in `.rmpart`) and gets the real
  name only when it is complete. RAK never writes into a file that somebody else put there meanwhile, nor
  through a link in its place. Before it creates a file or folder, and again before a file gets its real
  name, RAK asks the server whether the folder is still where it was when the file tab showed it, or when
  the upload made or opened it. If somebody has put a link in its place, or in place of a folder above it,
  the upload stops with a message; otherwise the rest would land in a folder that somebody else chose.
  Gaps remain: the moment between the answer and the next step, another folder in its place instead of a
  link, servers that give no useful answer, and over SCP on some servers the step in which the file gets
  its real name. See "Known limits".
- An upload that overwrites a file deletes the old version only when the new one is complete and has its
  name. If an SFTP server cannot replace a file in one step (OpenSSH can), RAK gives the old file a
  hidden name for a moment. If the new file then does not get the real name, RAK moves the old one back;
  if that fails too, it deletes neither and shows both names.
- An upload that overwrites a file keeps the file's permissions (mode), without setuid, setgid and sticky
  bits. Nobody may do more than before, also not while the upload runs; access control lists and a short
  moment at the end are exceptions, see "Known limits". RAK reads the permissions before it asks you
  whether to overwrite the file, again after your answer, and once more when the new file is complete. The
  new file only gets what was allowed each time: it follows if somebody has restricted the permissions
  meanwhile, but not if they are more open by then, for example because somebody has put a file of their
  own there. Over SCP RAK cannot restrict the new file any more once it is sent, so it keeps the old one
  and shows a message. Owner and group stay the same if the server lets RAK's login set them; if the owner
  has changed meanwhile, the new file belongs to RAK's login. If the group cannot stay, the new file's
  group and everybody else may only do what both could do before: 0640 becomes 0600. A new file gets the
  default permissions of the server.
- If you overwrite a link on the server, the new file takes the place of the link, and the file behind
  the link stays as it is. The new file gets the permissions of the old one, but only for those who
  could surely enter its folders as well: 0644 in a folder that only you may enter becomes 0600. A
  folder that holds the link too does not count, because it protects the new file as before. Signed in
  as root, RAK also gives the new file to the old owner only if that account could surely enter them.
- A device, pipe or socket that an upload replaces, often through a link to `/dev/null`, passes no
  permissions on, because they say nothing about the content of a file: everybody may write to
  `/dev/null`. If everybody may read there, the new file gets the default permissions of the server, as
  any new file does. Otherwise it is for its owner only.
- On macOS and Linux a downloaded file or new folder is at least as private as on the server, already
  while it is downloaded: a file with 0600 there has 0600 here. What only its group may do on the
  server, nobody else may do here, because your group has other members: 0640 becomes 0600. Your umask
  still applies. You can always read and write the file yourself, and a server cannot make it
  executable. A file that a download overwrites does not become more open either. A folder that is
  already there keeps its permissions.
- Whoever can write in the vault's folder, or in one you export to, can put something else in the place
  of a file. RAK reads and overwrites only plain files there and waits for nothing else, so a named pipe
  (macOS and Linux) in place of a lock file, a backup or last week's export keeps neither RAK busy nor
  the vault from locking. The same goes for a private key or a session list that you load from a file.
  An export is refused if a link lies in place of the file. Links in the folders above are followed.
  See "Known limits".
- On macOS and Linux, each save keeps the permissions (mode) and the group of the vault file, on Linux
  also its access control list (ACL), and the `.bak` file gets the same: a vault that only you may read
  stays like that. Whoever saves becomes the owner of both files (only root leaves the owner as it is).
  Without an ACL, if the group cannot stay, the new file's group and everybody else may only do what both
  could do before: 0640 becomes 0600. A new vault gets the default permissions, and a recovery copy that
  RAK makes is for your account only (0600).
- If the vault has an ACL (Linux), the earlier owner gets an entry in it and keeps access, and so does
  the group if it cannot stay. To take access from somebody, also remove their entries from both files:
  `setfacl -x u:<name>,g:<name> <file> <file>.bak` (without `g:<name>` if they have no group of their
  own; `getfacl <file>` shows all entries). If they saved last, first give both files another owner and
  group: `chown <other>:<group> <file> <file>.bak`.
- Changing the master password also changes it for the `.bak` file and for the recovery copies in
  RAK's data folder on this PC that have the vault's password. RAK keeps such a copy when it could not
  save a change before the vault locked; one that it cannot re-encrypt it deletes. One that RAK made
  after a colleague had already changed the password keeps the earlier one until you delete it, and
  RAK does not tell you about it. If RAK could not write to its data folder, the copy lies next to the
  vault (or next to the link that you opened the vault by) and keeps the old password: anybody who can
  write there may have put it there, and with the new password it could take the vault's place. RAK
  tells you after the change if a copy there may still open with an old password, and after every
  later change as long as you open the vault by the same path. Open it with that password, enter what
  is missing in the vault and delete the copy; do not give it the new password. RAK also says so if it
  cannot read a copy, or if more than 50 files next to the vault are named like one. A backup or copy
  that you saved yourself keeps its password.
- Unencrypted protocols (Telnet, VNC without tunnel) are always marked in the status bar. RAK warns
  before the first such connection of a session, and again when its host or port has changed, also
  by a colleague. It connects only to the address the warning named. What you confirmed is kept on
  this PC, not taken from the vault file.
- "Send password" (Telnet, serial) and "Send user name" (Telnet) type a single line. If the stored
  value contains a line break or another control character (a tab is allowed), RAK sends nothing and
  says so: somebody who can write the vault could have put commands behind it, which the device would
  run in your session. Click only when the device asks for the password or the name. At a command
  prompt it takes any text as a command.
- With a stored password, the VM of a Hyper-V session is part of its target, like host, port and user:
  if a colleague or an import puts another VM into the session, RAK asks before it connects and shows
  both. RAK names only the ID or name of the VM to the host. It refuses anything with a semicolon or a
  hidden character: behind a semicolon stands an option for the host, and with `;EnhancedMode=1` the
  desktop would come from within the VM, which could then get the login for the host.
- The status bar and the login prompts show the address RAK really connects to, not only the name of
  the session, which a colleague can choose. This includes reconnected and duplicated tabs, windows
  of their own, and the SSH session a VNC session tunnels through. For a Hyper-V session they also
  name the VM.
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
- A compromised page could also still load another page in RAK's window, if its address is made for
  it: Tauri does not ask RAK about an address it cannot read itself, and the web engine loads some of
  those.
- A compromised page could also still get a click of yours to count as a yes to one of RAK's native
  questions before you have read it. It would have to keep the window from responding twice in a row,
  because RAK refuses a yes for that reason only once, and you would have to click the middle button
  both times as soon as the question appears. On Windows and macOS one such click can be enough: the
  page could cover the question with a window of the web engine, and RAK is not told when that
  closes. Such windows are its file dialog, its colour chooser, the list of a selection field, and
  possibly also a tooltip or the image of something you drag. On Linux RAK refuses the file dialog
  and the print dialog of the web engine, and hides its other windows, normally within a tenth of a
  second, when they lie over a question. The page can open the next one at once, but then no yes
  counts; a no always does. On no system does RAK notice when a question comes to the front from
  behind another window of RAK that stays open, or from behind any window of another program, such as
  your browser, in which the page can open an address.
- A server can replace a link in the terminal earlier than a second before your click; RAK then
  opens the new one without a question, as it stands there for you to read. In a wrapped link, a
  further line does not count as a host if it starts with something like a file name without a
  path or port after it (`README.md`, `install.sh`), or with a name in the middle of a query
  (`bank.example&x=1`).
- A server that has a full screen drawn over and over makes the window slower, also with a few bytes
  each time. With a colour of its own or many marks in every cell, a click can take some tenths of a
  second, with the slowest marks several seconds. The larger the window, the longer it takes: more
  cells are drawn. Only the tab you see is drawn, so it ends when you change to another tab or close
  this one.
- The search in a terminal takes longer the longer a line without a break is. A server can send one
  that holds up the window for seconds with each key you type in the search field.
- A server can fill a folder listing, which may take 16 MB, with long names that are slow to compare.
  Sorting them can hold up the window for half a minute or more, each time the folder is loaded and
  each time you click a column heading.
- The first time a PC sees a vault (a new `vault_id` at a path it does not know), it takes over
  all connection targets as they are, without asking; only later changes to a target ask. It also
  takes over the confirmed Telnet and VNC warnings such a file may hold from before team use. The
  same goes for host keys and certificates: the first one a PC meets at a host and port is the one
  it remembers.
- A change of the host, port, user or Hyper-V VM of a session without a stored password or key is
  followed without a question, because RAK has nothing to protect there: what you type at the login
  goes to the new target. A new host key at that target is still shown to you, unless the vault already
  holds it. Look at the address, and for Hyper-V at the VM, in the login prompt before you type a
  password. What you type into the console goes to the VM that the status bar names.
- An imported Hyper-V session can hold the name of its VM instead of the ID. Whoever manages the VMs on
  that host can give the name to another VM, and two VMs can have the same name, or names that differ
  only in capital letters; RAK does not notice. With the ID, which the session editor asks for, the
  session always means the same VM.
- A quick connect compares the host key or certificate with the vault's list alone: one that a
  colleague replaced there is accepted without a question, unless you deleted a known one of that host
  and port on this PC and have not trusted one there since. Save the server as a session if that
  matters.
- Deleting a known host takes back this PC's trust at the host that the question names, and at no
  other. If a colleague gave the entry another name, the question shows it, but a dot at the end
  (`web01.example.`) is enough and easy to miss. This PC then goes on trusting the key at the old name.
- The vault counts its saves in a revision number. RAK refuses a file as damaged whose number is
  more than about 4 billion above the last one this PC saw, or above about 1 trillion on a PC that does
  not know the vault. A colleague with the master password can still raise it in smaller steps, which the
  PCs that are on take over. A PC that missed one then refuses the vault as damaged, and after a few
  hundred steps so does every PC that opens it for the first time. Nothing is lost: on a PC that still
  opens the vault choose File → "Export backup copy…", save it under a new name, and use that file from
  then on, all of you. Or put a copy from before the step back in the vault's place.
- If the last state this PC saw is more than about 268 million saves above the file, RAK takes the
  file without asking: no vault gets that far by saving, so somebody raised the number. After such a step
  there is therefore no rollback protection against files from before it. What still shows is the warning
  that the change log was altered or shortened, on a PC that saw later entries. Change the master
  password if somebody did this on purpose: until then the raised file can be put back as well.
- Somebody who can write to the vault's folder but does not know the master password can put a link to
  an up-to-date copy of the vault in its place. The next time you open the vault, RAK follows the link and
  saves into that copy from then on. Windows follows no link on a share unless it was set to.
- "Open anyway and adopt this state" (an older vault file) keeps that file's older change log,
  so every PC then shows that the change log was altered or shortened.
- Locking while an import, upgrade or restore event is waiting keeps the change but loses the
  summary entry of that event in the change log.
- In the rare case that two PCs reach the same revision with different content after a backup
  was restored, the waiting PC loses its newest entries at its next own save.
- The installed and the portable RAK cannot run at the same time on one PC.
- A session's own recording folder is stored in the vault, so in a team vault a colleague can
  set it. Network paths (`\\server\share`) are refused, and RAK records to any other folder only
  after you allowed it on this PC, in a question that RAK asks once for each session and folder (also
  for one you set in the session editor yourself, and for one that was there when this PC first saw
  the vault). Until then, and after a "no", recordings go to the default folder of this PC. The question
  shows the folder but not who can read it: a drive letter that points to a network share on your PC
  (for example `Z:\Team\logs`) is accepted, and whoever can read that share can then read your
  recordings of that session. The same goes on Windows for a local folder that other accounts of the
  PC can read (for example `C:\Users\Public`). On macOS and Linux a new recording gets permissions
  for your account only (0600); a network share or a FAT/exFAT drive may ignore them.
- Somebody who can change a folder on your PC while you upload it can still get a file from outside sent
  along, by putting a link to it in place of a file just for the moment in which RAK opens and checks that
  file. In the same way they can make RAK ask for a file on another computer, also while it reads the
  folder before the upload. A hard link looks like any other file, so RAK cannot leave it out.
- An upload asks the server whether its folder is still in its place and then takes the next step; neither
  SFTP nor SCP can do both in one. Somebody else who may write in the folder above can put a link there in
  the moment between the two. Usually that leaves at most an empty folder or a hidden file (`.rmpart`)
  where the link leads, and the next check stops the upload. By changing the link back and forth at just
  the right moments they could still have files of the upload replace files of the same name there. If they
  move another folder there instead of a link, for example one that lies next to it, RAK does not notice.
  Some servers do not follow links in their answer, among them the OpenSSH server built into Windows: there
  RAK notices a link in place of a folder only when it begins to fill a folder of the upload, a link in
  place of the folder in the file tab not at all, and a junction (`mklink /J`) never. If an upload stops
  after such a change, its hidden unfinished file can stay behind in the folder that was moved away, and
  over SFTP a file of that name (`.name.rmpart`) where the link leads can be deleted instead. Take care
  when you upload into a folder that others may move or replace meanwhile, above all when you are signed in
  as root or as an administrator.
- If somebody restricts the permissions of a file that you overwrite in the short moment between RAK's
  last look at them and the moment in which the new file takes its place, the new file still has the
  permissions from before. RAK also cannot know what was there before the upload: a file that somebody has
  put in place of yours earlier passes on its own permissions. If a file must be private, check its
  permissions after the upload.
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
- On SFTP servers that cannot replace a file in one step (OpenSSH can), a file that an upload overwrites
  is missing under its name for a moment. If the connection breaks or RAK ends just then, look for hidden
  files in that folder: the old version has `.old.` in its name, and both names end in `.rmpart`.
- An upload that overwrites a file loses its access control list (ACL), because RAK sees and sets only
  the mode. With an ACL the group's permissions in the mode are the most that the ACL allows anybody.
  Afterwards the file's whole group has them, and accounts named in an ACL that the folder passes on to
  new files can get them too. That may be more than before: check the permissions after you overwrite a
  file where ACLs are used. Over SCP, if the server's `ls` shows the ACL with a `+`, RAK gives the group
  only what everybody may do. If you overwrite a link, RAK does not see either whom an ACL keeps out of
  the folders of the file behind it.
- Servers that do not let RAK set a mode, such as the OpenSSH server built into Windows, give an
  overwritten file what new files get in that folder. Over SCP, RAK cannot give the file back to its
  owner or group: there it keeps the group's permissions only if new files in that folder surely get
  the same group, and the server's umask applies. A service that owns the file, or reads it through
  its group (0640), can then lose access to it, for example when you overwrite the file as root. Over
  SFTP this can happen too, if your login may not set the owner or group. Check the permissions after
  such an upload.
- If you overwrite a link on the server, a service that read the file behind it can lose access to the
  new file. This happens if a folder on the way to the old file lets in only its owner or a group, and
  the file belongs to another owner or group. Example: root overwrites a link to its own 0644 file in a
  0700 folder of the service; the new file is 0600, and only root can read it. It also happens if RAK
  cannot find out where the link leads: some SFTP servers do not say it, and over SCP the server's
  `readlink` has to know the option `-f`, as on Linux and current macOS. Then only the owner keeps
  permissions (0644 becomes 0600).
- On macOS and Linux, a network share or a FAT/exFAT drive may ignore the permissions of a download, and
  an ACL that the folder passes on to new files can allow more. A file that is overwritten here loses
  its ACL as well, on Linux with the same consequences as on the server. On Windows a downloaded file
  gets the permissions of its folder.
- RAK keeps the permissions of a vault file only if it saves the file itself on macOS or Linux, from
  version 1.9.9 on. An older version and RAK on Windows, for example over a share, give the file the
  default permissions of that place. On macOS an ACL set on the vault file is lost with each save; one
  that the folder passes on to new files is set again. On a network share, the server decides which of
  these permissions count.
- Whoever can write in a folder above the one you export to can still put another folder, or a link to
  one, in its place. RAK also writes to a file that has a second name somewhere else (a hard link). Most
  Linux systems let nobody make one of a file that they may not write to. On Windows, RAK looks for a
  link right before it writes, so one put there in just that moment is followed. Export to a folder
  where only you can write if this matters.
- A server can send more of a file than the size it shows. Files grow, and some sizes are only
  estimates, so RAK, like other programs, saves what comes until the server says that the file ends.
  An endless file would therefore fill the disk; RAK deletes the unfinished file when the disk is
  full. A download that shows far more than 100 %, or goes on and on at 0 % because the server gave
  no size, is a sign of this; cancel it then. Over SCP the server has to name the size right before
  each file, and RAK takes no more than that.
