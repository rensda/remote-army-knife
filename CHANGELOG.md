# Changelog

## 1.9.9 – 2027-01-02

### Security

- Linux: another program can no longer keep the vault from locking together with the screen. The system tells RAK over D-Bus that the screen is locked, that another user takes it over or that the computer goes to sleep. Before, a single message from any program, also from one of another user on the same computer, could end this connection, and RAK neither noticed it nor connected again. Until you restarted RAK, only the idle time and your own click locked the vault. RAK now ignores such messages, and it connects again if the connection ends for another reason. This comes with the D-Bus library zbus 5.19.3 (RUSTSEC-2026-0724, RUSTSEC-2026-0740, RUSTSEC-2026-0741, RUSTSEC-2026-0752). Windows and macOS do not use it.
- Exporting the change log or the session list: RAK now refuses to write if a link lies in place of the file. Before, it wrote to the file the link leads to, or created it there. Somebody else who may write in the folder you export to, for example on a share, could replace last week's export by a link and so have RAK overwrite any file of yours. An export into a folder that you reach through a link works as before. If you made the file itself a link on purpose, RAK now says that it could not write the file: choose another name, or the file the link leads to. See "Known limits" in the security model.
- macOS and Linux: saving no longer opens the vault file and its `.bak` to others. Both now keep the permissions and the group of the vault file, on Linux also its access control list (ACL). Before, every save gave them the default permissions again. So if you had allowed only yourself to read the vault (0600), other accounts on the computer could usually read the file again after the next save, if its folder let them in. The content was still encrypted. If you have restricted the file before, check both files with `ls -l` and set them once more with `chmod 600 <file> <file>.bak`. In a team, this holds only once everybody who saves the vault from macOS or Linux has this version: an older one still gives the default permissions. To let more people use a vault, change the permissions of the vault file itself; on Linux, an ACL for new files in the folder no longer changes a vault that is already there. New vaults get the default permissions as before. The recovery copy that RAK makes when it could not save a change before the vault locked is now for your account only (0600). See "Known limits" in the security model.

## 1.9.8 – 2027-01-02

Not published. Its changes are in 1.9.9.

## 1.9.7 – 2026-12-26

### Security

- File tab: uploading a folder no longer sends files that lie outside it. If the folder holds a link to such a file, RAK leaves it out and says so in the list of transfers, with the name of the link. Before, a folder that somebody prepared could send along, for example, your private SSH key. Links to files in the same folder are uploaded as before, and so is a link to a file that you choose yourself, also in a selection of several files. If you use such links on purpose, for example for a shared configuration file, upload these files on their own.
- SSH: an RSA key now signs with SHA-256 if the server does not say which algorithms it knows. Before, RAK used the outdated SHA-1 there, also if the session does not allow outdated algorithms, and servers that refuse SHA-1 rejected a valid key. If the session allows outdated algorithms, SHA-1 stays for such servers, so old switches still work. If an old server or device (for example with OpenSSH before 7.2) now rejects your RSA key or asks for a password instead, turn on "Allow outdated algorithms" in the session. This goes for keys in the vault and in the SSH agent; other kinds of keys are not affected.
- Session recording: RAK now also asks once before it records in a folder that you set in the session editor yourself. Before, a folder set there counted as allowed, so a script in RAK's page could have chosen one without a question. Until you agree, recordings go to the default folder. Folders you already use stay allowed.
- SSH: RAK now also checks the server's host key each time a running connection makes new encryption keys. If the server then shows another key than at the start, the session ends at once and RAK shows both keys, as with a changed key before the login. Before, RAK did not look at the key again, so a server you were already connected to could go on with another key and RAK did not say so. Somebody who can only read or change the network traffic could not use this. It goes for terminals, file tabs and VNC over SSH, and comes with the SSH library russh 0.67.1 (GHSA-2g9f-8rqf-xc75). There is nothing to do. If you see this message in a running session, find out why the key has changed before you connect again.
- File tab: an upload now stops if somebody replaces the folder it fills on the server, or a folder above it, by a link. Before, somebody else who may write in the folder above could send the rest of an upload to another place, where your login may write and they may not, and have files there replaced, for example while RAK asked you whether to overwrite a file. RAK now asks the server before it creates each file or folder, and again before a file gets its real name, whether the folder is still in its place. The new message says so: refresh the folder and check where it leads before you upload again. Small gaps remain: RAK does not notice if somebody moves another folder there instead of a link, and some servers, among them the OpenSSH server built into Windows, do not say that a folder is a link. See "Known limits" in the security model. The same message now appears if this happens while you delete a folder.
- File tab: when you upload a folder, RAK no longer follows links in it to another computer, not even to look what is there. On Windows this goes for links to a network share or to another drive, on macOS and Linux for links below `/net` or `/Network`, where the system would connect by itself. Before, a folder that somebody prepared could make Windows sign in at a computer of their choice with your account as soon as you uploaded it, although RAK then left the file out. The list of transfers names these links like others that lead out of the folder. If you need such a file, upload it on its own.
- File tab: if you overwrite a file, RAK now reads its permissions again after you have answered the question, and once more when the new file is complete. The new file gets only what was allowed each time. Before, a file that somebody made private while the question was open, or during the upload, could be readable for others again afterwards. Over SCP the new file can no longer get stricter permissions at the end: RAK then keeps the old file and asks you to upload again.
- Known hosts: deleting a known host now makes this PC forget the key that RAK's question names, also if somebody spelled the entry another way in the vault. (A host name with a dot at the end still counts as another host: see "Known limits" in the security model.) Before, a colleague could change the entry in a way that nobody saw, for example with a hidden character in the host name or the fingerprint. The delete then looked successful, but sessions on this PC went on accepting the old key or certificate without a question. Other entries for the same key and host now go with the one you delete; one that a colleague adds at the same moment stays in the list, but RAK asks before it accepts the key. If you deleted a key because it was no longer safe, connect to that host once with a session: RAK should ask about the key. If it does not, this PC still trusts the old one. Then open a quick connect to the host, trust the key there, cancel the login and delete the entry again.
- Known hosts: an entry now counts for its host and key even if somebody spelled it another way in the vault, for example the host with capitals, or either with a hidden character. Before, RAK did not find an entry with such a host name, so a quick connect, or a PC that did not know the host yet, called it a first connection. With such a fingerprint, RAK reported the right key as changed.
- Known hosts: if this PC trusts another key at that host than the one you delete, RAK's question now says that sessions on this PC go on trusting that key, and shows it. Before, nothing told you, although the two can differ by a single letter. RAK also says so if somebody changed the entry of an SSH key into one of an RDP certificate, or the other way round.
- RDP and Hyper-V console: the question about a changed certificate now shows the certificate this PC trusted last, and says who changed the one in the vault. If the server shows exactly the certificate this PC trusts and only the vault holds another one, the question says that. Before, it showed the vault's entry as the one this PC had trusted, without a word about the change. A colleague could so make their own certificate look like an ordinary renewal, or put a text of their own there.
- Known hosts: RAK shows only real fingerprints from the vault, in its questions, in the list of known hosts and in the warning about a changed SSH key. Anything else is called invalid.
- SSH, RDP and Hyper-V console: a question about a new key or certificate that waited for another one, or stayed open, is checked again when RAK shows it and after your yes. If you trusted the same key in another tab meanwhile, RAK does not ask a second time. If another one is trusted by then, SSH refuses the connection as with any changed key, and RDP and Hyper-V show the question about a changed certificate, also if the session was deleted meanwhile. Before, RAK still spoke of a first connection. After a yes, SSH connected although the vault knew another key, and RDP replaced the trusted certificate for the whole team.
- macOS and Linux: somebody else who may write in the folder of a shared vault can no longer keep RAK from locking the vault. Before, a named pipe there in place of the `.bak`, `.lock` or `.writing` file froze RAK as soon as you exported the change log or the session list over an existing file. With a pipe that was swapped in at the right moment, this could happen at any lock too. The vault then stayed open in memory, also after the idle time or when you locked the screen, until you ended RAK by force. RAK no longer waits for such a file. An export over something that is no plain file is refused, and so is a key, an import file or a recording in whose place somebody put a pipe.
- When the vault locks, RAK now wipes it from memory before it deletes its lock file on the share. Before, a slow or unreachable share could keep the open vault in memory until it answered.
- After a change of the master password, RAK now tells you if a recovery copy next to the vault still opens with the old one or an even older one. RAK keeps such a copy (`<name>-recovery-<time>.rmvault`) when it could not save a change before the vault locked, and puts it there only if it cannot write to its own data folder. Before, RAK reported success, and whoever knew the old password could still open the copy. RAK does not give it the new password itself, because anybody who can write in that folder may have put it there. If you changed the master password earlier because somebody left, look for files with `-recovery-` in their name next to the vault: open what you still need with the old password, enter it in the vault, and delete the files. The copies in the data folder now also get the new password if the old `.bak` file could not be replaced.
- Telnet and serial: "Send password" and "Send user name" now type a single line. If the stored value contains a line break or another control character, RAK sends nothing and says so. Before, a colleague who knows the master password could put commands behind the password or the user name in the vault file with a tool of their own, and the device ran them in your session when you clicked the button. If you see the message, enter the password or user name again, reconnect if it was the user name, and check who changed it last. RAK's own input fields never stored a line break, so ordinary passwords, also with umlauts, spaces or a tab, are sent as before.
- The web engine no longer downloads files for RAK's page. Before, a manipulated page could put files with any name and content into your download folder without a question, also while the vault was locked. It could not overwrite, read or start anything. Downloads in the file tab work as before, because RAK's core writes them.
- RAK's windows now load only RAK's own page. Before, a manipulated page could replace itself with a page from the internet and send data along in the address. Some specially made addresses can still get through, see "Known limits" in the security model.
- The translation library i18next is updated to 27.2.17 (GHSA-w4q2-6pcp-m7vr). A very long value put unescaped into a text could take seconds to insert. RAK's texts put no value in that way, so no way to exploit it in RAK is known.

### Fixes

- File tab: an upload no longer hangs if a file in the folder is replaced by a named pipe while the upload runs (macOS and Linux), and "Cancel" now also works while RAK reads the folder or opens a file on a drive that does not answer. Before, this upload and all that waited behind it stayed stuck until you closed the tab or connected again.
- File tab: files with very long names (248 to 255 bytes) can now be uploaded and downloaded, and "Keep both" works for them. Before, the name RAK gave the unfinished file was too long, and the transfer of a whole folder stopped at such a file.

## 1.9.6 – 2026-12-25

### Security

- Terminal: a few bytes from a server, or from a file shown there, can no longer freeze RAK's window with all its tabs by filling the screen with characters that draw nothing, such as soft hyphens or invisible joiners. RAK measured each of them again whenever the screen was drawn, which could take many seconds each time, again with every further line of output. Now it measures them once.
- Terminal: one cell now keeps at most 10 characters that are not common accents, such as joiners and marks of other scripts, within the limit of about 32 characters that RAK 1.9.5 brought. A screen full of them took many times as long to draw as one full of accents. Real text needs fewer, also flags and Tibetan syllables. A server that has a full screen drawn over and over can still make the window slower, in a large window by several seconds for each click, see "Known limits" in the security model.
- Session recording: a server can no longer fill the memory with blank lines while you choose the folder for a recording. RAK limits what it keeps until then, but blank lines did not count. Now each line counts, and where something is missing, the recording says so in one line: `[lines left out]`.
- SSH: the reason a server gives when it ends the connection is now shown on one line, without hidden characters and up to 300 characters. Before, RAK showed whatever the server sent: a very long text, for example in Thai, could freeze the window with all its tabs for more than a minute, again each time the tab was shown, and push the "Reconnect" button out of view. This applies to terminal and file tabs.
- SSH: if a server asks more than 32 questions at once during the login, RAK now ends the login and says so. Before, it drew an input field for each, and a server could ask about 52,000 at once, which could freeze the window, on Linux for up to two minutes. Ordinary servers ask one to three.
- File tab: a few very long file or folder names from a server can no longer freeze the window, for example when the folder is listed, when you drag a file over the tab or point at a name. RAK shows up to 1,000 characters of a name or folder, sorts by the first 255 characters of a name, and still works with the whole name. A server that fills a whole listing (16 MB) with names made for this can still hold up the window for half a minute or more each time the folder is loaded or sorted, see "Known limits" in the security model.
- File tab: overwriting a link on the server no longer opens the new file to accounts that could not get at the old one. The new file takes the place of the link and gets the permissions of the file behind it. Before, that was also so if only a closed folder protected that file: 0644 in a folder that only you may enter became a file that others on the server could read. Now everybody else keeps permissions only if they could surely enter its folders too. Folders that hold the link as well do not count, so usual layouts such as `current/config.yml` -> `../shared/config.yml` keep their permissions. If the server does not say where the link leads, only the owner keeps permissions, and a service can lose access to its file. See "Known limits" in the security model.
- File tab: a file uploaded over a link to `/dev/null` can no longer be changed by every account on the server. `systemctl mask` makes such links. RAK 1.9.5 gave the new file the permissions of `/dev/null`, where everybody may write; now it gets the server's default for new files. The same goes for other devices, pipes and sockets, and if not everybody may read there, the new file is for its owner only. If you overwrote such a link with RAK 1.9.5, check the permissions of the file.
- Hyper-V console: RAK now asks before it sends a stored password if a colleague or an import has put another VM into the session, and names both VMs. Before, the console of another VM on the same host opened under the name of the session without a question. After this update RAK asks once for each Hyper-V session with a stored password, because this PC has not recorded its VM yet.
- Hyper-V console: the status bar and the login prompt name the VM RAK really connects to, not only the host.
- Hyper-V console: RAK no longer passes on options that somebody put behind the VM in the vault or an import file (such as `;EnhancedMode=1`), and says that the session names no valid VM. The session editor always refused them. VM names from an import still work, up to 100 characters; the import preview warns about a VM that RAK will not connect to.
- Hyper-V console: a password typed in a tab is reused on "Reconnect" only for the same VM, and "Save password" no longer confirms a VM that a colleague put into the session while the tab was signing in.
- Known hosts: after you delete a known host, RAK on this PC asks about the next key of that host and port, also if the vault holds another key for it or gets one later. It asks until you trust one, for quick connects too. Before, RAK accepted such a key without a question, although somebody else could have written it into the vault. If the deleted key was not the one this PC trusts there, sessions keep to the trusted one and only quick connects ask. This counts for hosts you delete from this version on.
- Host keys and certificates: once you accept a new key or certificate in one session, it replaces the old one for every session at that host and port. Before, another session there could still accept the old one without a question. If this PC remembers different keys for the same server and cannot tell which one is newer, for example because the vault had another `vault_id` in between, RAK asks once more about these. Any other key is still reported as changed.
- Host keys and certificates: RAK's question now says so when you deleted the known key, or when this PC knows several for that server. It no longer calls this a first connection.
- Team vault: a vault file whose revision number is far above anything the vault can have reached is refused as damaged, and RAK does not remember the number. Before, a colleague who knew the master password could write one such file, and from then on no PC could save, restore a backup or open an older state until it forgot the stored state of the file. Now it is enough to put a good copy back. If RAK calls it older, open it on one PC with "Open anyway and adopt this state", and the others follow; only a PC that had seen a later state than that one asks as well, and you answer it the same way there. RAK also ignores such a number that an earlier version remembered, and "Restore from backup…" takes a backup with such a number. Update RAK on every PC first: 1.9.5 and older still take the number over. See "Known limits" in the security model for what a colleague can still do in smaller steps.
- Vault opened through a symbolic link to the file: saving, restoring a backup and changing the master password now go to the file the link leads to, and the `.bak` and lock files lie next to that file. Before, the first save put a separate file in place of the link: colleagues did not get the change, and after a password change the shared vault still opened with the old password. A linked folder or a mapped drive was not affected. If you used such a link, check that it is still one; the team vault guide says what to do if it is not ("A link of your own to the vault file").
- RAK's own question windows: a yes no longer counts if RAK's window hung (did not respond) for more than half a second within the last one and a half seconds, and shorter hangs hardly count as time to read; RAK shows the question again. Before, the time ran from the moment RAK wanted to ask. A manipulated page could keep the window busy, so that the question appeared seconds later and a click in the first moment already counted. The next answer goes by the time alone, so a busy PC cannot keep you from answering. See "Known limits" in the security model.
- Linux: RAK's page can no longer cover one of RAK's questions unnoticed with a window of the web engine, such as a tooltip, a menu, the list of a field, the colour chooser or the image of something you drag. RAK hides such a window, and a yes counts only one and a half seconds after it has gone. The web engine's file dialog and print dialog no longer open at all; RAK's own file dialogs work as before. Before, a manipulated page could hide the question or put its own text over it, and a yes counted although you could not read what you agreed to. On Windows and macOS this is still possible, see "Known limits" in the security model.
- The translation library i18next is updated to 27.2.16 (GHSA-5xg9-f724-hv46). RAK's texts use none of the affected options, so no way to exploit it in RAK is known.

### Fixes

- File tab: an upload that overwrites a file over SFTP no longer loses both versions if the server fails at the last step. This concerns servers that cannot replace a file in one step (OpenSSH can). Before, RAK deleted the old file first, and if the new one then did not get its name, RAK deleted that one too. Now the old file has a hidden name until the new one is in place, and gets its name back if something goes wrong. If that fails too, RAK deletes neither and names both files.
- Recovery copy (the copy RAK keeps when changes could not be saved before a lock): if you opened such a copy and changed its master password, RAK deleted the copy. It now stays and opens with the new password.
- Hyper-V console: a tab no longer stays at "Connecting" for ever if the VM in the session is extremely long.

## 1.9.5 – 2026-12-24

### Security

- Terminal: a few bytes from a server, or from a file shown there, can no longer freeze RAK's window with all its tabs, or crash it, by piling up marks on one character. RAK 1.9.4 limited how often a character is repeated, but not how much text it holds. RAK now keeps at most about 32 characters in one cell, a letter with its marks; real text needs far fewer.
- File tab: an upload that overwrites a file keeps the file's permissions if the server lets RAK set them. Before, a protected file (0600 or 0640) usually became readable for every account on the server. If RAK cannot be sure that the file keeps its group, what only the group could do is dropped (0640 becomes 0600). If the owner or group changes, a service can lose access to its file. Access control lists (ACLs) are not kept. See "Known limits" in the security model.
- File tab: someone else who may write in the upload folder can no longer make an upload overwrite another file. On servers without SFTP they can also no longer make it end up in another folder, if the server's `mv` knows the option `-T`, as on most Linux servers (see "Known limits" in the security model).
- File tab, servers without SFTP: someone else who may write in the same folder can no longer make a rename move the file into another folder, where it could replace a file of the same name. This too needs a server whose `mv` knows the option `-T`. RAK also no longer renames when the server does not say whether the new name is taken.
- File tab: "Copy path" no longer copies a path that contains a line break or another control character, and says so. Before, pasting such a path into a terminal could run part of a file name as a command. The file list shows such characters, and those that reverse the reading direction, as "�".
- macOS and Linux: a downloaded file or new folder is at least as private as on the server. Before, a private key with 0600 there could be read by other accounts of your computer if the download folder was open to them, and overwriting a private local file opened it as well. What only the file's group may do on the server, only you may do here (0640 becomes 0600). A network share, a FAT or exFAT drive, or an access control list (ACL) on the folder can still allow more, see "Known limits" in the security model.
- SSH: RAK no longer opens a private key that asks for far more memory or computing time than usual, and says so. A key says itself how much it needs, and RAK went along with any value: with such a key from a colleague in a team vault, opening the session could end RAK or hold up all tabs. Keys strengthened by hand still work, up to 2,048 rounds (`ssh-keygen -a`), 10 million iterations (PBKDF2), or 1 GiB of memory (scrypt and Argon2; memory times passes may be at most 8 GiB). If RAK refuses your key, save it again with the usual settings and store it in the session again.
- Team vault: an older copy of the vault file is now also refused as older when a link to it was put in place of the vault file, on every PC that has opened the vault there before. If a drive letter or link of your own leads to different vaults from time to time, RAK may now refuse one of them as older, show the change log warning, or ask once more about its sessions and host keys. The team vault guide says what to do then ("One drive letter or link for several vaults").
- Team vault: the status bar shows the address RAK really connects to, also for a session in a window of its own. Before, after a colleague changed the host of a session, "Reconnect" and "Duplicate" went to the new host while the status bar still showed the old one. For a VNC session through a tunnel, it also shows where the SSH session logs in. The head of a session recording names this address too.
- The login prompt shows the address your password goes to, not only the name of the session, which a colleague can choose. For the SSH tunnel of a VNC session it is the jump server. Long addresses wrap instead of running over the edge.
- RAK connects to the host that its question about a new target names. Before, characters that somebody put into the vault file could make the question name another host, or keep it from appearing at all. RAK also reads the numbers of an IPv4 address as decimal now, as you do: `192.168.1.010` is `192.168.1.10`. Before, RAK showed `192.168.1.010`, but the system could take it for `192.168.1.8`.
- User, tunnel and entry names can no longer make another address appear in the place of the real one, neither with wide gaps nor with letters written from right to left. This applies to the login prompt, the status bar and RAK's question before it sends a stored password to a new target.
- Telnet, and VNC without a tunnel: RAK warns again when the host or port of a session has changed, and connects only to an address you confirmed. It keeps the confirmation on your PC, no longer in the vault file alone. After this update RAK asks once more for sessions whose present address this PC did not record itself: moved since, imported, or added by a colleague.
- RDP and Hyper-V console: if one of the system's certificate authorities has confirmed the certificate of a saved session's server on this PC since this update, RAK now asks before it accepts a different one that only the vault vouches for. Before, RAK accepted it without a question. A renewed certificate from a certificate authority still needs no question.
- RDP and Hyper-V console: RAK now also asks about a certificate that a colleague replaced in the vault if the host or port of the session was changed while it was connecting. Before, such a change could suppress the question, and RAK accepted the new certificate.
- VNC over SSH: this PC now remembers the key of the jump server even if the vault holds a second session with the same id, which only a vault file written by another program does. Before, RAK did not ask when that key was replaced in the vault later.
- Known hosts: the question before an entry is deleted now shows the type and the whole fingerprint of the key, and RAK deletes only that key. Before, a colleague's change while the question was open could make RAK delete a key that the question had not shown, with a specially written vault file even the key of another host.
- Known hosts: if RAK finds while saving a delete that a colleague changed the same entry or the master password, this PC now forgets the key only once the delete is saved. If you keep the colleague's version instead, your saved sessions still ask about their key. Before, this PC forgot its key at once and then accepted theirs without a question.
- Vault: a file with an impossibly high revision number is refused as damaged, and RAK does not remember such a number. Before, every PC that had opened such a file refused the vault as older from then on. A PC that still remembers such a number now ignores it, so a vault file with a normal number opens there again.
- RAK's own question windows: a yes no longer counts within one and a half seconds after another question, a file dialog or a window of RAK has closed, or a window of RAK has changed its size; RAK shows the question again. Before, only the time since the question had opened counted, so the second click of a double click on the window on top could answer a question under it. "Load from file…" for a private key now opens RAK's own file dialog for this reason; it refuses files over 1 MiB.
- A tab in its own window is now locked like the main window: while the vault is locked, it shows only a note. Before, the tab menu could still be reached with the keyboard, and an open dialog stayed readable.
- When the vault locks while RAK is just reloading it, for example after a colleague's save, all windows now stay locked. Before, a late answer could show a window as unlocked, with its terminals usable. The vault itself stayed locked.
- Terminal: RAK's page gets the text on the clipboard only while its window is active and the vault is unlocked. Before, a script in the page could read it at any time, also in the background and while the vault was locked. If a paste gets nothing because the window was not active, the terminal now says so.
- Closing a window opened with "Open in new window" by its title bar now ends its connection, its recording and its running file transfers. Before, the connection stayed open without anything showing it until RAK ended or the server hung up, and an RDP or VNC server could still replace the text on your clipboard.
- Closing a tab while RAK is still busy saving the vault no longer lets its connection start afterwards. Before, that connection stayed open without a tab until RAK ended or the server hung up.
- Session recording: a server can no longer crash RAK's window, or fill the disk with a few KB of output, by having the same lines recorded over and over. A recording now takes a limited amount of text for each byte the server sends, more than ordinary output needs. Where something is missing, the recording says so in one line: `[lines left out]`.
- Session recording: sh, bash, dash and zsh now stop with an error at the first line of a recording. Before, a session name or a recorded line could run as a command if the recording folder was one whose files a shell runs at login. The first line now reads `(RAK – Remote Army Knife …) – session recording`.
- Session recording: RAK starts no new recording while the vault is locked, also when it locks while you choose the folder. Recordings that already run go on.
- Windows: when RAK's page names a vault, export or import file that you did not choose, RAK now refuses it by comparing the text and no longer looks it up on the disk. Before, looking it up could already sign in to another computer with your Windows account, also while the vault was locked.
- Linux: RAK no longer looks through old `rak-update-…` folders in `/tmp` at every start. RAK never creates them on Linux, and on some systems a folder prepared by another account could end RAK at each start.
- Updates: GitHub Actions now signs the list of release files that RAK checks before it installs an update. Before, it was signed on the maintainer's own PC, and the release key was never on GitHub. Now the key is stored there in a protected environment that only the signing job can read, and only after the maintainer has approved that release. The consequence: someone who takes over the maintainer's GitHub account, or steals an access token with the maintainer's rights, could now ship an update that RAK installs; before, that alone was not enough. A stolen token without those rights cannot approve a release, and the reserve key stays off GitHub. What RAK checks before it installs an update has not changed.
- Verify a download: the instructions have a second step, which checks that the commit a file was built from is on `main`. Before, a pass showed only the repository, the workflow and the version tag, and a tag alone does not show that the maintainer set it.

### Fixes

- Terminal: much output at once no longer loses single characters such as dashes, typographic quotes or some Chinese and Japanese characters. RAK 1.9.4 cut the output into pieces, also in the middle of a character. The same characters were missing in session recordings. Very rarely one can still get lost where the network cuts the output.
- SSH: with a stored password, a tab no longer stays at "Connecting" for ever when a server that offers only keyboard-interactive login asks for more than the password, for example a one-time code. RAK now asks you for the code, or for everything if the server asks for password and code together.
- SSH: when a server has rejected an answer to its own questions (keyboard-interactive), for example a one-time code, and then ends the connection, RAK now says "Login failed". Before, it reported a protocol error.
- File tab: delete, rename and new folder apply to the folder they were opened in, also when another folder finishes loading meanwhile. The question before deleting now names the folder and the first files.
- File tab: the end of a delete, rename, new folder or upload no longer takes you back to a folder you have left or stops the opening of another one.
- File tab: the message of a failed delete stays on screen. Before, it disappeared as soon as the folder was listed again.
- File tab, servers without SFTP: "Overwrite" on a link to a folder now ends with an error message before the file is sent. Before, the file landed in that folder under a hidden name, and RAK reported success.
- Session recording: an SSH or Telnet server that sends faster than the disk can write no longer fills the memory; it now waits until the lines are written. A serial line cannot be made to wait, so there the lines still wait in memory.
- VNC: after "Cancel" in the warning about an unencrypted connection, the tab says "Not connected." instead of showing the error of an earlier attempt.
- IPv6 addresses stand in square brackets before the port in the status bar, the login prompt, the warnings and the questions about new or changed keys and certificates. RAK now also accepts an IPv6 address in square brackets as the host of a session.
- A late answer after a lock no longer leaves a note or a save question of the closed vault for the next unlock.

## 1.9.4 – 2026-12-23

### Security

- RDP: text you copy after leaving RAK or locking the vault no longer reaches a server that keeps RAK waiting. RAK checked the focus and the vault first, but read the clipboard only once the server had taken the data before it or had finished resizing the desktop. Now RAK offers and sends only the text it found right after the check, and only while that text is still on the clipboard.
- RDP: closing a tab ends the connection within about a second even if the server stops reading or does not finish resizing the desktop. Before, the connection and its picture (up to 256 MB) stayed until the server went on or hung up.
- RDP: a server that sends a flood of tiny messages no longer keeps one of the threads that all tabs share busy without a break.
- VNC: a server that keeps sending screen updates but stops reading what RAK sends can no longer fill the memory. Before, every update waited in a queue, even an empty one of 4 bytes, and took about four times that in memory. Now RAK only remembers that updates came.
- VNC: closing a tab ends the connection, and its SSH tunnel, normally within a second, even if the VNC server stops reading or sends without a pause. Before, such a connection stayed open until the server read on or hung up, or for minutes while RAK worked through what it had received, and text from the server could still replace your clipboard. It now also ends when such a server breaks the protocol, and when RAK can no longer send.
- VNC: text you copy after leaving RAK or locking the vault no longer reaches a server that delays reading. RAK checked the focus and the vault first, but read the clipboard only when the server took the data before it. Now the text is read right after the check.
- VNC over SSH: RAK builds the tunnel through exactly the SSH session it checked. Before, a vault file written by another program could contain a second session with the same id, and RAK sent the stored VNC password through that one without asking.
- VNC over SSH: saving the VNC session in the editor, or "save password" after signing in, no longer confirms a jump session whose host, port or user somebody else changed. Before, another port or a new password was enough, and the stored VNC password went through the changed jump server without a question. RAK now asks once, also when the first password is stored for a colleague's VNC session that uses a jump session, in the editor or after signing in. The tunnel list in the editor shows user, host and port of each SSH session.
- RAK's own question windows (trust a host key or certificate, send a stored password, delete, import, restore, install an update, open a link) no longer say yes to Enter or Space. A server decides when the question about its key or certificate appears, so an Enter meant for a terminal could trust it for the whole team. Enter, Space, Escape and closing the window now never mean yes; click the button, or move to it with Tab. A yes in the first one and a half seconds does not count either (Tab and Enter typed in a terminal would give one): RAK then shows the question again. The windows have a third button, "Schließen", which also means no.
- SSH, Telnet, serial, RDP and VNC: when a login finishes while a dialog is open, the tab no longer takes the keyboard. Before, the server could choose that moment, and the rest of a password you were typing in the dialog (for example "Change master password" or the session editor) went to the server; an RDP or VNC tab also offered your clipboard. A terminal now gets the keyboard when the last dialog is closed, if its tab is still the active one; an RDP or VNC tab needs a click, because its focus also offers your clipboard.
- Terminal: more plain links ask first and show the real address, because the server can make another address appear in their place: links that are partly scrolled out of view or under the text cursor, links with characters outside ASCII or with a second address in them (`https://a.example/https://b.example`), links after a bidi control on the same line, links that are not drawn in their place in the line because the text before them is narrower or wider on screen (soft hyphens, for example), links that other text of the line covers or could cover (combining marks right next to them or piled up on a character), links at the end of a full or almost full line when the text goes on in the next line after a line break, and every link while the server holds the screen back (synchronized output). Before, a Ctrl+click on `https://bank.example/login` could open another host without a question. Other links shown in full still open at once, apart from two more cases below (a link that has just changed, and a wrapped one with a line that reads like another address).
- RDP and Hyper-V console: RAK no longer signs in to a server whose CredSSP version is from before March 2018 (CVE-2018-0886) and says so. With such a version, someone in the middle whose certificate you accepted could misuse the sign-in for other services in your name. Windows servers without the updates since March 2018 have to be updated before RAK can connect to them; Windows' own client refuses them as well.
- RDP and Hyper-V console: a server that cuts off its last sign-in message can no longer make a tab wait for ever with "Connecting". RAK now shows an error.
- RDP and Hyper-V console: a server whose certificate you accepted, and that answers the sign-in with something else, can no longer fill the memory for up to a minute. RAK ends the attempt at once.
- RDP and Hyper-V console with Kerberos: a cut-off answer of the Kerberos server can no longer make a tab wait for ever with "Connecting". RAK signs in with NTLM instead, as after any other answer it cannot use.
- RDP: a server that sends a screen update in pieces without an end can no longer use up the memory. RAK ends the session once the pieces are 64 MB larger than the uncompressed picture.
- RDP: a server can no longer keep RAK busy for minutes with one small message that asks for the whole picture to be drawn a thousand times. RAK ends the session if a message has more than 134 million pixels, twice the largest desktop, and also if the server draws with surface commands, which RAK does not offer. Between large updates the other tabs have their turn.
- VNC: a server that changes or moves the whole picture over and over with a few bytes no longer keeps one of the threads that all tabs share busy for long stretches. RAK now lets the other tabs have their turn after every two 4K pictures, and each such change takes a fifth of the time and no longer twice the memory of the picture.
- File tab: deleting a folder could also delete files outside it. On servers without SFTP (the SCP fallback), anyone who could create a symbolic link in that folder could make RAK take a path such as `../../other` for an entry of the folder, and RAK deleted whatever your login may delete there. RAK now ignores entries whose name contains a path, over SFTP as well.
- File tab: when someone else on the server replaces a folder by a symbolic link while RAK is deleting it, RAK now stops with a message. Before, it went on deleting behind the link. Over SFTP this needs a server that follows links when asked for a path (OpenSSH on Linux and macOS does, the OpenSSH server built into Windows does not), and a very short gap remains (see "Known limits" in the security model). Without SFTP the server now deletes the folder with one command; it goes on past files your login may not delete, and RAK reports the error at the end.
- Change log: a formula in a name can no longer get into Excel or LibreOffice through the CSV export. RAK only protected the start of a value. Where the system separates lists with commas (for example English regions), Excel split it at a comma or line break inside, and LibreOffice read a formula behind an invisible NUL character. The CSV now has a `'` before a `=`, `+`, `-` or `@` after a comma or semicolon too, and spaces instead of line breaks, tabs and other control characters. The JSON export keeps the values unchanged.
- Windows 10: a file named like a device with a space before the extension (`COM3 .txt`, `NUL .txt`) is saved as `_COM3 .txt` when you download it from a server, like `COM3.txt` already was. Before, its content could have gone to that serial or printer port.
- macOS and Linux: a new session recording can be read only by you. Before, other accounts on the computer could read it when the recording folder was one they can open, such as a shared folder or one you had chosen, or one that passes its access list on to new files (macOS). Recordings made before keep their permissions; if you share a recording folder with other accounts on purpose, give them access to the files yourself.
- Team vault: a huge file put in place of the vault on the share can no longer fill the memory of every PC that has the vault open. A pipe there (macOS and Linux) no longer blocks RAK either. RAK reads vault files, backups and copies of at most 256 MiB (2,000 sessions with a full change log take about 25 MB) and refuses a save that would exceed that. A file on the share that RAK cannot take over (damaged, another master password, put back) is read three times and then only when it changes, no longer every 3 seconds.
- Windows Hello and Touch ID: if a colleague changed the master password and you then unlocked by typing the new one, the key for the old password stayed set up on your computer. Someone who knew the old password and could still write to the share could put a file made with it in the vault's place, and Windows Hello or Touch ID opened it without a password. RAK now refuses such a file, and turns Windows Hello or Touch ID off (with a note) as soon as you unlock or reload the vault with a new password. Forgetting the stored state of a vault file turns it off as well.
- Change log: a forged "check acknowledged" entry can no longer hide a change to an entry your PC has already seen. Someone with the master password could write such an entry first and then rewrite the old one without a warning, and an entry whose warning you had acknowledged could be rewritten again unnoticed. Each PC now keeps its own acknowledgements, in its local settings. After this update a warning you acknowledged earlier appears once more; press "Warning seen" again.
- Change log: once you had acknowledged a warning, RAK no longer noticed when someone with the master password deleted the oldest entries and wrote a "pruned" entry for it that left fewer than 1,000 entries, which RAK itself never does. The warning now appears in that case too.
- Team vault: a huge file, a link or a pipe that someone puts at the place of the write lock (`<vault>.writing`) no longer makes RAK hang and use gigabytes of memory at the next save. During that time the vault could not lock either, neither on idle nor when the screen locked. RAK now reads at most 4 KB of a plain file there; anything else counts as a lock left behind, which RAK takes over after 30 seconds. Only a folder there has to be removed by hand. The message that the vault is being saved elsewhere shows at most 128 characters of the holder's name.
- SSH terminal, file tab and VNC over SSH: closing a tab now ends the connection within about a second, even if the SSH server stops reading, sends without a pause or does not finish a key exchange. Before, such a connection stayed open until the server went on or hung up. What you typed last is still sent if the server takes it right away.
- SSH: closing a tab while it is still connecting, or an attempt that runs into the time limit, now ends the attempt as well, also within about a second. Before, a server could go on with the first key exchange, and RAK could then ask whether to trust its key although the tab was already closed.
- SSH terminal: a server can no longer fill the memory by asking the terminal for its status over and over without reading the answers, which the terminal gives on its own. RAK now ends the session when more than about 65,000 inputs or 64 MB of text wait for the server. A large paste to a slow server still goes through up to that size.
- SSH: RAK refuses every channel that a server tries to open. RAK does not use remote port, agent or X11 forwarding, but accepted such channels without a limit, and each one took memory. RAK ends the session if a server tries more than 100 times.
- File tab: a server that makes up folder after folder can no longer fill the memory when you download or delete a folder. RAK limited each listing and the depth, but not the whole tree, which a download reads before the first file. A download now ends with a message, before it saves anything, if there are more than 1,000,000 files and folders or their paths take more than 256 MB together; download the subfolders one by one then. Deleting counts only the listings of the folders RAK is in the middle of, so large folders can still be deleted in one go.
- Telnet: closing a tab ends the connection within about a second even if the server does not read. Before, the connection stayed, and a server that read on later still got everything that was waiting, such as the rest of a long paste. Input the server does not take within that second is now dropped.
- Serial console: a device that keeps asking the terminal something (its type or the cursor position, for example) but does not take the answers can no longer fill the memory. RAK now stops reading from the device while 8 MB of input wait to be sent, and reads on once they are sent.
- RDP and VNC: a program that hangs while it owns the clipboard no longer freezes the other tabs. Other programs hand over a copied text only when somebody reads it, and RAK waited for that on one of the threads that all tabs share. A server could cause it at any time by asking for the text or by sending one. RAK now uses the clipboard on a separate thread, one per connection. An RDP server that asks for your text gets no text if the clipboard does not answer within 30 seconds. If the server sends several texts meanwhile, only the last one is copied.
- RDP and VNC: RAK now checks the focus and the vault again after it has read the clipboard. With a slow program the text it got could have been copied after you had left RAK or locked the vault. The text also has to be on the clipboard still after this check, so that one you copied and replaced in another program meanwhile does not go out when you are back in RAK by then.
- Pasting into a terminal and "Copy password" no longer hold up other tabs either while such a program hangs, and give up after 10 seconds. A password that gets to the clipboard later than that, or only after you have locked the vault, is cleared at once. If clearing a copied password hangs, that no longer keeps RAK from clearing the next one.
- VNC: a password you copy from the vault no longer reaches the server when the VNC tab looks at the clipboard in the very moment the password gets there or is cleared. Before, RAK did not recognise the password for that instant and could send it like any other text. RDP looks at the clipboard twice, so there this needed the same password copied again at that instant; it is closed as well.
- Serial (macOS and Linux): RAK asks in its own native question before it uses a port that is not in its list of ports, and names the path and the device behind it. Before, it opened any path the page named, so a compromised page could have made RAK open another terminal window of yours. A yes counts for this port on this PC; a terminal named by its number (`/dev/pts/3`) is asked about at every connect, because another program gets that number later. Files, folders, pipes, devices outside `/dev` and names without their full path are refused; a link to a device in `/dev` still works, for example one made by `socat`. A port saved before this update asks once if it is not in the list, for example a name under `/dev/serial/by-id` or a Bluetooth port such as `/dev/rfcomm0`. A port in the list never asks, and nothing changes on Windows.
- Linux AppImage: the documentation now says how to start it on a computer shared with other people. With `--appimage-extract-and-run` the AppImage's start program, which is not part of RAK's code, unpacks RAK into the temporary folder all accounts share, where another account could interfere with the files. Use the `.deb`, or install FUSE 2 and start the AppImage normally; the normal start is not affected.
- Team vault: a colleague can no longer swap the known SSH host key or RDP certificate of a server unnoticed when your session has no stored password or key: one that signs in with an SSH agent or a password you type, or the jump session of a VNC session. RAK compared the key in the vault with the one your PC had trusted only for sessions with a stored secret; for all others it accepted whatever key the vault named. Now each PC remembers the key it last trusted at the host and port of a session, and asks before a session there accepts another one, with both fingerprints and who changed it. Changing or replacing the session in the vault does not make it forget, nor does moving the vault file to another path. A quick connect still goes by the keys in the vault alone. After this update nothing is asked at first: RAK remembers a key from the next connection on.
- Session recording: a colleague who can edit the shared vault can no longer choose unnoticed where recordings of your sessions are written. Before, RAK used the recording folder in the vault without a question, also one on a mapped network drive that others can read. Now RAK asks once for each session and folder in a window of its own that shows the folder and who changed the session last. The connection does not wait for the answer: until you agree, RAK records to the default folder of your PC, and then moves the running recording. A folder you set in the session editor on this PC counts as confirmed, a mapped drive (`Z:\`) included. After this update RAK asks once for each session that has a folder of its own, also if you set it yourself; to be asked again after a "no", save the session in the editor.
- Session editor: saving a form that is out of date no longer confirms a host, user, jump host or recording folder that a colleague had set and you did not touch. Before, RAK compared your form only with the vault at the moment of saving, so a value that had changed again meanwhile counted as typed by you, and the stored password could go there without a question. RAK now goes by what the editor showed when it opened. What you type yourself is confirmed as before, without an extra question. An SSH tunnel you pick for a VNC session counts as the list showed it: if a colleague points it to another server before you save, RAK asks before it sends the VNC password.
- Deleting a known host key now makes this PC forget it, and the next connection asks as for a new host. Before, a session with a stored password or key went on trusting the deleted key on this PC without a question. Other PCs that already trusted the key ask only when the host shows another one.
- Terminal: a plain link opens at once only if its lines have looked the same for a second before you press the mouse button, and until you release it. Before, a server could replace the text at the last moment, so a Ctrl+click opened another address than the one you had aimed at, without a question. RAK now asks first and shows the real address. This also happens when you click within a second after the link appeared or the terminal scrolled, or while something else on the same line keeps changing.
- Terminal: a link that is wrapped over several lines asks first if one of the lines after the first starts like the address of another host without `https://`, for example `bank.example/login`, `192.168.1.10/admin` or `localhost:8080`. Before, a Ctrl+click there opened the link's real address without a question. Ordinary long links, such as documentation, download and sign-in links, still open at once. A link also asks if the line break is inside its host name and one of the two parts reads like another host, for example `https://bank.com` at the end of the line and `munity/login` in the next one.
- Terminal: a few bytes from a server can no longer freeze RAK's window, with all its tabs, for minutes or use gigabytes of memory. The terminal carried out some control sequences as often as the server asked (repeat a character, insert or delete lines, scroll, tabs, colour lists, hyperlinks); RAK now stops where the screen would look the same anyway, takes output in small pieces so that you can still work and close the tab, and sends the terminal's answers together. Of the hyperlinks in a tab, only the newest stay clickable once their addresses take more than about 10 MB.
- Session recording: when a server moves the cursor inside a line longer than the screen, the part that has left the screen is no longer written again each time. Before, a few bytes could make the recording grow by megabytes this way.
- Session recording: a stored password is now also masked where the recording cuts a long line in the middle of it. Before, both parts of the password could be written, for example when you moved up and down in a long command line in a shell, or when a full-screen program showed the password over the end of a line. A password that you changed while recording is now masked whole, also when it contains the old one.
- The questions whether to convert a vault for team use or for a newer RAK, and whether to write your state back over an older vault file, no longer say yes to an Enter typed for something else. "Yes" had the focus, so a second Enter, or holding it a little longer when you saved, converted the vault for the whole team, and an Enter typed in a terminal could answer when the question came up meanwhile. "Decide later" has the focus now.

### Changed

- RDP: the session no longer ends when the server sends a beep, an input method status or a status message while it prepares the session. RAK ignores them.
- RDP: a server message for the resizing of the desktop that is over the size limit now closes only that channel, so the desktop size stays as it is. Before, it ended the session.
- Kerberos: without a server in the settings, RAK now follows the priority, weight and (on Windows, where it always used 88) the port of the Kerberos servers in DNS.
- VNC over SSH: when a colleague changed the key of the jump server in the vault, the VNC tab now shows both fingerprints and who changed it, and lets you trust the new key, like an SSH tab. Before, it only said that the server key has changed.
- The question before a known host key is deleted now says that another PC that already trusted this key asks again only when the host shows another one.

### Fixes

- VNC: a tab no longer says "connected" when the server ends the session right after the sign-in. SSH and file tabs now also always report the start of a session before its end.
- RDP: the session no longer ends when the server uses the clipboard, or another channel, while it resizes the desktop. RAK handles such messages as usual.
- Session recording: the last lines of a session are no longer missing. The recording stopped as soon as RAK learned that the session had ended, which could be before the last output was on the screen. It now stops after that output, also when you end the session from the tab menu.
- Session recording: a recording that starts with the session now also has its first lines. RAK took them only once the file was open, so a greeting could be missing. A session that ended before that left an empty recording that went on, also with the next session in the same tab, until you stopped it or closed the tab.
- Telnet: a long paste no longer gets stuck for good when the server echoes it. RAK stopped reading while more than 256 KB of input waited to be sent, but such a server takes the rest of a paste only once its echo has been read. A paste of any length now goes through; the limit still holds for the answers RAK and the terminal give a server on their own.
- Telnet: when a server drops the connection while many such answers wait for it, the tab now says at once that the session ended. Before, it said "connected" until you pressed a key.
- Team vault: after a colleague changed the master password and you continued with the new one, changes by colleagues appear within seconds again. Before, nothing arrived until your own next save.
- Session editor: when the serial port of this PC could not be saved, the editor stayed open but dropped what you changed after that. The next save now keeps it.
- RDP: a changed certificate you trust while connecting without the stored password (because a colleague changed the user of the session) is remembered. Before, RAK asked about it at every connection until you agreed to the change.
- VNC: a quick connection started with Enter shows its "Unencrypted VNC connection" question again. The same key press closed it at once, and the tab said "Not connected". A stored VNC session opened with Enter from the search field did the same, and so did Telnet when Enter was held down.
- All dialogs: Enter or Space that still belongs to the press that opened the dialog no longer presses the button that has the focus, also while the key is held down. Held down on a button, Enter presses it once and not again and again.
- Holding Enter in the search field opens one connection, no longer a new one with every repeat of the key.
- All dialogs can be used with the keyboard alone. The keyboard is in the dialog as soon as it opens, Tab stays in it, and Escape closes it. Before, some dialogs (settings, credentials, known hosts, change log, serial port, session list export) could open with the keyboard still in the terminal behind them: Tab and Escape went to the server or the device, and the serial port dialog could not be reached at all. A terminal that had the keyboard when such a dialog opened gets it back.
- Escape closes only the dialog on top, and no longer cancels a dialog that waits in another tab.
- Input methods (Chinese, Japanese and Korean, for example): Escape and Enter that only end or confirm a word no longer close the dialog or the search bar of the terminal, open a connection from the search field or go to the path typed in the file tab.
- Windows and Linux: the menus of the menu bar open with Enter, Space and the click of a screen reader.
- "Copy password": every password you copy stays on the clipboard for its full 30 seconds. Before, RAK cleared a second one already when the 30 seconds of the first were over.
- Linux: text you copy on an RDP or VNC server can now also be pasted on a desktop without a clipboard manager that takes over texts (X11 and XWayland). Before, it was gone from the clipboard right away.

### Libraries

- New versions of IronRDP (connector 0.14, session 0.15 and the releases of its other parts that belong to them), sspi 0.24 (NTLM and Kerberos sign-in for RDP and the Hyper-V console) and picky-krb 0.13. RAK uses the published releases of sspi, picky and winscard again instead of its own patched copies.

### Development

- CI: the dependency audit (`cargo audit`, `cargo deny`, `npm audit`) runs daily instead of weekly.

## 1.9.3 – 2026-12-22

### Security

- macOS and Linux: an RDP or VNC tab no longer offers your clipboard to the server while another program has the focus. RAK kept checking the clipboard after you switched away, so text copied in the other program, such as a password, was offered (RDP) or sent (VNC) within a second. RAK now checks only while its window has the focus and the vault is unlocked. Text that is still on the clipboard when you return to the tab is shared as before.
- RDP: the server can no longer read your clipboard while the RDP tab has no focus. A server could ask for the clipboard again at any time (a repeated "monitor ready") and got whatever text was copied since, also in other programs. Now only the text on the clipboard when the connection starts and text copied while the tab has focus are offered. A server that delays its first "monitor ready" gets nothing copied after the connection started either.
- VNC, SSH, Telnet, serial and RDP: a server that sends a flood of tiny messages can no longer freeze RAK and fill the memory. RAK now also limits how many messages wait for the window, not only how many bytes.
- RDP: messages the server sends in pieces are limited in size. Before, a server you signed in to could make RAK use gigabytes of memory until it closed. Clipboard text over 64 MiB from the server now ends the session.
- A password copied from the vault is cleared from the clipboard even if another program holds the clipboard at that moment: RAK tries again for about a second, and until it is gone never offers it to an RDP or VNC server.
- File tab: with several RAK windows open, files dropped on one window could be uploaded by a file tab in another window, to a different server. A drop now belongs to its window.
- SSH login prompts: a prompt from the server now waits while another dialog is open. Before, it could take the keyboard while you typed a password there. The heading names the connection, and the server's own texts are marked as such, filtered and limited in length.
- VNC over SSH: if the host, port or user of the jump session changes, for example through an import, RAK asks before it uses the stored VNC password. After this update RAK asks once for each VNC session that uses a jump session and a stored password.
- macOS: another user account on the same Mac could keep RAK from starting. Starting a second copy by hand (`open -n`) now shows the "already running" message instead of bringing the first window to the front.
- Terminal: a plain link in the text whose address is partly hidden (concealed text, or text in about the colour of its background) now asks first and shows the real address, like an OSC 8 link. The same applies to every plain link once the server has changed the terminal's colours. Other links shown in full still open at once.
- The translation library i18next is updated to 27.2.13 (GHSA-8wxj-2q28-5gvw). RAK uses none of the affected options; no way to exploit it in RAK is known.

## 1.9.2 – 2026-12-20

Not published. Its changes are in 1.9.3.

## 1.9.1 – 2026-12-19

### Security

- File tab: a directory listing now stops after 100,000 entries or 16 MiB with a message. Before, an SSH server that never ended a listing (SFTP or the SCP fallback) made RAK use more and more memory until every tab closed without locking the vault. For SFTP listings RAK opens a second channel on the same SSH connection; a server that allows only one channel per connection can no longer list folders over SFTP.
- Exporting sessions (XML) stops with a message when folders are nested more than 32 levels deep, the limit the import already had. Before, a team vault with thousands of nested folders made the export crash RAK.
- The vault also stays locked when the screen locks or the computer sleeps before an unlock starts checking the password, for example while a vault on a slow network share is looked up or while Windows Hello or Touch ID asks. Before, such a lock was lost and the unlock opened the vault behind the lock screen.
- macOS and Linux: a session's own recording folder under `/net` or `/Network` (automounted network shares) or with `..` in it is refused, like network paths on Windows. Folders on mounted drives such as `/Volumes/...` keep working.
- Windows: a serial port name must be a device name such as `COM3`; a network path is refused.

## 1.9.0 – 2026-12-18

### Development

- CI: coverage reports, a weekly fuzzing run with three new fuzz targets (update manifest, Apple Screen Sharing sign-in, Kerberos replies), a Windows end-to-end smoke test, pinned runner images and fewer duplicate crate versions.
- Code: `service.rs` and `commands.rs` split into modules per area, no bare `unwrap()` in production code (clippy denies new ones), `cargo fmt`, ESLint and Prettier checked in `npm run lint` and `npm run check`; `.git-blame-ignore-revs` hides the formatting commits.

### New

- Linux (x86_64): RAK runs on current desktop distributions with WebKitGTK 4.1, as a `.deb` package and as an AppImage, on GNOME and KDE, X11 and Wayland.
  - The vault locks when the screen locks, when another user takes over the screen, and before the computer sleeps (systemd-logind).
  - A copied password stays pasteable until RAK clears it after 30 seconds, on lock or on exit, and is marked for clipboard managers to skip (KDE Klipper honours it).
  - Settings live in `~/.config/RAK`, readable only by you. Recordings go to your documents folder.
  - Serial ports `/dev/ttyUSB*`, `/dev/ttyACM*` and `/dev/ttyS*`; without access RAK explains the `dialout` group.
  - Ping says when the system does not allow ICMP and checks the TCP port at once, without a lost ping.
  - Updates: RAK shows the new version and the signed SHA-256 of the AppImage or `.deb` and opens the release page; it does not install updates itself on Linux.
- Releases contain `RAK_<version>_x64.AppImage`, `RAK_<version>_x64.deb`, `SHA256SUMS-linux.txt` and `sbom-rust-linux.cdx.json`, all with a build provenance attestation. RAK 1.4 to 1.8 ignore the Linux files in the update manifest.
- Unlock the vault with Windows Hello (face, fingerprint or PIN) or Touch ID. Opt-in per computer and per vault under Settings; the master password is needed to turn it on and always keeps working. Changing the master password (also by a colleague) turns it off. On macOS Touch ID confirms the user, but the key is kept in the login keychain and is not bound to Touch ID while RAK is not signed with a Developer ID.

### Vault

- Unlocking, reloading and changing the master password no longer freeze the window: the slow password check now runs in the background while connections and the rest of RAK keep working.
- Saving a vault now retries for up to about 2 seconds when a virus scanner or a sync client such as OneDrive briefly blocks the file, instead of failing at once. A save that lands from another computer during that wait is still detected and never overwritten.
- Creating a vault, "Save as copy" and exports no longer overwrite a file that appears at the target path at the same moment.
- If RAK's settings file (`settings.json`) is damaged or partly unreadable, RAK now keeps a copy (`settings.json.broken-<time>`) and says so on the unlock screen: the rollback protection and the connection targets confirmed on this PC have been reset. A vault opens only after you confirm the notice.

### Security

- Trusting a new SSH host key (terminal, SFTP/SCP, VNC tunnel) or a new or changed RDP/Hyper-V certificate is now asked only in a window of RAK itself, showing host, port, key type and the whole fingerprint. The question in the page is gone, so a compromised page can no longer accept an unknown host key or certificate. Only one such window is open at a time, and while RAK is locked nothing is trusted. Like RAK's other own confirmations, the window is in German and English.

- The content security policy no longer allows inline styles (`style-src 'self'`); terminal colours and fonts keep working.
- Terminal: every paste now goes through the same cleaning and the question before a multi-line paste. Before, Ctrl+Shift+V on Windows and Linux also let the web view paste the text once more unchecked, and Shift+Insert and the middle mouse button (Linux) skipped both.
- A session's own recording folder must be on a local drive. A network path (`\\server\share`) is refused, also when a colleague wrote it into a team vault: on Windows merely checking such a folder signed in to that server with your Windows account. A refused folder falls back to the default recording folder.
- The vault now also locks when the screen locks or the computer sleeps while an unlock is still checking the password; before, the unlock finished afterwards and left the vault open.
- RDP: a desktop size above 8192 pixels per side (or 0) sent by the server, also later in the session, now ends the connection. Before, a hostile server could make RAK reserve up to 16 GiB, and when that failed every tab closed without locking the vault.

### Fixed

- RDP: fitting the remote desktop to the tab size works again (1.8.1 had ironrdp-displaycontrol 0.11, which ironrdp-session 0.13 does not find).
- The window for a changed RDP certificate showed the fingerprints cut short; it now shows them whole.

## 1.8.1 – 2026-12-16

### Libraries

- russh 0.66 for SSH and SFTP. The same key exchange, cipher, MAC and host key algorithms as before are offered; ECDSA host keys and passphrase-protected keys (including PuTTY .ppk) keep working.
- Tauri 2.13.1, tokio 1.54.2, rustls 0.23.49, rcgen 0.14.12 and windows-sys 0.101.
- New versions of IronRDP (display control 0.11 and patch releases of its other parts), picky-krb, picky-asn1-der and num-bigint 0.5.

## 1.8.0 – 2026-12-14

### New

- Ping: right-click a session to watch whether its host answers (ICMP, or TCP to the session's port when ICMP is blocked), with a live chart in its own tab.
  - One check per second. The tab shows whether the host is reachable and since when, the last response time, a chart of the last 60 checks, sent and lost counts with Min/Ø/Max, and a table of the results.
  - After three ICMP checks without an answer, RAK checks the session's port over TCP instead and says so ("via TCP 22"). Every 30 seconds it tries ICMP again. A port that refuses the connection counts as an answer: the host is reachable.
  - The tab bar shows a green or red dot and the last response time, so you can see the state from another tab. Pause stops the checks; closing the tab ends them.
  - Needs no admin rights and starts no other program. Not offered for serial sessions and for VNC through an SSH tunnel; for Hyper-V it checks the Hyper-V host.

## 1.7.4 – 2026-12-14

### Security

- p521 is updated to 0.14.1 (with ecdsa 0.17.1). The old version could leak a private P-521 key when it signs long prehashes (RUSTSEC-2026-0662).

### Fixes

- If a colleague changed the master password of a vault without team features, saving now asks for the new password instead of reporting a conflict.
- Changing the master password now records who wrote the vault and when, like any other save.
- An import that changes nothing no longer writes the vault and no longer adds an import entry to the change log.
- When RAK repairs a vault that was put back to an older state on its own, it now shows the same notices as after a save: restored records, and a vault converted to the newer format.
- The change log window no longer shows the list for an older filter when an answer arrives late while you type.

## 1.7.3 – 2026-12-09

### Security

- serde_json is updated to 1.0.157. Older versions could skip JSON validation, overflow the stack on crafted nested input, or produce an error message that is not valid UTF-8 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659). RAK reads JSON from the update server and from `settings.json`.

### Libraries

- Tauri 2.13, the core and its JavaScript API together.
- New versions of rustls, picky-krb, md-5, sha2, rcgen and the Tauri dialog and file system plugins.
- serde 1.0.229 was withdrawn by its authors and is replaced by 1.0.230.

## 1.7.2 – 2026-12-05

### Security

- RAK no longer writes through a symbolic link placed at a vault's lock file (`<vault>.lock`). Anybody who could write to the shared folder could make RAK overwrite a file of whoever unlocks the vault, again every 5 minutes. The lock is now written like the vault, through a temp file and a rename, and a link in its place never counts as a lock.
- RAK checks the lock file's content before showing it: it reads only the first 4 KiB, a time from the year 2100 on counts as none, and the PC name loses hidden characters and is cut at 64 characters. A forged time no longer leaves the window empty after unlocking.

## 1.7.1 – 2026-12-04

### Fixes

- A vault lock left behind by a PC that is switched off or crashed no longer says the vault is open there. RAK now writes the time into the lock and renews it every 5 minutes. A lock older than 15 minutes shows only "Last opened on <PC> at <time>". A lock from RAK 1.7 or older still warns, with the time it was written.

## 1.7.0 – 2026-12-03

### Windows ARM64 and Apple Silicon

- Windows 11 on ARM is now native: MSI installers in five languages and a portable ZIP for ARM64, built and tested on GitHub's ARM64 runners.
- macOS is Apple Silicon only (arm64 DMG, macOS 11 or newer). **Intel Macs stay on 1.6.1**, the last version for them.
- **Macs on RAK 1.6:** RAK shows only a link to this release. Download the arm64 DMG by hand once; from then on RAK updates itself.
- The updater picks the file for the PC's own CPU. An x64 RAK 1.7 or newer on an ARM64 PC switches to the ARM64 version with its next update, and the ARM64 installer replaces the x64 one. RAK 1.4 to 1.6 only ever see the x64 Windows files: on an ARM64 PC they first update to x64 1.7, or you install the ARM64 MSI by hand right away.

### Updates

- The time of the last check is saved only after a check that did not fail.
- Old update downloads in the TEMP folder are cleaned up.
- Portable copies show the name of the ZIP and its signed SHA-256.
- The About dialog marks a test build.

### Appearance

- On Windows, RAK has a Windows 11 look: new colours and surfaces, and dialog buttons in a footer band at the bottom.
- On macOS, RAK has a Mac look. The real macOS menu bar carries RAK's menus (File, Session, View and so on) with the usual shortcuts: ⌘L locks, ⌘⇧B shows or hides the sidebar and ⌘, opens Settings. The title bar is an overlay with the traffic lights on top of a 52 px toolbar holding the sidebar button, New session, Connect and Lock. The start, unlock and create screens and detached tab windows have a 28 px strip you can drag the window by.
- A test build shows "TEST-BUILD" in the toolbar, or in the strip on screens without a toolbar.
- New setting "Appearance" in Settings, under Language: System, Light or Dark. It is saved on this PC only (in the local settings, not in the vault) and applies at once, in the main window and in detached windows.
- Tick boxes are now switches. Six dropdowns are now segmented choices: RDP colour depth, VNC quality, and the serial parity, stop bits, flow control and line ending. Two confirmations stay tick boxes: the "no recovery key" acknowledgement when creating a vault, and "apply to all" in the file transfer conflict dialog.

### Security

- RAK now runs only once per data folder. A second start brings the open window to the front instead of overwriting the first one's settings.
- Links in terminal output open only through the core. A link with its own target (OSC 8) always asks first and shows the real address; plain links in the text open directly.
- Deleting a known host key and trusting a changed RDP certificate now ask in a native dialog. Native dialogs belong to the window that asked, show international host names in their `xn--` form, and show fingerprints cleaned and cut to length.

### Fixes

- A hand-edited `settings.json` no longer costs all settings: a wrong field falls back alone, and a file RAK cannot read at all is kept as `settings.broken.json`. A file with a BOM is read.
- A `settings.json` that RAK cannot open (for example, while another program holds it) is no longer overwritten with default settings. RAK keeps the file as it is until the next start, and changes in the settings dialog are reported as not saved.
- The serial port of this PC is tried even when Windows does not list it, and RAK asks only once when it is not found.
- A team vault no longer retries a write-back on every poll after you declined the upgrade, and no longer asks the format 4 question twice.
- The audit log's retention plan is checked again after the question, and an acknowledged break in the log stays acknowledged after old entries are pruned.
- Export: folder cycles are kept, only values that can be imported again are written, and a hard link to the vault is refused.
- A name made only of invisible characters can no longer be saved, and such a name from before is exported as "(ohne Namen)".

### Texts

- All German texts now address you formally (Sie).
- "Restore from backup" shows the time of the backup in local time and in UTC, the same as the question that follows.

### Releases

- A release has 20 files in three groups (Windows x64, Windows ARM64, macOS), each with a build provenance attestation, plus the signed update manifest.
- `npm run release:finish -- <version>` now runs on macOS as well as on Windows. It is a Node script with the same checks as before (attestations, checksums, signing with `rak-sign`, publishing only after "ja"); the PowerShell version is gone. The signing key file `~/.rak-release/update-key.enc` can live on a Mac.

## 1.6.1 – 2026-12-03

### Serial console

- The session editor of a serial session has a "Serial port on this PC" list: it shows the port this PC uses and lets you change it. Until now the port could only be picked on the first connect and not changed afterwards. "Ask when connecting" keeps the old behaviour; a saved port whose adapter is unplugged is shown as "not connected". As before, the port is saved only on this PC, never in the vault.

## 1.6.0 – 2026-12-02

Serial console, Apple Screen Sharing, Hyper-V console and Kerberos for RDP (plan 14). Releases are built and attested by GitHub Actions, and dependency warnings arrive on their own (plan 15).

> **Vault format 5:** a vault is written as format 5 only when it holds a serial or Hyper-V session, a VM id or serial line settings. Otherwise it stays at format 4. RAK 1.6 opens formats 1 to 5. RAK 1.5 and 1.5.1 open formats up to 4; a format 5 vault shows "This vault was created by a newer version…", and RAK 1.5.1 offers "Update now…" on its unlock screen. RAK 1.4 and older cannot open formats 4 or 5.

### Serial console

- New session type for serial ports, shown in the terminal with the existing recording. The tree shows the line settings, for example "9600 8N1".
- The port is stored per PC, never in the vault; a port picker lists the available ports. The same vault on another PC asks for the port.
- The tab menu has "Break" (300 ms) and "Send password".

### Apple Screen Sharing

- VNC security type 30: VNC sessions have a user field, and the password prompt asks for the user too. If a session has no user, or the Mac offers only type 2, RAK uses type 2.
- Existing VNC sessions can change: if the server offers both types 2 and 30 and the session, or its stored login entry, has a user name, RAK now uses type 30 and sends the stored password as the Mac account password. To keep the classic VNC password, remove the user name from the session or the entry.
- The password is protected against eavesdroppers. The picture is not encrypted, so the SSH tunnel hint stays.

### Hyper-V console

- RDP to the host on port 2179 with a Preconnection PDU carrying the VM GUID. The editor shows `Get-VM | Select-Object Name, Id` with a copy button.
- The certificate is confirmed once per host. A wrong password shows the usual message plus a hint about the Hyper-V-Administratoren group.
- Only the basic console is supported, not the enhanced session.

### Kerberos for RDP and Hyper-V

- Used only when the user has a domain and the host is a name. The domain controller comes from the per-PC setting "Kerberos-Server" or from DNS SRV.
- If the domain controller is unreachable, or Kerberos fails for any reason other than a rejected login, RAK retries with NTLM on a fresh connection pinned to the same certificate. If the domain controller rejects the login, RAK shows that error and does not try NTLM.

### Supply chain

- Release files are built by GitHub Actions from a tagged commit of `main` and each of the 12 files gets a build provenance attestation. Check a download with `gh attestation verify <file> --repo rensda/remote-army-knife`; see "Verify a download" in the README. RAK 1.6.0 is the first release built this way. Releases up to 1.5.1 and releases made by the emergency local build have no attestation.
- The update signature stays local: the key never reaches GitHub. CI only creates a draft; `npm run release:finish -- <version>` verifies every attestation and checksum, signs and publishes after your "ja".
- `npm run check` runs on Windows and macOS for every push to `main` and every pull request. A weekly audit (`cargo audit`, `cargo deny`, `npm audit`) opens an issue labelled `security-audit`, and Dependabot proposes updates for cargo, npm and GitHub Actions.
- Rust 1.100.1 and the build tools (tauri-cli 2.13.0, cargo-audit 0.23.0, cargo-deny 0.22.2, cargo-cyclonedx 0.5.10) are pinned.
- New `SECURITY.md`: report vulnerabilities privately through the Security tab.

### Not yet verified on real hardware

- The serial console on macOS (`/dev/cu.*` ports, Break) has not been tried with a real USB serial adapter on a Mac. On Windows it has (console, input and output, Break, unplugging during a session).

## 1.5.1 – 2026-12-02

Updates are reachable before unlocking. Vaults and settings are unchanged.

### Updates

- The unlock screen now offers updates. If the vault was saved by a newer RAK ("This vault was created by a newer version…"), an "Update now…" button appears right below the message. If the start check found a newer version, the screen shows "Version … available" with "View". "Check for updates…" is always there next to "Open other vault…" and "Create new vault…". Before, the updater was reachable only after unlocking, so a vault raised to a newer format by a colleague left no way to update from RAK.
- The checks are the same as before: signed file list, no downgrade, confirmation in a window of RAK, size and SHA-256 of the download. With no vault unlocked, the installation has nothing to lock or save.

> **Coming from 1.4:** RAK 1.4 has no such button. If 1.4 shows "This vault was created by a newer version…", unlock another vault and use Help → "Check for updates…", or download 1.5.1 from the release page.

## 1.5.0 – 2026-12-02

Folder tree, change log and XML import/export (plan 13). **The vault format changes to 4: update everyone in the team to 1.5 first.**

> **Team upgrade:** every save in 1.5 writes format 4 (team and personal vaults). RAK 1.4 and older then refuse the vault with "This vault was created by a newer version of Remote Army Knife. Please update." RAK 1.5 opens formats 1 to 3. A team vault below format 4 asks once before the first save (also before writing your state back, restoring a backup or changing the master password); if you decline, nothing is written and the change waits.

### Sidebar

- A button at the left of the tab row shows and hides the session tree; Ctrl+Shift+B (⌘⇧B on macOS) does the same. The shortcut does not act while a terminal, RDP or VNC tab has the keyboard focus (like Ctrl+L, Ctrl+T, Ctrl+W); the button always works. RAK remembers the state.

### Favorites folder

- A personal "Favoriten" folder at the top of the tree lists your favourites, shown when there is at least one. Dropping a session on it makes it a favourite.
- Collapsed folders are remembered per team vault on this PC (local settings, not in the vault), also across locking, switching vaults and restarts.

### Folder icons and colours

- 10 icons and 8 colours per folder, stored in the vault and shared with the team. Right-click a folder → "Symbol und Farbe…" or use the folder dialog. Unknown values from a later version are kept on save.

### Change log

- File → "Änderungsprotokoll…": who changed what and when (folders, sessions, credentials, known hosts and vault events), with filters (user, period, and a text filter over names, users, actions and field names) and CSV/JSON export. Secrets appear only as "changed".
- "Verlauf…" in a session's context menu shows that session's history only, also from before a rename; its export holds only that session.
- After a save converts a vault to format 4 (also a personal vault, which converts without asking, or after changing the master password), the status bar says for 10 seconds that older RAK versions can no longer open it.
- Hash chain inside the encrypted vault. Each PC remembers the newest entry it has seen and warns (dialog and status bar) if one it saw was rewritten or deleted; "Hinweis gesehen" (native confirmation) acknowledges it for this PC.
- Retention: 730 days and 50,000 entries by default, at least 90 days and 1,000 entries; lowering asks in a window of RAK and is logged ("Aufbewahrung…"). Pruning works in batches and never leaves fewer than 1,000 entries; age counts from the team's newest entry, not from one PC's clock.
- Limits: `user@PC` is self-reported; someone with the master password can forge new entries or fake a plausible pruning (one that keeps at least 1,000 entries). Detected is deleting or rewriting entries this PC already saw.
- Measured with a full log (50,000 entries) and 2,000 sessions: the vault file is about 16.5 MiB and one save takes about 0.17 s on a local disk (details in `docs/superpowers/spikes/2026-12-01-plan13-acceptance.md`). On a network share each save transfers that file.

### XML import and export

- File → "Sitzungsliste exportieren/importieren…", and "Diesen Ordner exportieren…" / "In diesen Ordner importieren…" in the folder menu. Preview with line-numbered errors, two modes (merge, or sync that also deletes what the file lacks, after a native confirmation; the confirmation also appears when stored passwords or keys would be removed).
- No secrets in the file, but it is a map of the network (RAK shows a hint). Strict reader: no DOCTYPE, limits 10 MiB / 20,000 sessions / 5,000 folders / depth 32, unknown attributes are errors.
- An import never confirms a target: the next connect asks, as for a colleague's change.
- Exports never overwrite the open vault, its `.bak` or its lock file, and the save dialogs propose an `.xml`/`.csv`/`.json` name.

### Changed

- The question before sending stored credentials to a new target now says "Zugangsdaten" instead of "Passwort" (it covers keys and central credentials too).

### Notes

- The French, Spanish, Italian and English texts of the new strings were written without a native-speaker check.

## 1.4.0 – 2026-12-01

Updates from inside RAK (plan 12). Vaults and settings are unchanged.

> **Coming from 1.3:** RAK 1.3 has no updater, so 1.4.0 is installed by hand once on every PC and Mac. The first update RAK offers itself is 1.4.1.

### Updates

- **Check for updates:** Help → "Check for updates…" asks GitHub for the latest release. The dialog shows "RAK is up to date (version …)", or the new version with its date and what's new, with "Install now" (or "Open download page") and "Later".
- **Check on start:** about 10 seconds after the start, in the background and at most once every 12 hours. A newer version shows as "Version … available" with "View" in the status bar; nothing pops up, and errors stay silent. It can be switched off in the Settings ("Check for updates on start"; on by default).
- **What is sent:** a normal HTTPS request to GitHub with the user agent `RAK-Updater/<version>`. No cookie, no login, no user or computer name. GitHub sees the IP address, like for any website. Only GitHub hosts are contacted, at most 5 redirects, each checked.
- **Signed releases only:** each release carries a file list, `update-manifest.json`, with the size and SHA-256 of every file and the release notes, signed with an Ed25519 release key that never leaves the maintainer's PC. RAK verifies it against the two public keys built in (release and reserve). A newer release without a valid signature is reported as "The new version could not be verified." and never installed. The signed version must equal the release tag and be newer than the running one (no downgrade). The notes shown come from the signed list, not from the GitHub page.
- **Install:** "Install now" confirms in a window of RAK itself. RAK downloads the file (at most 200 MiB) into a fresh temporary folder, with progress and "Cancel", and checks size and SHA-256; a mismatch deletes the file and starts nothing. On Windows it starts the MSI in the UI language (else English); Windows asks for administrator rights as usual. The file stays locked against changes until the installer has it. RAK then locks the vault (unsaved changes go to the recovery copy), closes all connections and quits. On macOS RAK opens the DMG in Finder and quits; drag Remote Army Knife to Applications.
- **Portable version:** shows the new version and opens the download page only.

### Release process

- **`rak-sign`** (`tools/rak-sign`): creates the encrypted signing keys (Argon2id + XChaCha20-Poly1305; passwords only from the terminal), builds and signs `update-manifest.json` from `dist-release/<v>/` and `dist-release/<v>-macos/` (`npm run release:sign -- <v>`), and verifies a release folder. Before signing it shows the DMG's SHA-256 and signs only after "ja", so a DMG swapped on the way from the Mac is never signed.
- `release-macos.sh` prints `DMG SHA-256: <hash>  RAK_<v>_universal.dmg` at the end, for that comparison.
- **Test build:** the cargo feature `update-test` uses a local test server (`scripts/update-test-server.mjs`) and worthless test keys, and marks the window title and About dialog with "TEST-BUILD (Updates)". `release.ps1` and `release-macos.sh` refuse to build when anything mentions `update-test` or `RAK_UPDATE_TEST_URL` is set.

### Security (macOS)

- **Hardened Runtime is required:** the app was already signed with it (Tauri's default), so the dynamic loader ignores `DYLD_*` variables and only loads libraries signed like the app. The setting is now explicit, and the release check refuses a DMG whose app lacks it or has an entitlement that weakens it again (debugger access, `DYLD_*` variables, foreign libraries, unsigned or JIT memory).
- **Loader variables removed at start:** `DYLD_*` and `__XPC_*` variables are removed from RAK's environment, so they reach neither processes RAK starts nor WebKit's helper processes. This is the macOS counterpart to removing `WEBVIEW2_*` on Windows.
- Checked, nothing to change: user settings (`defaults`, command-line arguments) do not switch on WebKit's developer tools or Web Inspector in RAK. The release build never enables them, and the app has no debugger entitlement.

### Documentation

- README: "Updates" (start check, setting, what is sent, verification, portable, coming from 1.3) and "Release signing (maintainers)".

## 1.3.0 – 2026-11-30

Security hardening (plan 10). Existing vaults of every format still open; there is no new file format.

> **Team vaults:** the rollback protection only takes full effect once everyone in the team runs 1.3. RAK 1.2 does not check the file's state.

### Security

- **Rollback protection:** each PC remembers the newest state of every vault file it has seen. A file that is older (an old copy or snapshot put back on the share) is never taken over or merged. With the vault open, RAK says so and offers "Meinen Stand zurückschreiben" (writes your state back so the others accept it) or "Später entscheiden". If a colleague repairs the file meanwhile (writes it back or restores it), RAK takes it over by itself and closes the message; changes you made while waiting are merged as in a normal save. When opening, you can still open it deliberately ("Trotzdem öffnen und diesen Stand übernehmen"). A file that uses an earlier master password is not opened, and RAK points to the restore. The only way past that is deliberate: "Gemerkten Stand dieser Datei vergessen" (forget the remembered state of this file), which RAK confirms in a window of its own; the next open is then a first contact.
- **Restore from backup:** File → "Aus Sicherung wiederherstellen…" asks for the backup's password and shows its revision, date, writer and number of sessions before anything changes. The restored vault keeps the current master password, and the other PCs take it as the newest state. A backup of another vault is refused.
- **Master password minimum:** a new or changed master password needs at least 12 characters (and "good" strength in the dialog). Existing weak passwords still unlock; RAK shows a hint "Das Master-Passwort ist schwach – bitte ändern" with a "Passwort ändern" button.
- **Stored passwords only to confirmed targets:** a stored password, key or credential entry is only sent to a target this PC has confirmed. Sessions a colleague adds or changes (host, port, protocol, user, or the entry used) ask once: "Senden und merken", "Ohne gespeichertes Passwort verbinden" or "Abbrechen". Choosing the second never sends the secret, not even through Telnet "send password". Existing sessions count as confirmed when you first open the vault with 1.3. Your own changes do not ask: a save confirms the target only if the session is new, it was already confirmed on this PC, or the save itself changes the target (compared after normalization, so spaces or hidden characters around a colleague's host or user name do not count as a change). This protects you when you edit something else in a colleague's session, such as the notes; it does not protect against a compromised page (see "Native confirmations"). The question shows host names in full, so the end of a long name (where it really points) is never cut off. A changed SSH host key that came from the vault shows who changed it and can be trusted once.
- **Vault file paths only from RAK's own dialogs:** opening, creating, exporting and saving a copy use file dialogs of RAK's core; the page can no longer name any path of its own.
- **Native confirmations:** five steps ask in a window of RAK itself before they happen: forgetting a remembered vault state, opening an older file, restoring a backup, trusting a changed SSH/SFTP host key, and confirming a target. A compromised page cannot do these five alone. It can still do what the page offers anyway: show or copy a stored password, edit a session (a target changed in the editor counts as confirmed on this PC, so saving to another target and back also confirms a colleague's target), write your state back after a rollback, and accept a changed RDP certificate or an unknown host key (those questions belong to the page). Texts in these windows and questions drop invisible and line-breaking characters.
- **WebView2 environment:** `WEBVIEW2_*` environment variables (browser arguments, runtime and profile folders) are removed at start. A fixed runtime folder under Program Files or Program Files (x86) is kept; the Windows folder does not count, because users can write below it.
- **Narrower event rights:** the page can no longer send arbitrary events.

### Improvements

- **Credentials without a user name:** a central credential entry may have a password only, for example for VNC. The session's own user name is used where needed.

### Documentation

- README: share permissions for the team only (never "Everyone"), how rollback protection works, and the native confirmations.

## 1.2.1 – 2026-11-30

Windows and macOS are released together from now on, with the same version.

### Fixes

- **Session tree:** "Delete" and "Rename…" in the right-click menu acted on the row selected before instead of the one right-clicked, so the confirmation could name the wrong session. They now act on the clicked row.
- **Terminal paste:** text for the terminal is read by the core instead of the web view. On macOS ⌘V and right-click used to show an extra "Paste" bubble before anything was pasted; now they paste right away (multi-line text still asks first).

### macOS

First macOS version, with the same features and the same version number as Windows (1.2.0 was released for Windows only).

- **Universal DMG** for Apple silicon and Intel (macOS 11 or newer), ad-hoc signed, not notarized. First start: right-click → Open, or System Settings → Privacy & Security → "Open Anyway".
- **Mac shortcuts with ⌘:** ⌘L lock, ⌘T search, ⌘W close tab, ⌃Tab / ⌃⇧Tab switch tab, ⌘+/−/0 and ⌘+mouse wheel zoom, ⌘-click on links. In the terminal ⌘C (with a selection), ⌘V and ⌘F; Ctrl+C still goes to the server.
- **Mac-style ⌘ in RDP and VNC:** ⌘C/V/X/A/Z/F act as Ctrl+C/V/X/A/Z/F, ⌘ alone opens the Start menu, ⌃⌥⌦ sends Ctrl+Alt+Del.
- **Vault locks** on screen lock (⌃⌘Q), fast user switching and sleep.
- **Concealed clipboard:** "Copy password" stays out of clipboard history tools.
- **Native app menu:** RAK (About, Hide, Quit), Edit and Window; it follows the UI language.
- **Team vault:** the writer shown in conflicts and recorded for each change is "user@computer", using the Mac login name and the computer name from System Settings → General → Sharing. The `.lock` file names that computer.
- Settings in `~/Library/Application Support/RAK`, session recordings in `~/Documents/RAK/Logs`.
- **⌘Tab in RDP/VNC:** switching apps with ⌘Tab does not send the Windows key to the server; ⌘ alone still opens the Start menu.
- **Updating from the DMG:** quit RAK first (⌘Q). While it is running, Finder silently refuses to replace it.

## 1.2.0 – 2026-11-30

### Team vault on a network drive

Several people can now use one vault on a shared folder (SMB share, mapped drive) at the same time.

- **Live reload:** while unlocked, RAK checks the vault file every 3 seconds. A session a colleague adds or changes shows up without reopening the vault. Open tabs keep running.
- **No lost changes:** saves are merged per record (session, folder, credential, known host) against what you last loaded. Different records changed at the same time are both kept.
- **Conflict dialog:** if you and a colleague changed the same record, RAK lists it with the name of the other writer and lets you pick "my version" or "their version" per record, or for all. An open session editor is checked the same way, so a colleague's change is never overwritten silently.
- **Write lock:** a short `.writing` file next to the vault keeps two saves from overlapping. A lock older than 30 seconds (crashed PC) is removed; if it is busy, RAK offers "Try again".
- **Personal values stay personal:** favorite, saved font size and the Telnet warning confirmation are stored in your local settings, not in the shared vault. The font size field in the session editor stays a team default.
- **Who changed what:** the vault records who saved last (`user@PC`) and who changed each record, shown in the conflict dialog.
- **Master password changed by a colleague:** RAK asks for the new password; until then your changes stay in memory.
- **Format version 3:** on the first save with 1.2 RAK asks once whether to convert the vault for team use. Everyone in the team needs RAK 1.2 once the vault is converted; RAK 1.1 and 1.0 refuse it with a clear message instead of dropping the new data. Answer "No" to save that one change the 1.1 way; RAK asks again the next time the vault is opened. New vaults are team vaults from the start.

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
