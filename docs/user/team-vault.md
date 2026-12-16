# Team vault on a network drive

Several people can open the same vault from a shared folder (SMB share or mapped drive; on macOS an SMB share mounted under `/Volumes/…`, for example with Finder → Connect to Server) and work at the same time.

- Put the vault file on the share and open it in RAK as usual, each with the master password.
- A change by a colleague appears after at most 3 seconds. Open tabs keep running.
- Saves are merged per session, folder, credential and known host. If you both changed the same record, RAK shows a dialog and you choose whose version to keep.
- Favorites, saved font sizes, the Telnet warning confirmation, collapsed folders and the sidebar state are personal: they stay in your local settings.
- On the first save with RAK 1.2, RAK asks once to convert the vault for team use. Everyone in the team needs RAK 1.2 once the vault is converted; RAK 1.1 and older refuse to open it.
- Next to the vault RAK keeps the `.bak` copy, a `.lock` file and, briefly while saving, a `.writing` file. None of them contains secrets.
- The `.lock` file names the PC or Mac that has the vault open and the time; RAK renews it every 5 minutes while the vault stays unlocked. On unlocking, a lock renewed in the last 15 minutes shows "This vault is also open on …". An older one was left behind (a PC switched off, a crash, or a cloud sync that never removed it) and shows only "Last opened on … at …". A lock written by RAK 1.7 or older has no time and still shows the warning, with the time the file was written.
- **Share permissions:** give write access on the share to your team only, never to "Everyone" ("Jeder"). Anyone who can write there can block saving by holding the write lock, and can put an older copy of the vault in place.
- **Rollback protection (RAK 1.3):** each PC remembers the newest state of the vault it has seen. If the file on the share is older (an old copy put back, a restored snapshot), RAK does not take it over and does not merge with it. You can write your own state back ("Write my state back"), or restore a backup on purpose (File → "Restore from backup…"). A file that uses an earlier master password is not opened at all. The only way past that is deliberate: "Forget the stored state of this file", which RAK confirms in a window of its own. Use it only if the file was replaced legitimately. This only takes full effect once everyone in the team runs RAK 1.3; RAK 1.2 does not check.
- **Confirmations from RAK itself:** these steps ask in a window of RAK's core, not in the page: forgetting a remembered state, opening an older file, restoring a backup, trusting a new SSH host key or RDP certificate (first contact), trusting a changed SSH host key or RDP certificate, deleting a known host key, sending a stored password to a target a colleague (or an import) created or changed, an import that deletes sessions or removes stored passwords or keys, lowering the change-log retention, "Warning seen" in the change log, and installing an update. A compromised page cannot do these alone. It can still do what the page offers anyway: show or copy a stored password, edit a session (a target you change in the editor counts as confirmed, so a page can also confirm a colleague's target by saving twice), and write your state back after a rollback. Saving a colleague's session in the editor confirms nothing unless you change its target.

## Upgrading the team to 1.5

RAK 1.5 writes vault format 4, which holds folder icons and colours and the change log. Every save in 1.5 writes format 4, for team and personal vaults alike.

- **Update everyone in the team to 1.5 first** („Alle im Team zuerst auf 1.5 aktualisieren“). RAK 1.4 and older cannot open a format-4 vault. They show "This vault was created by a newer version of Remote Army Knife. Please update." (in German: „Dieser Tresor wurde mit einer neueren Version von Remote Army Knife erstellt. Bitte aktualisieren.“).
- A team vault still below format 4 asks once before the first 1.5 save. The same question comes before writing your state back, restoring a backup or changing the master password, and the confirmation for opening an older file mentions it. If you decline, nothing is written and the change waits (shown as unsaved in the status bar). RAK 1.5 never writes an older format that would lose icons or log entries.
- RAK 1.5 still opens vaults of format 1 to 3.
- RAK 1.4 can fetch 1.5 itself with Help → "Check for updates…". Earlier versions are installed by hand once.
