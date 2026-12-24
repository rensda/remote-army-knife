# Platforms

Notes that differ per operating system. Each OS has a section of its own; add new notes (for
example sign-in with Windows Hello or Touch ID, or a new OS) to the section they belong to.

## Windows

- Supported: Windows 10/11 on x64 and Windows 11 on ARM64 (native). Files, installer languages and
  data folders: [Install](install.md).
- SmartScreen warning on the first start and the SHA-256 check: [Install](install.md#install).
- Look: Windows 11 surfaces and switches, see "Windows 11 and Mac look" in [Features](features.md).
- Updates install through the MSI; the portable version only shows the new version, see
  [Updates](updates.md).
- **Unlock with Windows Hello** (face, fingerprint or PIN): Settings → "Unlock with Windows Hello".
  Enter the master password once; Windows then asks twice (create the key, then use it).
  Afterwards the unlock screen shows a button next to the password field. It works only on this
  PC and for this vault file, and the master password always keeps working. A Hello key held in
  the PC's TPM unwraps the vault key, so the Hello PIN is then as good as the master password on
  this PC. Changing the master password (also by a colleague in a team vault) turns it off, and so
  does forgetting the stored state of the vault file ([Team vault](team-vault.md)); turn it on
  again afterwards.

## macOS

- Supported: macOS 11 or newer on Apple Silicon. Intel Macs stay on 1.6.1, see
  [Install](install.md#install).
- First start of an app that is not notarized, folder access, updating by drag and drop:
  [macOS: first start](install.md#macos-first-start).
- Shortcuts with ⌘, the native menu bar and screen lock (⌃⌘Q): see "macOS" and
  "Windows 11 and Mac look" in [Features](features.md).
- Team vault on an SMB share under `/Volumes/…`: [Team vault](team-vault.md).
- **Unlock with Touch ID:** Settings → "Unlock with Touch ID", with the master password once.
  It works only on this Mac and for this vault file; the master password always keeps working,
  and a master password change (also by a colleague) or forgetting the stored state of the vault
  file turns it off. **Limit:** RAK is not signed
  with an Apple Developer ID, so macOS does not let it bind the key to Touch ID. Touch ID confirms
  that it is you, but the key itself lies in your login keychain, protected like other keychain
  items. After an RAK update macOS may ask for your login password once before Touch ID works again.

## Linux

**Linux (x86_64)**, for current desktop distributions with WebKitGTK 4.1 (Ubuntu 22.04 or newer,
Debian 12 or newer), GNOME or KDE, X11 or Wayland.

- Debian/Ubuntu: `sudo apt install ./RAK_<version>_x64.deb` (recommended: it uses the system's
  WebKitGTK and gets its security updates).
- Other distributions: `chmod +x RAK_<version>_x64.AppImage` and start it. It needs FUSE 2
  (`libfuse2`, on Ubuntu 24.04 `libfuse2t64`) and carries its own WebKitGTK until the next RAK
  release.
- On a computer you share with other people, do not start the AppImage with
  `--appimage-extract-and-run` or `APPIMAGE_EXTRACT_AND_RUN` set. It then unpacks RAK into the
  temporary folder all accounts share (`/tmp`), where another account could interfere with the
  files. This is a limit of the AppImage start program, not of RAK. Use the `.deb`, or install FUSE 2
  and start the AppImage normally. If neither is possible, set `TMPDIR` to an existing folder that
  only you can open: the AppImage unpacks RAK there instead.
- Settings live in `~/.config/RAK` (created with mode 0700). Recordings go to
  `~/Documents/RAK/Logs` (the localized documents folder).
- Verify: `sha256sum -c --ignore-missing SHA256SUMS-linux.txt` in the download folder, and
  `gh attestation verify RAK_<version>_x64.deb --repo rensda/remote-army-knife --signer-workflow rensda/remote-army-knife/.github/workflows/release.yml --source-ref refs/tags/v<version>`,
  then check that the commit is on `main` ([Verify a download](install.md#verify-a-download), step 2).
- Updates: RAK checks for updates as on the other systems but does not install them on Linux. The
  update dialog shows the new version, the file for this computer (AppImage or .deb) with its
  signed SHA-256, and opens the release page. Download the file, compare it with `sha256sum`, and
  install it as above.
- The vault locks on screen lock, user switch and before sleep through systemd-logind.

Known limits:

- The vault locks when the screen locks only if the lock screen reports to systemd-logind; GNOME
  and KDE do. Lockers such as `i3lock`, `xscreensaver` or `slock` without `xss-lock` do not, and
  then only the auto-lock timer applies. Without logind (e.g. Alpine, Devuan without elogind) only
  the timer applies.
- Linux has no binding "keep out of clipboard history". RAK sets the hint that KDE's Klipper
  honours; some GNOME clipboard managers may still store a copied password until RAK clears the
  clipboard after 30 s.
- On X11 any program of your session can read keystrokes and the clipboard; Wayland separates
  programs.
- Serial ports need the `dialout` group: `sudo usermod -aG dialout $USER`, then log in again.
- Ping uses ICMP only if `net.ipv4.ping_group_range` includes your group
  (`sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`); otherwise RAK checks the session's
  TCP port and says so.
- Unlock with fingerprint or other biometrics is not supported on Linux.
- Some NVIDIA drivers show an empty window: start with `WEBKIT_DISABLE_DMABUF_RENDERER=1`.
- The keyboard layout for RDP is read from GNOME, KDE or the system settings when connecting.
  Dvorak, Colemak and unknown layouts leave the choice to the RDP server.
