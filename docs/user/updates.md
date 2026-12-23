# Updates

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
  the release key, whose public half is built into RAK. The version in the signed list must be newer
  than the running one (no downgrade), and every downloaded file must match its size and SHA-256
  from the list, otherwise it is deleted and nothing is started. A release that cannot be verified
  is reported as "The new version could not be verified." and never installed.
- **Who signs:** GitHub Actions signs the list. The release key is stored on GitHub in a protected
  environment that only the signing job can read, and only after the maintainer has approved that
  release. So the signature is only as safe as the maintainer's GitHub account, see "Limits".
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
  - Someone who takes over the maintainer's GitHub account, or steals an access token with the
    maintainer's rights, could approve a release and so ship an update that RAK installs. RAK cannot
    tell it from a real one. They could also withhold or delete releases, or mark an older one as
    latest ("freeze"). A stolen access token without the maintainer's rights cannot approve a release.
  - Between starting the installer (`msiexec` on Windows, `open` on macOS) and the installer reading
    the file there is a short window in which another program running as the same user could swap
    the file. On macOS there is no file lock and no quarantine flag.
  - Anyone who gets hold of the release key can sign updates. Besides the one on GitHub, the
    maintainer keeps a password-protected key file for emergencies. The reserve key is for replacing
    the release key; it is not on GitHub.
