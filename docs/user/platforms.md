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
  this PC. Changing the master password (also by a colleague in a team vault) turns it off; turn
  it on again afterwards.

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
  and a master password change (also by a colleague) turns it off. **Limit:** RAK is not signed
  with an Apple Developer ID, so macOS does not let it bind the key to Touch ID. Touch ID confirms
  that it is you, but the key itself lies in your login keychain, protected like other keychain
  items. After an RAK update macOS may ask for your login password once before Touch ID works again.

## Linux

Not released yet; the architecture is ready for it. Install steps and notes for Linux go here.
