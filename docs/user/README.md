# RAK user guide

How to install, use and update RAK – Remote Army Knife. For building and releasing RAK, see
[`docs/dev/`](../dev/README.md).

| Page | What it covers |
|------|----------------|
| [Install](install.md) | Download, which file is yours, checksums, macOS first start, verify a download |
| [Platforms](platforms.md) | Notes per operating system (Windows, macOS, Linux) |
| [Features](features.md) | Protocols, vault, session tree, sidebar, favorites, folder icons, ping, shortcuts |
| [Updates](updates.md) | Update check, what is sent, verification, portable version, limits |
| [Team vault](team-vault.md) | One vault on a network share for a team, rollback protection, upgrading the team |
| [Change log (audit)](audit-log.md) | Who changed what and when, retention, integrity check, honest limits |
| [Import and export (XML)](import-export.md) | Session list as XML, preview, merge and sync, format reference |
| [Security model](security-model.md) | What RAK protects and how, known limits |

To report a vulnerability, see [SECURITY.md](../../SECURITY.md).

## Where new topics go

- A new feature: a line in [Features](features.md); a page of its own here when it needs more
  than a few lines, linked from the table above.
- Something that differs per operating system (install steps, system integration such as screen
  lock or sign-in with Windows Hello or Touch ID, data folders, shortcuts): the section of that OS
  in [Platforms](platforms.md). First-start steps for a new OS go into [Install](install.md) next
  to "macOS: first start".

## Screenshots (placeholder)

> **TODO: screenshots wanted.** None of the pages above has pictures yet. Take them from a release
> build with a test vault (no real host names, users or addresses), in English, light and dark
> where it matters. Store them under `docs/user/images/` and link them from the page named here.

| Wanted screenshot | For page |
|-------------------|----------|
| Unlock screen (with "Check for updates…" and "Open other vault…") | [Install](install.md), [Updates](updates.md) |
| Main window: session tree with folder icons, "Favorites" folder, an SSH tab (Windows 11) | [Features](features.md) |
| The same main window on macOS (menu bar, title bar with toolbar) | [Platforms](platforms.md) |
| Session editor (SSH, with a central credential chosen) | [Features](features.md) |
| SFTP file browser with a transfer in progress | [Features](features.md) |
| RDP tab and VNC tab | [Features](features.md) |
| Serial console: port picker and line settings | [Features](features.md) |
| Ping tab with chart and min/avg/max | [Features](features.md) |
| "Icon and colour…" dialog of a folder | [Features](features.md) |
| Sidebar hidden, with the button at the left of the tab row | [Features](features.md) |
| Team vault: conflict dialog "whose version to keep" | [Team vault](team-vault.md) |
| Rollback warning with "Write my state back" | [Team vault](team-vault.md) |
| "Change log…" dialog with filters, and the integrity warning | [Change log (audit)](audit-log.md) |
| Import preview (new, changed, deleted, errors with line numbers) | [Import and export (XML)](import-export.md) |
| Update dialog ("Install now") and the status bar hint "Version … available" | [Updates](updates.md) |
| Native confirmation window of RAK's core (for example a changed SSH host key) | [Security model](security-model.md) |
| Settings: Appearance (System, Light, Dark) | [Platforms](platforms.md) |
