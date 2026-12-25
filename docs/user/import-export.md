# Import and export (XML)

File → "Export session list…" writes the session tree as a readable XML file; "Import session list…" reads one back. A folder's context menu has "Export this folder…" and "Import into this folder…" for one subtree. This lets you build large structures in a text editor such as Notepad and bring them in at once.

- **Never in the file:** passwords, keys, passphrases, the contents of credentials (only the credential's name), known hosts, fingerprints, favourites, personal settings. The export is still a map of your network (host names, addresses, user names), so RAK shows a hint. Keep the file safe.
- **Preview first:** before anything changes, RAK shows how many sessions are new, changed, to be deleted and unchanged, plus errors with their line numbers. With errors, nothing is imported (all or nothing).
- **Two modes:** "merge" (the default) adds and changes; what is missing from the file stays. "Sync" also deletes sessions and empty folders in the imported scope that are missing from the file (for a folder import, only inside that folder). Deleting asks again in a window of RAK itself, with the count and the first names. The same window appears when an import would remove stored passwords or keys.
- **An import never confirms a target.** If it changes host, port, protocol or user of a session with a stored secret (or its credential), or adds a session with `credential`, or changes the SSH session a VNC session with a stored secret tunnels through, or the VM of a Hyper-V session with a stored secret, RAK asks at the next connect, as it does for a colleague's change. This stops a crafted file from redirecting a stored admin password.
- If a change is still waiting to be saved, the import is refused (`import.unsaved`). Save first.

## Format reference

```xml
<?xml version="1.0" encoding="UTF-8"?>
<rak-sessions version="1">
  <folder id="..." name="Customer A" icon="company" color="blue">
    <folder name="Site Vienna" icon="site">
      <session name="core-sw01" protocol="ssh" host="10.1.0.1" port="22" user="admin" credential="Network-Admin"/>
      <session name="fw01" protocol="ssh" host="10.1.0.254" user="admin" auth="password"/>
      <session name="dc01" protocol="rdp" host="dc01.customer-a.local"/>
    </folder>
  </folder>
  <!-- comments are allowed -->
  <session name="Test lab" protocol="vnc" host="192.0.2.10" notes="view only"/>
</rak-sessions>
```

| Element | Attribute | Meaning |
|---------|-----------|---------|
| `rak-sessions` | `version` | Root element, must be `1`. |
| `folder` | `id` | Optional, written by the export. Matches exactly this folder, even if renamed or moved. |
| | `name` | Required. |
| | `icon`, `color` | Optional keys from the lists in [Folder icons](features.md#folder-icons). Missing = default. |
| `session` | `id` | Optional, written by the export. |
| | `name`, `protocol`, `host` | Required. `protocol` is `ssh`, `telnet`, `sftp`, `rdp`, `vnc` or `hyperv`. |
| | `port` | 1 to 65535. Missing = the protocol's default. |
| | `user` | Optional. |
| | `credential` | Name of a central credential in the vault. It must exist exactly once. |
| | `auth` | `none`, `agent`, `password` or `key`. Not together with `credential`. |
| | `notes` | Optional. |
| | `hyperv_vm` | Only with `hyperv`: the ID of the VM (on the host: `Get-VM \| Select-Object Name, Id`) or its name. The ID is better, names can repeat. RAK does not connect if it is missing, holds a semicolon or a hidden character, or is longer than 100 characters; the preview warns about that. |

- **Matching:** with `id`, exactly that record. Without it, folder path plus name: if exactly one session of that name is there, it is meant, otherwise a new one is created. An `id` the vault does not know counts as no `id`.
- **Login:** neither `credential` nor `auth` leaves the login of an existing session unchanged (a new session gets `none`). `auth="password"` or `"key"` only keeps a secret that already exists in that session. A file cannot set one, so otherwise it is an error ("enter it in RAK"). `auth="agent"` or `"none"` set that kind; if that removes a stored password or key, the preview says so.
- **Session options** (font size, RDP resolution, tunnels and so on) are not in the file. Existing sessions keep them; new sessions get the defaults.
- **Strict reading:** UTF-8 with or without BOM; no `<!DOCTYPE`, only the five predefined entities; at most 10 MiB, 20,000 sessions, 5,000 folders and depth 32. Unknown elements and attributes are errors with a line number, so a typo like `prot="ssh"` does not pass silently. Comments (`<!-- -->`) are allowed.
