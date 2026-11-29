# RAK – Remote Army Knife

A free, open-source connection manager for **SSH, Telnet, SCP/SFTP, RDP and VNC** with tabs,
in the spirit of SecureCRT. All connections, credentials and trusted host keys live in **one
encrypted vault file** (Argon2id + XChaCha20-Poly1305) protected by a master password, so you
can carry it anywhere.

- Windows first (MSI installer + portable ZIP), architecture ready for macOS/Linux
- UI languages: English, Deutsch, Français, Español, Italiano
- No telemetry, no account, no cloud

> **Status:** early development. Working: encrypted vault, session tree, tabs, **SSH terminal**
> (host-key checking, password / keyboard-interactive / OpenSSH + PuTTY keys / agent) and
> **SFTP file transfer** with SCP fallback (browse, upload by drag & drop from Explorer or by
> dialog, download, rename, delete, progress list, conflict handling) and **Telnet** (always
> marked as unencrypted, warning on first connect, stored passwords only sent on request).
> Not yet: RDP, VNC, installer.

## Design

- Design spec: [`docs/superpowers/specs/2026-11-28-remote-manager-design.md`](docs/superpowers/specs/2026-11-28-remote-manager-design.md)
- Implementation plans: [`docs/superpowers/plans/`](docs/superpowers/plans/)

## Building

Requirements: Rust (stable, MSVC toolchain), Node.js ≥ 22, Visual Studio C++ Build Tools,
`cargo install --locked tauri-cli cargo-deny`.

```sh
npm install
npm run dev     # run the app
npm run check   # all tests, licence/advisory check, type check
```

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
