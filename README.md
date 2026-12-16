# RAK – Remote Army Knife

A free, open-source connection manager for **SSH, Telnet, serial console, SCP/SFTP, RDP, Hyper-V console and VNC** with tabs,
in the spirit of SecureCRT. All connections, credentials and trusted host keys live in **one
encrypted vault file** protected by a master password, so you can carry it anywhere.

- Windows 10/11 on x64, Windows 11 on ARM64 (native) and macOS on Apple Silicon (MSI installer, portable ZIP or DMG); the architecture is ready for Linux
- UI languages: English, Deutsch, Français, Español, Italiano
- No telemetry, no account, no cloud (the optional update check only asks GitHub for the latest version)

## Key features

- **Protocols:** SSH (host key check, keys, agent), SFTP/SCP file transfer, Telnet, serial console,
  RDP (NLA, Kerberos or NTLM), Hyper-V console and VNC, each in its own tab.
- **One encrypted vault** (Argon2id, XChaCha20-Poly1305) that locks when idle, on screen lock and on sleep, and opens with the master password or optionally Windows Hello / Touch ID.
- **Team vault** on a network share: changes are merged per record, with rollback protection.
- **Change log** of who changed what and when, inside the vault, protected by a hash chain.
- **XML import and export** of the session tree, never with passwords or keys.
- **Signed updates**, installed only after an Ed25519 signature check.
- **Session tree** with folder icons and colours, favorites, central credentials, ping, session
  recording and a native look on Windows 11 and macOS.

All features: [docs/user/features.md](docs/user/features.md).

## Download

[Latest release](https://github.com/rensda/remote-army-knife/releases/latest) (Windows 10/11 x64,
Windows 11 ARM64, macOS 11 or newer on Apple Silicon). Intel Macs stay on
[1.6.1](https://github.com/rensda/remote-army-knife/releases/tag/v1.6.1).

RAK is not code-signed and, on macOS, not notarized. Which file is yours, how to check it and how
to start it the first time: [Install](docs/user/install.md).

## Documentation

**Using RAK** ([`docs/user/`](docs/user/README.md)):
[Install](docs/user/install.md) ·
[Verify a download](docs/user/install.md#verify-a-download) ·
[Platforms](docs/user/platforms.md) ·
[Features](docs/user/features.md) ·
[Updates](docs/user/updates.md) ·
[Team vault](docs/user/team-vault.md) ·
[Change log (audit)](docs/user/audit-log.md) ·
[Import and export (XML)](docs/user/import-export.md) ·
[Security model](docs/user/security-model.md)

**Building and contributing** ([`docs/dev/`](docs/dev/README.md)):
[Contributing](CONTRIBUTING.md) ·
[Building](docs/dev/building.md) ·
[Releasing](docs/dev/releasing.md) ·
[Translations](docs/dev/translations.md) ·
[Changelog](CHANGELOG.md)

## Architecture

![RAK architecture: React frontend, Tauri IPC, Rust core with protocol modules and services, own crates and external systems](docs/architecture/architecture.png)

Source: [`docs/architecture/architecture.drawio`](docs/architecture/architecture.drawio) (open it in draw.io). After a change, `node scripts/render-architecture.mjs` writes the PNG again.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md) (a private report on GitHub, not a
public issue). What RAK protects and its known limits: [Security model](docs/user/security-model.md).

## Support and wishes

RAK is free. If it helps you, you can support it voluntarily via [PayPal](https://paypal.me/reneleitner)
(also in RAK under Help → About, with a QR code). You get nothing extra for it; RAK stays the same for everyone.

Missing a feature or found a bug? For security problems, please use [SECURITY.md](SECURITY.md) instead. Otherwise write to [rene@leitner.live](mailto:rene@leitner.live?subject=RAK%20Feature%20Request)
or use "Send a feature request" in Help → About. You can also
[open an issue](https://github.com/rensda/remote-army-knife/issues/new/choose).

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
