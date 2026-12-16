**RAK – Remote Army Knife {{version}}** for Windows 10/11 (x64), Windows 11 (ARM64), macOS (Apple Silicon) and Linux (x86_64): SSH, Telnet, SCP/SFTP, RDP and VNC in one app, with an encrypted vault for your connections.

## Download (Windows x64)

| File | What it is |
|------|------------|
| `RAK_{{version}}_x64_de-DE.msi` (also `en-US`, `fr-FR`, `es-ES`, `it-IT`) | Installer in your language |
| `RAK_{{version}}_x64_portable.zip` | Unzip anywhere (also a USB stick), no installation |
| `SHA256SUMS.txt` | Checksums of the Windows x64 files |
| `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | Software bill of materials (CycloneDX) |

## Download (Windows ARM64)

For Windows 11 on ARM PCs. An x64 RAK 1.7 or newer on such a PC switches to this native version with its next update; RAK 1.4 to 1.6 first update to x64 {{version}} (or install the ARM64 MSI by hand).

| File | What it is |
|------|------------|
| `RAK_{{version}}_arm64_de-DE.msi` (also `en-US`, `fr-FR`, `es-ES`, `it-IT`) | Installer in your language |
| `RAK_{{version}}_arm64_portable.zip` | Unzip anywhere (also a USB stick), no installation |
| `SHA256SUMS-arm64.txt` | Checksums of the Windows ARM64 files |
| `sbom-rust-arm64.cdx.json` | Software bill of materials (CycloneDX) |

## Download (macOS, Apple Silicon)

| File | What it is |
|------|------------|
| `RAK_{{version}}_arm64.dmg` | Open it and drag Remote Army Knife to Applications (macOS 11 or newer) |
| `SHA256SUMS-macos.txt` | Checksums of the macOS files |
| `sbom-rust-macos.cdx.json` | Software bill of materials (CycloneDX) |

**Intel Macs:** 1.6.1 is the last version ([release 1.6.1](https://github.com/rensda/remote-army-knife/releases/tag/v1.6.1)).

## Download (Linux, x86_64)

For current desktop distributions with WebKitGTK 4.1 (for example Ubuntu 22.04 or newer and Debian 12 or newer), GNOME or KDE, X11 or Wayland. On Debian and Ubuntu prefer the `.deb`: it uses the system's WebKitGTK and gets its security updates, while the AppImage carries its own copy until the next RAK release. The AppImage needs FUSE 2 (`libfuse2`, on Ubuntu 24.04 `libfuse2t64`).

| File | What it is |
|------|------------|
| `RAK_{{version}}_x64.deb` | Package for Debian and Ubuntu: `sudo apt install ./RAK_{{version}}_x64.deb` |
| `RAK_{{version}}_x64.AppImage` | Runs without installation: `chmod +x`, then start it |
| `SHA256SUMS-linux.txt` | Checksums of the Linux files |
| `sbom-rust-linux.cdx.json` | Software bill of materials (CycloneDX) |

On Linux RAK does not install updates itself: it shows the new version, the file for this computer with its signed SHA-256, and opens this page. Serial ports need the `dialout` group (`sudo usermod -aG dialout $USER`, then log in again).

## Update signature

| File | What it is |
|------|------------|
| `update-manifest.json`, `update-manifest.json.sig` | Signed list of all files (size, SHA-256, notes) that RAK checks before installing an update |

**RAK is not code-signed.** Windows SmartScreen warns about an unknown publisher on the first start ("More info" → "Run anyway"). Check the download first:

```powershell
Get-FileHash .\RAK_{{version}}_x64_de-DE.msi -Algorithm SHA256
```

The hash must equal the line for that file in `SHA256SUMS.txt` (x64), `SHA256SUMS-arm64.txt` (ARM64), `SHA256SUMS-macos.txt` (macOS: `shasum -a 256`) or `SHA256SUMS-linux.txt` (Linux: `sha256sum -c --ignore-missing SHA256SUMS-linux.txt` in the download folder).
