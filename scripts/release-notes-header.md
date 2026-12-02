**RAK – Remote Army Knife {{version}}** for Windows 10/11 (x64) and macOS: SSH, Telnet, SCP/SFTP, RDP and VNC in one app, with an encrypted vault for your connections.

## Download (Windows)

| File | What it is |
|------|------------|
| `RAK_{{version}}_x64_de-DE.msi` (also `en-US`, `fr-FR`, `es-ES`, `it-IT`) | Installer in your language |
| `RAK_{{version}}_x64_portable.zip` | Unzip anywhere (also a USB stick), no installation |
| `SHA256SUMS.txt` | Checksums of the Windows files |
| `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | Software bill of materials (CycloneDX) |

## Download (macOS)

| File | What it is |
|------|------------|
| `RAK_{{version}}_universal.dmg` | Apple Silicon and Intel; open it and drag Remote Army Knife to Applications |
| `SHA256SUMS-macos.txt` | Checksums of the macOS files |
| `sbom-rust-macos.cdx.json` | Software bill of materials (CycloneDX) |

## Update signature

| File | What it is |
|------|------------|
| `update-manifest.json`, `update-manifest.json.sig` | Signed list of all files (size, SHA-256, notes) that RAK checks before installing an update |

**RAK is not code-signed.** Windows SmartScreen warns about an unknown publisher on the first start ("More info" → "Run anyway"). Check the download first:

```powershell
Get-FileHash .\RAK_{{version}}_x64_de-DE.msi -Algorithm SHA256
```

The hash must equal the line for that file in `SHA256SUMS.txt`.
