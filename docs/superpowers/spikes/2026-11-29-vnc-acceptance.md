# Plan 5 – VNC: Abnahme

Stand: 2026-11-29 · Branch `feat/vnc`

## Automatisch geprüft

| Bereich | Tests |
|---|---|
| Tresor-Optionen, Tunnel-Sitzung, Zwischenablage-Geheimnis | `rm-vault`, `service::tests::vnc_*`, `clipboard::pending_tests` |
| RFB-Nachrichten, Grenzen, Teil-Lesen | `vnc::proto::tests` |
| VNC-Authentifizierung (DES) gegen unabhängige .NET-Vektoren | `vnc::auth::tests` |
| Raw, CopyRect, ZRLE inkl. feindseliger Daten (Palette, Lauflänge, zlib-Bombe) | `vnc::decode::tests` |
| Client gegen Test-Server: Sicherheit None/Passwort, 3 Versuche, RFB 3.3, Flusskontrolle, DesktopSize, QEMU-Tasten, Keysyms, Nur-Ansehen, Loslassen, Strg+Alt+Entf, Rad, Zwischenablage | `tests/vnc.rs` |
| SSH-Tunnel (direct-tcpip) inkl. Fehlerfälle und Schließen | `tests/vnc.rs::tunnel::*` |
| Tab-Zugangsdaten, Sperren | `vnc::tauri_ui::tests` |
| Oberfläche: gemeinsamer Eingabe-Hook, VncTab, Warnung, Statusleiste, Editor | Vitest |

## Opt-in-Test gegen echten Server

```powershell
$env:REAL_VNC_HOST="192.168.1.17"; $env:REAL_VNC_PORT="5900"
cargo test --manifest-path src-tauri/Cargo.toml --test vnc real_vnc -- --ignored --nocapture
```

Ergebnis gegen die Unraid-Konsole der VM `RDP-Test-WS2022` (QEMU, Sicherheit None): **bestanden**.
- Server „QEMU (RDP-Test-WS2022)“, 1280 × 800.
- Erstes vollständiges Bild empfangen.
- QEMU Extended Key Event bestätigt → physische Tastatur.

## Manueller Test (Checkliste)

| # | Prüfpunkt | Ergebnis |
|---|---|---|
| 1 | Unraid-Konsole direkt: Warnung beim ersten Mal, Bild, Maus, Tastatur, Strg+Alt+Entf/Strg+Alt+Ende, F11 | **ok** |
| 2 | Nur-Ansehen: keine Eingabe kommt an | **ok** |
| 3 | Qualität Niedrig: Bild korrekt, Farben stimmen | **ok** |
| 4 | VNC-Passwort in Unraid setzen: Abfrage, 3 Fehlversuche → Fehler, richtig mit „Speichern“ → nächstes Mal ohne Frage | **ok** |
| 5 | SSH-Tunnel über den Unraid-Server (`localhost:5900`): keine Warnung, Statusleiste „über SSH-Tunnel“ | **ok** (QEMU lauscht auf `0.0.0.0:5900`, daher `localhost` über den Tunnel) |
| 6 | Zwischenablage Text in beide Richtungen (QEMU unterstützt sie meist nicht; dann vermerken) | nicht geprüft: die Unraid-Konsole (QEMU) bietet keine RFB-Zwischenablage; automatisch gegen den Test-Server geprüft |
| 7 | Tab schließen während der Passwortfrage; VM neu starten → „Erneut verbinden“ | **ok** |
| 8 | fps mit Strg+Umschalt+F9 beim Scrollen | **ok: 132 fps** (Unraid-Konsole, Release-Build) |

## Bekannte Einschränkungen (bewusst)

- **Tastatur bei QEMU:** physische Tasten, das Layout des Gastes entscheidet (wie noVNC/virt-viewer). Ein englischer Gast tippt bei deutscher Tastatur also englische Zeichen.
- **Auflösung:** Es wird nur skaliert; der Server bestimmt die Größe.
- **SSH-Passwort des Tunnels:** Ein abgefragtes Passwort wird nicht pro Tab zwischengespeichert. Ist es nicht im Tresor, wird beim Erneut-Verbinden wieder gefragt.
