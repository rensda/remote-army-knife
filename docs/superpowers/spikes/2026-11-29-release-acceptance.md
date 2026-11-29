# Abnahme Release-Kandidat RAK 1.0.0

**Plan:** 7, Task 9 · **Branch:** `feat/release` · **Artefakte:** `dist-release\1.0.0\`

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` (Clippy, alle Tests, Smoke-Fuzzing, `cargo deny`, `cargo audit`, `npm audit`, Vitest, `tsc`, Skript-Tests) | ✔ grün (Vitest 246, Rust alle Testbinaries) |
| `npm run release` | ✔ 5 MSI (je ~11,2 MB), ZIP 10,6 MB, 2 SBOMs, `SHA256SUMS.txt` |
| `scripts/verify-release.ps1` | ✔ Prüfsummen, Sprachen, ZIP-Inhalt, SBOM-Lizenzen |

## Rauchtest durch den Auftraggeber

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | `RAK_1.0.0_x64_de-DE.msi` installieren | Startmenü „Remote Army Knife“ mit neuem Icon. Die App startet mit dem Fenstertitel „RAK – Remote Army Knife“. | ✔ |
| 2 | Datenordner prüfen | `%APPDATA%\RAK\settings.json` existiert; Sprache und „zuletzt geöffnet“ sind aus `%APPDATA%\RemoteManager` übernommen. | ✔ |
| 3 | Bestehenden Tresor öffnen (`.rmvault`) | Öffnet mit dem bisherigen Master-Passwort. | ✔ |
| 4 | Je eine Sitzung öffnen: SSH, SFTP, Telnet, RDP, VNC | Alle verbinden wie bisher. | ✔ |
| 5 | Sperren (Strg+L), entsperren; Auto-Sperre abwarten oder Win+L | Sperrbildschirm; danach entsperren. | ✔ |
| 6 | Über → Version | „1.0.0“ | ✔ |
| 7 | Deinstallieren (Apps & Features) | App weg, Tresor-Datei bleibt. | ✔ |
| 8 | `RAK_1.0.0_x64_portable.zip` in einen Ordner (z. B. USB-Stick) entpacken und `RAK.exe` starten | Startet. `.\data\` wird angelegt, `%APPDATA%\RAK` wird nicht verändert. | ✔ |
| 9 | Prüfsummen: `Get-FileHash <Datei> -Algorithm SHA256` gegen `SHA256SUMS.txt` | Gleich. | ✔ |
| 10 | Erster Start aus einem Download-Ordner | SmartScreen-Warnung „Unbekannter Herausgeber“ (kein Code-Signing; erwartet). | ✔ |

## Übersetzungen (Spec 10)

Die Tabelle `docs/translations.html` geht an Muttersprachler (FR, ES, IT; DE und EN prüft der Auftraggeber). Bis die Rückmeldungen eingearbeitet sind, gilt der Kandidat als „1.0.0 (Übersetzung ungeprüft)“.

## Ergebnis

Am 2026-11-29 vom Auftraggeber abgenommen: alle 10 Punkte in Ordnung. Offen bleiben die Übersetzungsprüfung durch Muttersprachler (Spec 10) und die rechtliche Prüfung des Namens; bis dahin gilt „1.0.0 (Übersetzung ungeprüft)“. Veröffentlicht ist nichts.
