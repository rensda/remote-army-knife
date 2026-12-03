# release:finish in Node (Mac and Windows)

Kurzdesign, 2026-12-03. René hat entschieden, die RAK-Arbeit auf dem Mac fortzusetzen; der
Signaturschlüssel kommt auf den Mac (`~/.rak-release/update-key.enc`, Passwort tippt René).

## Absicht

`npm run release:finish -- <v>` soll auf dem Mac genauso laufen wie bisher auf Windows. Heute ist
der Schritt ein PowerShell-Skript (`scripts/release-finish.ps1`) mit einem Test, der nur unter
Windows läuft.

## Ansätze

- A: `release-finish.sh` (bash) neben dem PowerShell-Skript. Zwei Kopien derselben heiklen Logik.
- **B (gewählt):** `scripts/release-finish.mjs` (Node) ersetzt das PowerShell-Skript. Node ist auf
  beiden Systemen da, JSON und SHA-256 sind eingebaut, der Test läuft in CI auf Windows und macOS.
- C: PowerShell 7 auf dem Mac. Zusätzliches Werkzeug, Windows-Pfade im Skript, Test weiter nur Windows.

## Verhalten

Gleich wie `release-finish.ps1` (dort ist jeder Schritt beschrieben): dieselben Prüfungen in
derselben Reihenfolge, dieselben deutschen Meldungen, dieselben drei Ordner
(`dist-release/<v>`, `-arm64`, `-macos`), die `rak-sign` erwartet. Nur ein exaktes „ja“ zählt.

Unterschiede, alle technisch:

- Signieren ruft `cargo run --release -p rak-sign -- sign <v>` direkt auf (kein `npm.cmd`), mit
  geerbtem Terminal, damit `rak-sign` Passwort und „ja“ selbst liest.
- Das Modul exportiert `finish(options)`; Tests geben `gh` (Befehlspräfix), `sign`, `ask` und
  `log` hinein. Die Kommandozeile setzt die echten Werte und kann nichts davon von außen umlenken.
- Fehler werfen `FinishError`; die Kommandozeile schreibt `FEHLER: …` und endet mit 1.

## Tests

`scripts/test-release-finish.mjs` übernimmt alle 27 Fälle des PowerShell-Tests (gespieltes `gh`
in Node, Wegwerf-Repos mit `url.<bare>.insteadOf`), läuft über `npm run test:scripts` auf jedem
System. Das PowerShell-Skript und sein Test werden gelöscht; README, `release.yml`-Text und
CHANGELOG nennen den neuen Aufruf.
