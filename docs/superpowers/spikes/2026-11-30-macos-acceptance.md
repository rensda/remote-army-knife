# Abnahme macOS-Version RAK 1.2.0

**Plan:** macOS-Port, Task 11 · **Branch:** `feature/macos` · **Artefakte:** `dist-release/1.2.0-macos/` (`npm run release:mac`)

Alle Ergebnisfelder sind für den Auftraggeber am Mac (bzw. am Windows-Rechner) auszufüllen.

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` (Mac) | ✔ grün am 2026-11-30 (Exit 0; Rust 574 bestanden, 0 fehlgeschlagen; Vitest 395/395) |

## Abnahme am Mac

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | Tresor neu anlegen, App beenden, neu öffnen; ein unter Windows erstellter Tresor öffnet ohne Fehler (falls vorhanden). | Öffnet mit dem Master-Passwort. | Ergebnis: ☑ ok ☐ Fehler, Notiz: 2026-11-30, Test-Tresor angelegt, nach Neustart geöffnet. |
| 2 | SSH gegen `localhost` (Entfernte Anmeldung in den Systemeinstellungen) mit Passwort und mit Agent (`ssh-add`). | Beide Anmeldungen gelingen. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 3 | Terminal: ⌘C/⌘V/⌘F, Ctrl+C bricht `sleep 100` ab, ⌘+/−/0, ⌘-Klick auf Link, ⌥L tippt „@“. | Alles wie beschrieben. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 4 | SFTP: Datei aus dem Finder ins Dateifenster ziehen, herunterladen, umbenennen, löschen. | Alle vier Aktionen gelingen. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 5 | Telnet- und VNC-Markierung „unverschlüsselt“ in der Statusleiste. | Markierung sichtbar. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 6 | RDP gegen einen erreichbaren Windows-Rechner: deutsche Tastatur stimmt, ⌘C/⌘V in Notepad, ⌘ allein öffnet Startmenü, ⌃⌥⌦ zeigt den Sicherheitsbildschirm, ⌥L tippt „@“. Die lokale Zwischenablage wird bei ⌘C im RDP-Tab nicht überschrieben. | Alles wie beschrieben. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 7 | VNC (z. B. macOS-Bildschirmfreigabe) mit und ohne SSH-Tunnel. | Beide Varianten verbinden. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 8 | ⌃⌘Q mit RAK im Hintergrund → Tresor gesperrt. Ruhezustand → Tresor gesperrt. | Tresor gesperrt. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 9 | „Passwort kopieren“ → nach 30 s leer; ein Zwischenablage-Verlauf (z. B. Raycast/Maccy) speichert es nicht. | Zwischenablage nach 30 s leer, nicht im Verlauf. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 10 | Sitzungsmitschnitt hat die richtige Ortszeit im Dateinamen. | Ortszeit stimmt. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 11 | ⌘Q beendet, die `.lock`-Datei neben dem Tresor ist weg. | `.lock` weg. | Ergebnis: ☑ ok ☐ Fehler, Notiz: 2026-11-30, `.lock` nach ⌘Q entfernt. |
| 12 | DMG im Finder öffnen, „Remote Army Knife.app“ nach /Programme ziehen, Rechtsklick auf „Remote Army Knife“ → Öffnen | Willkommensbildschirm erscheint. | Ergebnis: ☐ ok ☑ Fehler, Notiz: 2026-11-30, Ziehen der App auf „Applications“ im DMG-Fenster schlägt fehl (Symbol hebt sich, fällt zurück). Kopieren per `ditto` geht; App startet per Rechtsklick → Öffnen mit Willkommensbildschirm. Lokal gebaute DMG ohne Quarantäne, Gatekeeper-Dialog daher nicht geprüft. |
| 13 | ⌃⌘Q mit RAK im Vordergrund UND im Hintergrund/minimiert; schneller Benutzerwechsel; Ruhezustand | Tresor jeweils gesperrt. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 14 | RDP mit Layout Deutsch, Schweizerdeutsch, US | Layout auf dem Server stimmt jeweils. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 15 | Terminal: ⌘C/⌘V/⌘F, ⌘-Klick auf Link, ⌘+Mausrad Zoom | Alles wie beschrieben. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 16 | RDP: ⌘ allein → Startmenü; ⌘Tab weg und zurück sendet keine Windows-Taste; ⌘C/⌘V im RDP-Tab kopieren nicht zusätzlich lokal | Alles wie beschrieben. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 17 | Mac-Menü: ⌘C/⌘V im Suchfeld; „Über RAK“ öffnet Dialog; Menü wechselt Sprache mit; ⌘Q entfernt die `.lock`-Datei | Alles wie beschrieben. | Ergebnis: ☑ ok ☐ Fehler, Notiz: 2026-11-30, ⌘C/⌘V im Suchfeld, „Über RAK“, Sprachwechsel des Menüs, `.lock` nach ⌘Q weg. |
| 18 | Geteilter Tresor (1.2), Test: `RAK_SHARE_DIR="/Volumes/<freigabe>/…" cargo test --release -p remote-manager --test shared_vault_share -- --ignored --nocapture --test-threads=1` | Test grün. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 19 | Geteilter Tresor (1.2), gemischte Runde Windows + Mac gleichzeitig auf derselben Freigabe | Änderung erscheint beim anderen; „von Benutzer@Rechner“ zeigt den Mac-Namen. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 20 | Windows: `npm run check` auf dem Windows-Rechner (der Mac-Branch ändert gemeinsamen Code) | Grün. | Ergebnis: ☑ ok ☐ Fehler, Notiz: 2026-11-30 auf Windows 11 (ROG666), Stand `1cbfa02`, frischer Checkout mit `npm ci`: Clippy `-D warnings` sauber, Rust 574 bestanden / 0 fehlgeschlagen / 8 ignoriert, Smoke-Fuzzing ok, `cargo deny`/`cargo audit` ohne Funde (1591 Advisories), `npm audit` 0, Vitest 402 bestanden, tsc und Skript-Tests ok. |
| 21 | Terminal: mehrzeiligen Text kopieren, im Terminal ⌘V; danach einzeiligen Text mit ⌘V | ⌘V im Terminal fügt genau einmal ein; mehrzeiliges Einfügen fragt vorher. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
| 22 | RDP-Tab hat die Tastatur (hineingeklickt): ⌘H, dann RAK wieder öffnen; ⌘Q | ⌘Q / ⌘H funktionieren, während ein RDP-Tab die Tastatur hat. | Ergebnis: ☐ ok ☐ Fehler, Notiz: … |
