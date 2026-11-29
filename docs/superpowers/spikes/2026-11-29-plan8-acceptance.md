# Abnahme Plan 8 – Anmeldedaten, Tab-Menü, Aufzeichnung, Zoom (RAK 1.1.0)

**Branch:** `feat/credentials` · **Start:** `npm run dev` (Entwicklungs-Build)

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` | ✔ grün (Clippy, alle Rust-Tests, Smoke-Fuzzing, Audits, Vitest 309, tsc) |
| Abschlussprüfung des Branches (frischer Reviewer) | 3 kritische + 3 wichtige Funde (Aufzeichnung, Zusammenführen) behoben, je mit Test; Rekorder jetzt gegen echtes xterm getestet |

## Abnahme durch den Auftraggeber

Vorher eine Kopie des Tresors anlegen (Datei → Sicherungskopie exportieren). Ein Tresor mit zentralen Einträgen lässt sich mit RAK 1.0.0 nicht mehr öffnen.

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | Extras → Anmeldedaten… → Neuer Eintrag (Name, Benutzer, Passwort) → Speichern | Eintrag in der Liste, „Verwendet von 0“. | |
| 2 | Zwei Sessions bearbeiten, Reiter „Anmeldung“: Dropdown „Anmeldedaten“ → Eintrag wählen → Speichern | Benutzer- und Passwortfeld verschwinden; „Benutzername: …“ steht da. Im Dialog: „Verwendet von 2“. | |
| 3 | Passwort im Eintrag ändern, dann beide Sessions verbinden | Beide verbinden mit dem neuen Passwort. | |
| 4 | Neuen Eintrag mit gleichem Benutzer und Passwort wie ein vorhandener anlegen | Hinweis „gibt es schon als …“ mit „verwenden“ / „trotzdem speichern“. | |
| 5 | „Gleiche Anmeldedaten suchen“ bei Sessions mit gleichem eigenem Passwort → Namen geben → Zusammenfassen | Neuer Eintrag; die Sessions nutzen ihn und verbinden weiter. | |
| 6 | Rechtsklick auf einen SSH-, einen RDP- und einen VNC-Tab | Menü mit Sitzung beenden, Erneut verbinden, (RDP/VNC) Strg+Alt+Entf senden, Duplizieren, Session bearbeiten, Schließen, Andere Tabs schließen. | |
| 7 | „Sitzung beenden“ → „Erneut verbinden“ | Tab bleibt, „Sitzung beendet“, verbindet neu. | |
| 8 | RDP: „Strg+Alt+Entf senden“ | Windows-Sicherheitsbildschirm erscheint. | |
| 9 | SSH: „Aufzeichnung starten“, ein paar Befehle, „Aufzeichnung beenden“ | Roter Punkt im Tab, Statuszeile „● Aufzeichnung: …“. Datei in `Dokumente\RAK\Logs`, Name `Host_Datum_Uhrzeit.txt`, lesbarer Text mit Kopf und Ende. | |
| 10 | Session mit „Sitzung aufzeichnen“ (Erweitert) verbinden | Aufzeichnung startet automatisch. | |
| 11 | Telnet-Gerät mit gespeichertem Passwort: „Passwort senden“ während der Aufzeichnung | Im Log steht `********`, nicht das Passwort. | |
| 12 | Strg + Mausrad, Strg + Plus/Minus, Strg + 0 im SSH-Tab | Schrift wird größer/kleiner, kurz „xx pt“; Strg + 0 zurück. Das übrige Fenster zoomt nicht. | |
| 13 | Tab-Menü „Schriftgröße für diese Session speichern“, Tab schließen, neu öffnen | Neue Größe bleibt. | |

## Ergebnis

_ausstehend_
