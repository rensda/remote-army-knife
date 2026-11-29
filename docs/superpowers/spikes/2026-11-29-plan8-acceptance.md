# Abnahme Plan 8 – Anmeldedaten, Tab-Menü, Aufzeichnung, Zoom (RAK 1.1.0)

**Branch:** `feat/credentials` · **Start:** `npm run dev` (Entwicklungs-Build)

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` | ✔ grün (Clippy, alle Rust-Tests, Smoke-Fuzzing, Audits, Vitest 327, tsc); curve25519-dalek 5.1.0 wegen RUSTSEC-2026-0620 |
| Abschlussprüfung des Branches (frischer Reviewer) | 3 kritische + 3 wichtige Funde (Aufzeichnung, Zusammenführen) behoben, je mit Test; Rekorder jetzt gegen echtes xterm getestet |

## Abnahme durch den Auftraggeber

Vorher eine Kopie des Tresors anlegen (Datei → Sicherungskopie exportieren). Ein Tresor mit zentralen Einträgen lässt sich mit RAK 1.0.0 nicht mehr öffnen.

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | Extras → Anmeldedaten… → Neuer Eintrag (Name, Benutzer, Passwort) → Speichern | Eintrag in der Liste, „Verwendet von 0“. | ✔ vom Auftraggeber getestet |
| 2 | Zwei Sessions bearbeiten, Reiter „Anmeldung“: Dropdown „Anmeldedaten“ → Eintrag wählen → Speichern | Benutzer- und Passwortfeld verschwinden; „Benutzername: …“ steht da. Im Dialog: „Verwendet von 2“. | ✔ vom Auftraggeber getestet |
| 3 | Passwort im Eintrag ändern, dann beide Sessions verbinden | Beide verbinden mit dem neuen Passwort. | ✔ vom Auftraggeber getestet |
| 4 | Neuen Eintrag mit gleichem Benutzer und Passwort wie ein vorhandener anlegen | Hinweis „gibt es schon als …“ mit „verwenden“ / „trotzdem speichern“. | ✔ vom Auftraggeber getestet |
| 5 | „Gleiche Anmeldedaten suchen“ bei Sessions mit gleichem eigenem Passwort → Namen geben → Zusammenfassen | Neuer Eintrag; die Sessions nutzen ihn und verbinden weiter. | ✔ vom Auftraggeber getestet |
| 6 | Rechtsklick auf einen SSH-, einen RDP- und einen VNC-Tab | Menü mit Sitzung beenden, Erneut verbinden, (RDP/VNC) Strg+Alt+Entf senden, Duplizieren, Session bearbeiten, Schließen, Andere Tabs schließen. | ✔ vom Auftraggeber getestet |
| 7 | „Sitzung beenden“ → „Erneut verbinden“ | Tab bleibt, „Sitzung beendet“, verbindet neu. | ✔ vom Auftraggeber getestet |
| 8 | RDP: „Strg+Alt+Entf senden“ | Windows-Sicherheitsbildschirm erscheint. | ✔ vom Auftraggeber getestet |
| 9 | SSH: „Start Session Log“ (Ordner wählen), ein paar Befehle, „Stop Session Log“ | Roter Punkt im Tab, Statuszeile „● Session Log: …“. Datei im gewählten Ordner (Vorschlag `Dokumente\RAK\Logs`), Name `Host_Datum_Uhrzeit.txt`, lesbarer Text mit Kopf und Ende. | ✔ vom Auftraggeber getestet |
| 10 | Session mit „Session Log bei jeder Verbindung“ (Erweitert) verbinden | Aufzeichnung startet automatisch. | ✔ vom Auftraggeber getestet |
| 11 | Telnet-Gerät mit gespeichertem Passwort: „Passwort senden“ während der Aufzeichnung | Im Log steht `********`, nicht das Passwort. | ✔ vom Auftraggeber getestet |
| 12 | Strg + Mausrad, Strg + Plus/Minus, Strg + 0 im SSH-Tab | Schrift wird größer/kleiner, kurz „xx pt“; Strg + 0 zurück. Das übrige Fenster zoomt nicht. | ✔ vom Auftraggeber getestet |
| 13 | Tab-Menü „Schriftgröße für diese Session speichern“, Tab schließen, neu öffnen | Neue Größe bleibt. | ✔ vom Auftraggeber getestet |

### Änderungen aus der Abnahme

| # | Wunsch des Auftraggebers | Umsetzung | Ergebnis |
|---|--------------------------|-----------|----------|
| A1 | Werkzeugleiste über RDP/VNC entfernen | Leiste entfernt; „Vollbild (F11)“ ins Tab-Menü | ✔ vom Auftraggeber getestet |
| A2 | Beim Ändern eines Passworts warnen und alle betroffenen Sessions auflisten | Bestätigung mit Liste der Sessions | ✔ vom Auftraggeber getestet |
| A3 | „Aufzeichnung starten“ → „Start Session Log“, Ablageordner wählbar | Umbenannt; Ordnerdialog beim Start, letzte Wahl gemerkt | ✔ vom Auftraggeber getestet |
| A4 | Tabs auf andere Monitore verteilen (günstige Zwischenlösung statt Drag & Drop) | Tab-Menü „In neuem Fenster öffnen“ | ✔ vom Auftraggeber getestet |
| A5 | Direkt aus der Session-Liste in neuem Fenster verbinden | Kontextmenü „In neuem Fenster verbinden“ / „In diesem Fenster verbinden“ | ✔ vom Auftraggeber getestet |
| A6 | Session-Option „Immer in eigenem Fenster öffnen“ | Reiter Allgemein; Doppelklick, Enter, Verbinden folgen ihr | ✔ vom Auftraggeber getestet |
| A7 | Doppelter Tab im Einzelfenster (Fehler) | Behoben (StrictMode-Doppelstart); „+“ dort entfernt | ✔ vom Auftraggeber getestet |

## Ergebnis

✔ Abgenommen am 2026-11-29 („Alle anderen Punkte passen gut und habe ich getestet“, „ja das geht jetzt sehr gut“).
