# Abnahme Plan 10 – Härtung (RAK 1.3.0)

**Branch:** `feat/hardening` · **Start:** `npm run dev` (Entwicklungs-Build) oder zwei portable Kopien wie in der [Abnahme Plan 9](2026-11-29-plan9-acceptance.md)

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` (mit privatem `TEMP`/`TMP`) | ✔ grün nach den Abschluss-Korrekturen (Clippy, Rust-Tests einschließlich Smoke-Fuzzing 6/6: 675 bestanden, 0 fehlgeschlagen, 8 ignoriert [opt-in]; cargo deny, cargo audit und npm audit ohne Funde, Vitest 466 in 56 Dateien, tsc, Skript-Tests) |
| `no_secret_reaches_the_disk`, `team_vault_round_leaves_no_secret_on_the_disk`, `hardening_state_leaves_no_secret_on_the_disk` | ✔ grün. Der Test benutzt einen eigenen Temp-Ordner (sonst täuschen fremde Dateien in `%TEMP%`, z. B. Protokolle mit dem Kanarientext). Neu: `settings.json` mit Marke und bestätigtem Ziel enthält kein Geheimnis; eine in den Speicher gelegte Sicherung hinterlässt nach dem Sperren keine Kopie. Ein eingeschleustes Geheimnis im Temp-Ordner und eines in `settings.json` lassen den Test anschlagen (geprüft). |
| `shared_vault_share` (Schritte 9 bis 11: Rückfall über die Freigabe mit Zurückschreiben, Wiederherstellung aus Sicherung, Ziel-Rückfrage) | ✔ grün, Lauf des Controllers am 2026-11-30 über `\\localhost\C$\Claude Code\rak-test\Tresor-Freigabe`: alle 11 Schritte. 9a: beide Kerne lehnen die ältere Datei ab (Datei 12, Marke 13; A beim Abfragen und Speichern, B beim Öffnen). 9: „Meinen Stand zurückschreiben“ repariert die Datei, B öffnet sie. 10: Wiederherstellung aus der Sicherung, B übernimmt den Stand ohne Rückfall-Meldung. 11: Ziel-Rückfrage nach dem Hostwechsel durch B, nach der Bestätigung nicht mehr gefragt. Freigabe danach leer. |

## Vorbereitung

Wie bei Plan 9: zwei RAK-Instanzen mit getrennten Datenordnern (portabler Modus) und ein Tresor auf einer Freigabe. Vorher eine Kopie des Tresors anlegen (Datei → Sicherungskopie exportieren). Das Master-Passwort des Test-Tresors muss mindestens 12 Zeichen haben.

## Abnahme durch den Auftraggeber (Oberfläche)

Die nativen Fenster kommen vom Kern; sie lassen sich nicht automatisch testen. Texte und Dienste dahinter sind durch Tests abgedeckt.

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | Rückfall bei offenem Tresor: Rechner 1 und 2 öffnen den Tresor. Rechner 1 speichert zweimal. Auf der Freigabe die `.bak` über die Tresor-Datei kopieren | Beide Rechner zeigen „Die Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision … statt …) …“ mit „Meinen Stand zurückschreiben“ und „Später entscheiden“. Nichts wird übernommen, Speichern wird abgelehnt. „Meinen Stand zurückschreiben“ am Rechner 1 repariert die Datei; Rechner 2 übernimmt sie ohne Meldung. | _ausstehend_ |
| 2 | Rückfall beim Öffnen: Tresor sperren, ältere Datei hinlegen, öffnen | Gleicher Schlüssel: Dialog mit „Abbrechen“ und „Trotzdem öffnen und diesen Stand übernehmen“. Übernehmen zeigt zuerst das **native Fenster** (Revision, Pfad) mit „Übernehmen“ / „Abbrechen“; „Abbrechen“ öffnet nichts. | _ausstehend_ |
| 3 | Rückfall mit früherem Master-Passwort (Passwort wechseln, vorherige Datei zurücklegen, öffnen) | Text „Diese Datei verwendet ein früheres Master-Passwort. Sie wird aus Sicherheitsgründen nicht geöffnet …“, kein Passwortversuch. Der Knopf „Gemerkten Stand dieser Datei vergessen“ zeigt das **native Fenster** mit dem Pfad und „Vergessen“ / „Abbrechen“; „Abbrechen“ ändert nichts, „Vergessen“ erlaubt danach das Öffnen mit dem passenden Passwort. | _ausstehend_ |
| 4 | Aus Sicherung wiederherstellen: Datei → „Aus Sicherung wiederherstellen…“, Passwort der Sicherung, Datei im **Dialog des Kerns** wählen | Dialog zeigt Revision, Datum (UTC), Schreiber und Anzahl Sessions. „Abbrechen“ ändert nichts. „Wiederherstellen“ zeigt das **native Bestätigungsfenster**; danach ist der Inhalt ersetzt, das aktuelle Master-Passwort gilt weiter, der andere Rechner übernimmt den Stand ohne Rückfall-Meldung. Eine Sicherung eines anderen Tresors wird abgelehnt. | _ausstehend_ |
| 5 | Ziel-Rückfrage: Rechner 2 ändert den Host einer Session mit gespeichertem Passwort. Rechner 1 verbindet | Dialog „Diese Session wurde von … angelegt oder geändert: alt → neu. Gespeichertes Passwort an dieses Ziel senden?“ im Tab (nicht über der Sperre oder anderen Tabs). „Senden und merken“ zeigt das **native Fenster** (alt → neu) mit „Senden“ / „Abbrechen“; danach verbindet RAK und fragt nicht mehr. „Ohne gespeichertes Passwort verbinden“ sendet kein Geheimnis (auch nicht Telnet „Passwort senden“); „Abbrechen“ lässt den Tab getrennt. | _ausstehend_ |
| 6 | Host-Schlüssel, vom Tresor geändert: Rechner 2 ersetzt den Host-Schlüssel einer SSH-Session im Tresor, Rechner 1 verbindet | Dialog „Host-Schlüssel geändert“ mit „Geändert von …“. „Vertrauen“ zeigt das **native Fenster** mit Fingerprint und Host; „Abbrechen“ ändert nichts, der nächste Verbindungsversuch meldet den Schlüssel erneut. Nach „Vertrauen“ verbindet der nächste Versuch. | _ausstehend_ |
| 7 | Schwaches Master-Passwort: Tresor mit einem bestehenden, schwachen Passwort entsperren | In der Statusleiste: „Das Master-Passwort ist schwach – bitte ändern“ mit „Passwort ändern“; der Knopf öffnet den Dialog. Nichts ist gesperrt. Neues Passwort unter 12 Zeichen oder zu schwach: Knopf bleibt aus, Anlegen und Ändern lehnen ab. | _ausstehend_ |
| 8 | Anmelde-Eintrag ohne Benutzername (für VNC) anlegen und einer VNC-Session zuordnen | Speichern geht ohne Benutzernamen; der Editor der Session zeigt das eigene Benutzerfeld nur, wenn der Eintrag keinen hat. VNC verbindet. | _ausstehend_ |
| 9 | Pfade nur aus dem Kern: Öffnen, Anlegen, Exportieren, „Als Kopie speichern“ | Alle Dateidialoge kommen vom Kern (Filter `*.rmvault`, vorgeschlagener Name `connections.rmvault`). Eine eigene Pfadeingabe über die Entwicklerwerkzeuge wird mit „Diese Datei wurde nicht über den Dialog gewählt.“ abgelehnt. | _ausstehend_ |
| 10 | WebView2-Umgebung: vor dem Start `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222` setzen, RAK starten | Kein Debug-Port auf 9222 (`netstat -ano`). | _ausstehend_ |
| 11 | macOS: `npm run check` und Build auf `feat/hardening` am Mac | Der gehärtete Code ist bisher nur unter Windows gebaut und getestet. Auf dem MacBook: `npm run check` grün, DMG baut, Schritte 1 bis 9 sinngemäß (native Fenster, Pfade unter `/Volumes/…`). | _ausstehend_ |

## Ergebnis

_ausstehend_

- Offen vor dem Release 1.3: die Oberflächen-Abnahme (Schritte 1 bis 10 am Windows-PC) und Schritt 11 am Mac. `shared_vault_share` lief am 2026-11-30 über die Freigabe (11/11).
- Zurückgestellte Restrisiken: siehe Abschnitt „Umsetzung in 1.3“ im [Sicherheitsbericht](../security/2026-11-30-cve-and-design-review.md).
