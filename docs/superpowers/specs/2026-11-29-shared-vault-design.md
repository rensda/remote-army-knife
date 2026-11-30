# Geteilter Tresor auf dem Netzlaufwerk – Design (RAK 1.2)

**Stand:** 2026-11-29 · **Auftraggeber:** Projektinhaber · **Ansatz:** A (automatisch zusammenführen), vom Auftraggeber gewählt

## Absicht

Ein Team von 5 Personen legt **eine** `.rmvault`-Datei auf ein Netzlaufwerk (SMB-Freigabe) und nutzt sie gleichzeitig als gemeinsamen Tresor. Alle kennen dasselbe Master-Passwort und sehen alles; das ist ausdrücklich in Ordnung.

Der Auftraggeber verlangt vor allem: **Mechanismen, die Konflikten vorbeugen.** Wer eine Session anlegt oder ändert, soll das nicht verlieren, nur weil ein Kollege zur selben Zeit etwas anderes geändert hat, und die Kollegen sollen die Änderung sehen, ohne etwas zu tun.

## Wie es heute ist (1.1)

- Mehrere können die Datei öffnen; die Lock-Datei `<tresor>.lock` (Rechner, Prozess) erzeugt den Hinweis „Dieser Tresor ist auch auf X geöffnet“. Jeder Öffnende überschreibt sie.
- Jede Änderung schreibt sofort die ganze Datei (`UnlockedVault::save`): Hash-Vergleich mit dem Stand beim Laden, bei Abweichung `VaultError::Conflict` → Dialog „Neu laden (eigene Änderungen verwerfen)“ oder „Meine Version als Kopie speichern“. Die eigene Änderung ist danach praktisch verloren.
- Zwischen Hash-Prüfung und `rename` liegt ein Zeitfenster; zwei gleichzeitige Speichervorgänge können sich überschreiben.
- Änderungen anderer werden erst nach Neuladen sichtbar.
- Rein persönliche Dinge liegen im Tresor und lösen bei jeder Kleinigkeit einen Schreibvorgang aus: `Session.favorite`, `SessionOptions.font_size` (Tab-Menü „Schriftgröße speichern“), `SessionOptions.insecure_ack` (Telnet-Warnung bestätigt).
- Datensätze haben schon eine `id` (Uuid); Sessions, Ordner, Anmeldedaten haben `modified_ms`, bekannte Hosts `id` und `added_ms`.

## Ziele

1. **Änderungen anderer erscheinen von selbst.** Solange der Tresor entsperrt ist, prüft RAK die Datei regelmäßig und lädt einen neuen Stand im Hintergrund. Sessionbaum, Anmeldedaten-Dialog und bekannte Hosts zeigen ihn ohne Zutun. Eine unaufdringliche Zeile in der Statusleiste sagt „Tresor aktualisiert (von <Benutzer>@<Rechner>, hh:mm)“.
2. **Gleichzeitige Änderungen an verschiedenen Dingen gehen nie verloren.** Stellt RAK beim Speichern fest, dass die Datei sich geändert hat, führt es die eigene Änderung mit dem neuen Stand zusammen und speichert – ohne Rückfrage.
3. **Nur echte Konflikte werden gefragt.** Haben zwei Personen *denselben* Datensatz verschieden geändert, oder hat einer ihn gelöscht und der andere geändert, fragt RAK einmal, welche Version gilt.
4. **Kein gleichzeitiges Schreiben.** Das Schreiben selbst ist durch eine kurze Schreibsperre geschützt.
5. **Persönliches bleibt persönlich.** Favoriten, gespeicherte Schriftgröße und die Telnet-Bestätigung gehören jedem Nutzer selbst und schreiben nicht mehr in die gemeinsame Datei.

## Nicht-Ziele

- Eigene Passwörter oder Rechte pro Person, Ordner nur für bestimmte Leute.
- Gleichzeitiges Bearbeiten im selben Formular (wie Google Docs).
- Datenbank (SQLite auf Netzlaufwerken ist unzuverlässig) oder ein eigener Server.
- Sync-Dienste wie OneDrive/Dropbox gezielt unterstützen (sie erzeugen eigene Konfliktkopien). Es soll dort nicht schlechter werden als heute, mehr nicht.

## Anti-Ziele (wäre ein Fehlschlag, auch wenn es „funktioniert“)

- Eine Änderung geht still verloren.
- RAK fragt nach Konflikten, die keine sind (z. B. weil jemand anderes eine andere Session geändert hat).
- RAK wird auf einem langsamen Netzlaufwerk spürbar träge oder blockiert die Oberfläche.
- Ein Nutzer überschreibt die Datei mit einem älteren Stand.

## Randbedingungen

- Keine Netzwerkdienste, kein Server; nur Dateien auf der Freigabe.
- Sicherheitsmodell bleibt: alles Schutzwürdige verschlüsselt; nichts Geheimes in Nebendateien.
- `write_atomic` (temp + rename) und `.bak` bleiben.
- Windows/SMB: `rename` über eine bestehende Datei funktioniert; Änderungsbenachrichtigungen über SMB sind unzuverlässig → Abfragen (Polling).
- Keine schweren neuen Abhängigkeiten.

## Ansätze (betrachtet)

| | Ansatz | Abwägung | Entscheidung |
|---|---|---|---|
| A | **Automatisch zusammenführen:** Hintergrund-Neuladen, Drei-Wege-Zusammenführung pro Datensatz beim Speichern, Schreibsperre | Merkt man im Alltag kaum; mittlerer Aufwand | **gewählt** |
| B | Bearbeiten-Sperre: nur einer darf ändern | einfach; wer vergisst, blockiert alle | verworfen |
| C | Eine Datei pro Session in einem Ordner | Konflikte nur pro Session; Tresor ist keine einzelne Datei mehr, großer Formatumbau | verworfen |
| – | SQLite auf der Freigabe | auf Netzlaufwerken bekannt unzuverlässig | verworfen |

## Das Design

### 1. Hintergrund-Neuladen

- Solange entsperrt: alle **3 Sekunden** Dateigröße und Änderungszeit der Tresor-Datei lesen (billig, auch über SMB). Nur wenn sich eines davon geändert hat: Datei lesen, Hash mit dem zuletzt geladenen vergleichen, bei Abweichung entschlüsseln und als neuen Stand übernehmen.
- Das läuft im Kern (Rust), nie im UI-Thread; ein langsames Laufwerk verzögert höchstens die Aktualisierung.
- Danach Ereignis an alle Fenster (wie `vault-unlocked`), damit Baum, Dialoge und Tab-Fenster neu lesen.
- Offene Bearbeitungsdialoge (Session-Editor, Anmeldedaten) behalten ihre Eingaben; das Zusammenführen passiert beim Speichern (siehe 3).
- Verbundene Tabs laufen weiter, auch wenn ihre Session anderswo geändert oder gelöscht wurde.
- Gesperrt, nicht erreichbar (`Missing`) oder während eines eigenen Speichervorgangs: Abfrage pausiert und läuft danach weiter.
- Kann die neue Datei mit dem bekannten Passwort nicht geöffnet werden (Kollege hat das Master-Passwort geändert): Hinweis „Das Master-Passwort dieses Tresors wurde geändert“ und Eingabe des neuen Passworts; bis dahin kein Speichern (Änderungen bleiben im Speicher, wie beim heutigen `Missing`-Fall).

### 2. Schreibsperre

- Vor jedem Schreiben legt RAK exklusiv `<tresor>.writing` an (`create_new`), Inhalt: Benutzer@Rechner, Prozess, Zeit (keine Geheimnisse).
- Unter der Sperre: Datei lesen → vergleichen → ggf. zusammenführen (3) → `write_atomic` → Sperre löschen.
- Ist die Sperre belegt: alle 100 ms erneut versuchen, bis zu 5 Sekunden; danach Meldung „Tresor wird gerade von X gespeichert“ mit „Erneut versuchen“. Eine Sperre, die älter als **30 Sekunden** ist, gilt als verwaist (abgestürzter Rechner) und wird entfernt.
- Gilt für alle Schreibwege: Speichern und Passwort ändern. (Ein „Wiederherstellen“ in die gemeinsame Datei gibt es nicht und kommt nicht dazu.)

### 3. Zusammenführen beim Speichern (Drei-Wege, pro Datensatz)

RAK merkt sich als **Basis** den Inhalt, den es zuletzt gelesen oder geschrieben hat. Beim Speichern gibt es drei Stände: **Basis**, **Meins** (Basis + meine Änderung), **Datei** (was jetzt auf der Freigabe liegt). Ist Datei = Basis, wird wie heute einfach geschrieben. Sonst wird pro Datensatz (gleiche `id`) in Ordnern, Sessions, Anmeldedaten und bekannten Hosts entschieden:

| Basis → Meins | Basis → Datei | Ergebnis |
|---|---|---|
| unverändert | geändert/gelöscht/neu | Datei |
| geändert/gelöscht/neu | unverändert | Meins |
| gleich geändert wie Datei | | eins davon |
| geändert | anders geändert | **Konflikt: fragen** |
| geändert | gelöscht | **Konflikt: fragen** („von X gelöscht, du hast es geändert: wiederherstellen / gelöscht lassen“) |
| gelöscht | geändert | **Konflikt: fragen** |
| neu | neu | beide behalten (verschiedene `id`s) |

- „Geändert“ heißt: der Datensatz ist nicht mehr gleich (Vergleich der Inhalte, nicht nur `modified_ms`).
- **Offene Formulare (Entscheidung des Bauenden):** Ein Bearbeitungsdialog (Session, Anmeldedaten) trägt den Stand des Datensatzes mit, den er beim Öffnen gezeigt hat. Beim Speichern ist *dieser* Stand die Basis für den Datensatz, nicht der inzwischen im Hintergrund geladene. Hat ein Kollege den Datensatz geändert, während der Dialog offen war, ist das ein Konflikt mit Rückfrage – nie ein stilles Überschreiben.
- **Bekannte Hosts (Entscheidung des Bauenden):** Einträge mit gleichem Host, Port und Art gelten als *ein* Datensatz, auch bei verschiedener `id`. Gleicher Fingerabdruck → einer bleibt; verschiedener Fingerabdruck → Konflikt mit Rückfrage. Es entstehen keine doppelten Einträge, die die Prüfung gegen Angriffe aufweichen.
- **Verweise bleiben gültig:** Verweist eine Session nach dem Zusammenführen auf einen gelöschten Ordner oder ein gelöschtes Anmeldedaten-Element, wird diese Löschung rückgängig gemacht und in der Statuszeile erwähnt. Kein Datensatz darf auf etwas Fehlendes zeigen.
- **Konfliktdialog:** eine Liste der betroffenen Datensätze (Name, wer zuletzt, Art des Konflikts), pro Eintrag „Meine Version“ / „Version von X“, plus „Alle meine“ / „Alle von X“. Abbrechen = nichts speichern, eigene Änderung bleibt im Formular bzw. im Speicher.
- Auch die Tresor-Einstellungen im Tresor (z. B. `schema`) werden mitgeführt; die neueste Formatversion gewinnt.

### 4. Persönliches aus dem Tresor

- Neu: `VaultData.vault_id` (Uuid), erzeugt bei der Umstellung auf Formatversion 3 (siehe 6). Vorher ist das Setzen eines persönlichen Werts ein Speichervorgang wie jeder andere und löst die Umstellungsfrage aus: Bei „Ja“ wird er mit der Umstellung lokal gesichert, bei „Nein“ wie in 1.1 im Tresor gespeichert. Einen eigenen Zwischenspeicher dafür gibt es nicht. Persönliche Werte liegen in den lokalen Einstellungen jedes Nutzers unter `vault_id` + Session-`id`:
  - Favorit,
  - gespeicherte Schriftgröße,
  - Telnet-Warnung bestätigt.
- Die bisherigen Werte im Tresor gelten als Voreinstellung, solange ein Nutzer lokal nichts gesetzt hat; 1.2 schreibt Favorit und Telnet-Bestätigung nicht mehr in den Tresor.
- **Schriftgröße (Entscheidung des Bauenden):** Das Feld „Schriftgröße“ im Session-Editor bleibt eine gemeinsame Einstellung der Session (Team-Voreinstellung). Zoom und „Schriftgröße für diese Session speichern“ im Tab-Menü speichern eine persönliche Abweichung; die persönliche gewinnt. Das Favoriten-Häkchen im Editor und der Stern im Baum schreiben nur lokal.
- Session-Log-Ordner (`log_dir`) bleibt eine Einstellung der Session; existiert der Ordner auf einem Rechner nicht, wird dort der Standardordner benutzt.

### 5. Wer hat geändert

- Neu im verschlüsselten Inhalt: `VaultData.last_writer` (Benutzer@Rechner, Zeit) für den Statushinweis, und **pro Datensatz** `modified_by` (Benutzer@Rechner) neben `modified_ms` für den Konfliktdialog (Entscheidung des Bauenden, kommt mit Formatversion 3). Benutzer = Windows-Anmeldename.
- Der Hinweis „auch geöffnet auf …“ bleibt; Feinschliff (alle gleichzeitig Angemeldeten anzeigen) ist kein Muss.

### 6. Formatversion und gemischte Versionen

- Tresore im Teambetrieb haben **Formatversion 3**. RAK 1.1/1.0 lehnen sie mit ihrer vorhandenen Meldung ab, statt `vault_id`/`last_writer`/`modified_by` beim Speichern zu verwerfen. Versionen 1 und 2 bleiben lesbar.
- **Wann umgestellt wird (vorgeschlagen, Auftraggeber kann es in der Durchsicht ändern):** Nur Öffnen ändert nichts an der Datei. Beim ersten Speichern mit 1.2 fragt RAK einmal: „Dieser Tresor wird für den Teambetrieb umgestellt. Danach können ihn nur noch RAK 1.2 und neuer öffnen. Umstellen?“ Bei „Nein“ wird diese eine Änderung wie in 1.1 gespeichert (Formatversion 1/2, ohne Zusammenführen), und RAK fragt beim nächsten Öffnen wieder.
- Folge: **Alle im Team brauchen RAK 1.2**, sobald umgestellt ist. Das steht im Changelog und in den Release-Notes.

## Dem Bauenden überlassen

- Ob das Zusammenführen über Datensatz-Vergleich oder über erneutes Anwenden der jeweiligen Operation auf den Dateistand umgesetzt wird – Hauptsache, die Tabelle in 3 gilt.
- Genaues Aussehen des Konfliktdialogs und der Statuszeile (im Stil der vorhandenen Dialoge).
- Wo im Kern die Abfrage-Schleife lebt (z. B. neben `autolock`), und wie die Ereignisse heißen.
- Testaufbau: zwei `UnlockedVault`-Instanzen auf derselben Datei in einem Temp-Ordner reichen; ein echtes SMB-Laufwerk ist für die Abnahme.
