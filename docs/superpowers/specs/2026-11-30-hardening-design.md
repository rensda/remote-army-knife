# Härtung (RAK 1.3) – Design

**Stand:** 2026-11-30 · **Auftraggeber:** Projektinhaber („Security by Design, rocksolid“) · **Grundlage:** [Sicherheitsprüfung 2026-11-30](../security/2026-11-30-cve-and-design-review.md), Befunde H1, H2, H3, M4, M5, L3 · **Vom Auftraggeber freigegeben** (Kurzfassung im Gespräch; M5-Umfang „immer fragen“ vom Auftraggeber nach der Builder-Prüfung gewählt)

## Absicht

RAK soll gegen die Angriffe, die die Prüfung vom 2026-11-30 gefunden hat, standhalten. Gemeint sind vor allem die neuen Angriffswege durch den geteilten Tresor auf einer Freigabe. Leitlinie: Ein Angreifer mit Schreibrecht auf der Freigabe, ein Skript in der Oberfläche oder eine manipulierte Umgebung des Programms darf weder still Daten zurückdrehen noch Pfade vorgeben noch gespeicherte Passwörter umlenken.

## Ziele

1. **H1 – Kein stilles Zurücksetzen:** Eine Tresor-Datei, die älter ist als der zuletzt auf diesem PC gesehene Stand, wird nie übernommen oder zusammengeführt. Der Benutzer bekommt eine deutliche Warnung und kann sie nur bewusst übernehmen.
2. **H2 – Mindest-Master-Passwort:** Neue und geänderte Master-Passwörter haben mindestens 12 Zeichen (Kern) und die Stärke „gut“ (Oberfläche, zxcvbn ≥ 3). Bei schwachen bestehenden Passwörtern erscheint nach dem Entsperren ein Hinweis, gesperrt wird nichts.
3. **H3 – Keine fremde WebView2-Konfiguration:** Alle `WEBVIEW2_*`-Umgebungsvariablen werden beim Start entfernt.
4. **M4 – Pfade nur aus dem Kern:** Pfade zum Öffnen, Anlegen, Exportieren und „als Kopie speichern“ des Tresors wählt der Kern. Die Oberfläche hat keine `dialog:*`-Rechte mehr.
5. **M5 – Gespeicherte Geheimnisse nur an bestätigte Ziele:** Ein gespeichertes Passwort, ein Schlüssel oder ein Anmelde-Eintrag geht nur an Ziele (und Host-Schlüssel), die dieser PC bestätigt hat. Neue oder geänderte Sessions von Kollegen fragen einmal.
6. **L3 – Engere Ereignisrechte:** Die Oberfläche darf keine beliebigen Ereignisse mehr senden.

## Nicht-Ziele

- Lieferkette (CI, Attestation, Dependabot, `SECURITY.md`, Update-Hinweis) → Plan 11.
- Code Signing (zurückgestellt).
- Eigene Passwörter oder Rechte pro Teammitglied.
- Schutz gegen ein Skript in der Oberfläche, das ein gespeichertes Passwort selbst anzeigt oder kopiert, eine Session selbst bearbeitet (eine eigene Zieländerung gilt als bestätigt; mit zwei Speicherungen auch ein Kollegen-Ziel), nach einem Rückfall den eigenen Stand zurückschreibt oder ein geändertes RDP-Zertifikat annimmt. Native Bestätigungen des Kerns gibt es für fünf Schritte: Stand vergessen, älteren Stand übernehmen, Wiederherstellung, Host-Schlüssel vertrauen, Ziel bestätigen (siehe Sicherheitsbericht, „Umsetzung in 1.3“).
- Schutz gegen einen Angreifer, der schon Code als derselbe Windows-Benutzer ausführt. Er kann den Prozessspeicher lesen; H3 und M4 sind Verteidigung in der Tiefe, keine Garantie.
- Session-Log-Ordner aus dem Editor (bleibt ein geprüfter absoluter Pfad; Inhalte sind maskiert).

## Anti-Ziele

- Ein legitimer Stand wird als „Zurücksetzen“ abgelehnt. Typische Fälle: der normale Teamablauf, ein Passwortwechsel durch einen Kollegen, das bewusste Wiederherstellen durch einen Kollegen.
- Rückfragen bei jeder Verbindung oder bei eigenen Änderungen.
- Bestehende Tresore lassen sich nicht mehr öffnen.

## Design

### H1 – Hochwassermarke gegen Zurücksetzen

- **Was gespeichert wird:**
  - Jeder PC speichert in den lokalen Einstellungen eine Hochwassermarke pro Tresor-Datei, also pro Schlüssel = `vault_id` + kanonischer Pfad (bei alten Tresoren ohne `vault_id` nur der Pfad).
  - Die Marke besteht aus `revision` (höchste je gesehene Revision dieser Datei) und `key` (Fingerabdruck des Schlüssels = SHA-256 über Salt und KDF-Parameter des Headers; kein Geheimnis).
  - **Entscheidung des Bauenden (Reviewer-Frage 2):** Kopien, Exporte und Wiederherstellungskopien tragen dieselbe `vault_id`, liegen aber unter anderem Pfad. Sie haben deshalb eigene Marken und stören die Marke der Team-Datei nicht. Preis: Erreicht ein PC dieselbe Datei über einen anderen Pfad (Laufwerksbuchstabe statt UNC), beginnt er dort ohne Marke, also mit dem ersten Kontakt.
- **Wann aktualisiert wird:**
  - Nach jedem erfolgreichen Öffnen, Neuladen, Speichern, Passwortwechsel und Wieder-Öffnen.
  - Die Marke steigt nur, sie sinkt nie.
- **Prüfung, in allen vier Wegen gleich:** Öffnen, Neuladen im Hintergrund, Speichern (beim Lesen unter der Schreibsperre) und Wieder-Öffnen nach Passwortwechsel. Zurückgesetzt heißt:
  - Datei-Revision < Marke, egal mit welchem Schlüssel;
  - oder Datei-Revision = Marke, aber ein anderer Schlüssel.
- **Dann:**
  - Keine Übernahme, kein Zusammenführen, kein Schreiben.
  - Fehler `vault.rolled_back { file, mark, other_key }`.
  - Im Hintergrund ein Ereignis `vault-rolled-back`, einmal pro Datei-Stand.
  - Eigene ungespeicherte Änderungen bleiben im Speicher.
- **Dialog bei geöffnetem Tresor** (Neuladen, Speichern, Wieder-Öffnen). Text: „Die Tresor-Datei ist älter als der zuletzt gesehene Stand (Revision {{file}} statt {{mark}}). Möglicherweise wurde sie zurückgesetzt oder manipuliert.“ Knöpfe:
  - „Meinen Stand zurückschreiben“ (Standard, Reviewer-Frage 8). RAK schreibt den Stand aus dem Speicher mit dem aktuellen Schlüssel und Revision = Marke + 1 zurück. Damit ist der Rückfall repariert, und alle anderen PCs nehmen diesen Stand als neuesten an.
  - „Später entscheiden“. Der Tresor bleibt im Speicher wie er war; Speichern ist bis dahin gesperrt, die Statuszeile zeigt es.
  - Die Abfrage im Hintergrund schaut weiter auf die Datei. Schreibt ein anderer PC sie zurück oder stellt sie wieder her (Revision über der Marke, gleicher Schlüssel; ein anderer Stand mit genau der Revision der Marke ist keine Reparatur und wartet auf den Benutzer), übernimmt RAK sie ohne eigene Meldung und schließt den Hinweis. Eigene Änderungen aus der Wartezeit werden dabei wie beim Speichern zusammengeführt und geschrieben; ein Konflikt führt zum üblichen Konfliktdialog. (Ergänzt nach der Abnahme, Schritt 1.)
- **Beim Öffnen** (kein Stand im Speicher):
  - Gleicher Schlüssel, ältere Revision: Hinweis wie oben, Knöpfe „Abbrechen“ und „Trotzdem öffnen und diesen Stand übernehmen“. Die zweite Option braucht eine zweite Bestätigung. Danach schreibt RAK die Datei sofort mit Revision = Marke + 1 zurück, damit andere 1.3-PCs sie annehmen.
  - Anderer Schlüssel (älteres Master-Passwort): kein Öffnen. Text: „Diese Datei verwendet ein früheres Master-Passwort. Sie wird aus Sicherheitsgründen nicht geöffnet. Stellen Sie den aktuellen Tresor wieder her oder nutzen Sie ‚Aus Sicherung wiederherstellen‘ in einem entsperrten Tresor.“ So wird ein altes, vielleicht bekannt gewordenes Passwort nicht wieder gültig (Reviewer-Frage 3). Einziger Ausweg ist bewusst (Entscheidung im Review von Task 3): „Gemerkten Stand dieser Datei vergessen“ (`vault_forget_mark`), mit Warnung in der Oberfläche und nativer Bestätigung des Kerns. Danach gilt das Öffnen dieser Datei als erster Kontakt.
- **Bewusst eine Sicherung zurückspielen** (Reviewer-Frage 5): neuer Befehl „Datei → Aus Sicherung wiederherstellen…“, nur bei entsperrtem Tresor.
  - Der Kern wählt die Sicherungsdatei per Dialog, fragt deren Passwort ab und zeigt Datum und Revision.
  - Nach Bestätigung ersetzt der Inhalt der Sicherung den Inhalt des Tresors (Sessions, Ordner, Einträge, bekannte Hosts; `vault_id` bleibt die des Tresors).
  - Geschrieben wird mit dem **aktuellen** Schlüssel und Revision = max(Marke, Datei) + 1, unter der Schreibsperre. Eine alte Revision oder ein altes Passwort landet so nie auf der Freigabe, und alle anderen PCs nehmen den Stand als neuesten an.
- **Öffnen ohne Marke** (erster Kontakt dieses PCs mit dieser Datei): keine Prüfung, Marke wird angelegt.
- **Gemischte Versionen** (Reviewer-Frage 7, Entscheidung des Bauenden): kein neues Dateiformat. RAK 1.2-Clients im selben Team prüfen nicht. H1 wirkt voll, sobald alle 1.3 haben. Das steht im Changelog und in der README.

### H2 – Mindest-Master-Passwort

- **Kern:** Die Befehle `vault_create` und `vault_change_password` lehnen neue Passwörter mit weniger als 12 Zeichen (Unicode-Zeichen nach NFC) mit `vault.password_too_short` ab. Die Prüfung sitzt in der Befehlsschicht. Der Service und die Tests mit kurzen Testpasswörtern bleiben unverändert.
- **Oberfläche:** Im Anlegen- und Ändern-Dialog ist der Knopf gesperrt, solange das Passwort kürzer als 12 Zeichen ist oder zxcvbn < 3 meldet. Die Stärkeanzeige erklärt das.
- **Hinweis für bestehende schwache Passwörter:**
  - Erscheint nach dem Entsperren, wenn das eingegebene Passwort die Regel nicht erfüllt. Geprüft wird in der Oberfläche; das Passwort verlässt dafür nicht das Eingabefeld.
  - Text in der Statuszeile: „Das Master-Passwort ist schwach – bitte ändern“, mit Knopf „Passwort ändern“.
  - Ausblendbar bis zum nächsten Entsperren.

### H3 – WebView2-Umgebung

- `run()` entfernt beim Start alle Umgebungsvariablen, deren Name mit `WEBVIEW2_` beginnt (Groß-/Kleinschreibung egal), wie heute schon `SSLKEYLOGFILE`. Das geschieht, bevor ein Fenster oder Thread entsteht.
- **Ausnahme (Reviewer-Frage 6, Entscheidung des Bauenden):** `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` bleibt nur, wenn der Pfad unter Program Files oder Program Files (x86) liegt (Known Folders, nicht aus Umgebungsvariablen). Diese Ordner sind nur für Administratoren beschreibbar. Der Windows-Ordner zählt nicht (Entscheidung im Abschluss-Review): Unterordner wie `Temp` und `Tasks` sind für Benutzer beschreibbar. Damit funktionieren verwaltete Fixed-Version-Installationen (`platform/webview2.rs`) weiter, ein Ordner unter Benutzerrechten wird aber nie geladen.
- Ein Test prüft das über eine reine Funktion `fn webview2_vars_to_remove(vars: &[(String, String)], protected_roots: &[PathBuf]) -> Vec<String>`.

### M4 – Pfade nur aus dem Kern

- **Neue Befehle:**
  - `vault_pick_existing() -> Option<String>` (Datei-öffnen-Dialog, Filter `*.rmvault`).
  - Die Sicherungsdatei für „Aus Sicherung wiederherstellen“ (H1) wählt der Kern ebenfalls selbst, in zwei Schritten: `vault_restore_pick(password)` öffnet den Dateidialog, öffnet die Sicherung und liefert Revision, Zeit, Schreiber und Anzahl der Sessions; erst `vault_restore_confirm()` ersetzt den Inhalt, nach einer nativen Bestätigung des Kerns (und mit der bestätigten Revision). `vault_restore_cancel()` verwirft die Wahl.
  - `vault_pick_new(purpose: "create"|"export"|"copy", default_name: String) -> Option<String>` (Speichern-Dialog).
  - Der Kern merkt sich den zuletzt gewählten Pfad je Zweck. Der Rückgabewert dient nur der Anzeige.
- **Bestehende Befehle prüfen den Pfad:**
  - `vault_open(path)` akzeptiert nur
    - den zuletzt mit `vault_pick_existing` gewählten Pfad,
    - einen Pfad aus `settings.recent_vaults`,
    - die ausstehende Wiederherstellungskopie,
    - eine per Drag & Drop abgelegte Datei. Drag & Drop läuft schon über den Kern (`DropStore`): dafür kommt `vault_open_dropped(drop_id, password)`, falls die Oberfläche es heute anbietet. Bietet sie es nicht an, entfällt der Befehl.
  - `vault_create`, `vault_export`, `vault_save_as_copy` akzeptieren nur den zuletzt mit `vault_pick_new` für ihren Zweck gewählten Pfad.
  - Andere Pfade werden mit `input.path_not_chosen` abgelehnt.
- **Rechte:** `dialog:allow-open` und `dialog:allow-save` werden aus `capabilities/default.json` entfernt. `src/lib/vaultFiles.ts` ruft die neuen Befehle auf.

### M5 – Gespeicherte Geheimnisse nur an bestätigte Ziele

**Grundsatz (vom Auftraggeber gewählt):** Ein gespeichertes Passwort, ein Schlüssel oder ein zentraler Anmelde-Eintrag geht nur an Ziele, die **dieser PC** bestätigt hat. Ob eine Änderung „eigen“ war, entscheidet nur die lokale Aufzeichnung, nicht `modified_by`: Das Feld kann jeder mit Master-Passwort setzen (Reviewer-Frage 1). `modified_by` dient nur der Anzeige „geändert von …“.

- **Lokal gespeichert** (in `personal`, je `vault_id` + Session-ID): die bestätigte Bindung der Session.
  - Ziel: `host`, `port`, `username` (bei Anmelde-Einträgen der Benutzername des Eintrags), bei VNC zusätzlich die Tunnel-Session-ID.
  - Herkunft des Geheimnisses: eigenes Geheimnis der Session oder ID des Anmelde-Eintrags (Reviewer-Frage 4).
  - Bei SSH und RDP der Fingerabdruck, dem bei der letzten eigenen Verbindung vertraut wurde.
- **Automatisch bestätigt:**
  - **Erster Start von 1.3 mit diesem Tresor:** Alle bestehenden Sessions werden mit ihrer aktuellen Bindung als bestätigt übernommen (Ausgangsstand, keine Flut von Rückfragen). Hält dieser PC für den Tresor schon bestätigte Bindungen (nur der Vermerk der Übernahme ging verloren), ist das kein erster Start: Sessions ohne Bindung fragen.
  - Speichert **dieser PC** eine Session im Editor, bestätigt die Speicherung das Ziel nur, wenn die Session neu ist, ihr Ziel auf diesem PC schon bestätigt war (eine Session ohne gespeichertes Geheimnis zählt als bestätigt) oder die Speicherung selbst das Ziel ändert. Verglichen wird nach Normalisierung im Kern: Host und Benutzername ohne unsichtbare Zeichen (Cc, Cf, Zl, Zp) und ohne Leerraum außen, der Host ohne Groß-/Kleinschreibung und IPv6-Klammern; so speichert der Kern Host und Benutzername auch, unabhängig davon, was die Oberfläche schon gekürzt hat. Eine Speicherung, die das unbestätigte Ziel eines Kollegen unverändert lässt (etwa nur die Notizen ändert), bestätigt nichts; die nächste Verbindung fragt. Das schützt den ehrlichen Benutzer, der etwas anderes ändert, nicht vor einer kompromittierten Oberfläche: Ein Skript kann mit zwei Speicherungen (erst auf ein anderes Ziel, dann zurück) auch ein Kollegen-Ziel bestätigen. Duplizieren und Zusammenführen von Anmeldedaten bestätigen nur, was schon bestätigt war.
  - Die Bestätigung im Rückfrage-Dialog.
- **Prüfung vor jeder Verbindung mit gespeichertem Geheimnis** (SSH, SFTP, Telnet, RDP, VNC sowie „Passwort senden“ bei Telnet). Weicht die aktuelle Bindung von der bestätigten ab oder ist die Session unbestätigt (z. B. neu von einem Kollegen), kommt `session.target_unconfirmed` mit `{ by, old, new }` (`old` leer bei neuen Sessions).
  - Text: „Diese Session wurde von {{by}} angelegt oder geändert: {{old}} → {{new}}. Gespeichertes Passwort an dieses Ziel senden?“
  - Hostnamen stehen in dieser Rückfrage, in der nativen Bestätigung und in den Dialogen zu Host-Schlüssel und RDP-Zertifikat ungekürzt (bis 253 Zeichen, die DNS-Grenze), denn ihr Ende sagt, wohin das Passwort geht. Andere Namen werden nach 64 Zeichen gekürzt. Unsichtbare und umbrechende Zeichen (Unicode Cc, Cf, Zl, Zp) fallen überall weg.
  - Knöpfe:
    - „Senden und merken“ → `session_confirm_target(session_id)`, danach erneut verbinden.
    - „Ohne gespeichertes Passwort verbinden“ → die Verbindung fragt selbst.
    - „Abbrechen“.
- **Host-Schlüssel:** Prüft der Kern bei SSH oder RDP gegen einen vertrauten Eintrag, kann dessen Fingerabdruck vom zuletzt auf diesem PC bestätigten abweichen. Dann behandelt RAK das wie einen geänderten Host-Schlüssel: Es blockiert mit dem bestehenden Dialog und ergänzt „im Tresor geändert von {{by}}“. Eine Bestätigung dort aktualisiert den gemerkten Fingerabdruck. Hat dieser PC noch keinen Fingerabdruck für die Session, gilt der vertraute Eintrag (erster Kontakt).
- **Nicht betroffen:**
  - Verbindungen ohne gespeichertes Geheimnis; sie aktualisieren nur das Ziel.
  - Schnellverbindungen ohne Session.

### L3 – Engere Ereignisrechte

- Neuer Befehl `vault_problem_cleared(origin: String)`. Er sendet `vault-save-problem-cleared { origin }` an alle Fenster.
- `core:event:allow-emit` wird entfernt; die Oberfläche ruft den Befehl statt `emit`.

## Randbedingungen

- Allow-Liste der Befehle bleibt in `build.rs`, `capabilities/default.json` und `generate_handler!` gleich, per Test geprüft.
- Nicht-ASCII-Locale-Änderungen nur per Node-Skript, 5 Sprachen.
- Keine neuen schweren Abhängigkeiten.
- Bestehende Tresore aller Formate bleiben öffnbar.
- Version 1.3.0.

## Dem Bauenden überlassen

- Genaue Ablage der Hochwassermarke und der Merkdaten in `Settings`, im Stil von `personal`.
- Ob die Pfad-Prüfung (M4) in `AppState` oder im Service sitzt. Pflicht: Die Service-Tests mit direkten Pfaden bleiben gültig.
- Wie die M5-Prüfung in die bestehenden `*_params`-Funktionen eingehängt wird. Pflicht: eine gemeinsame Funktion für alle Protokolle.
- Aussehen der Dialoge im Stil der vorhandenen.
