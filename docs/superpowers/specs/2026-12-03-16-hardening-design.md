# Plan 16: Aufgeschobene Härtungen

**Status:** vom Auftraggeber freigegeben am 3.12.2026 („Approved“).

**Entscheidungen des Auftraggebers (3.12.2026):**

- M3 wird mit „RAK läuft nur einmal“ gelöst. Es gibt kein Neu-Einlesen und Zusammenführen.
- Umsetzung: Tauri-Plugin plus Sperre auf den Datenordner („Plugin + lock“).
- Der Umfang (die Liste unten) ist bestätigt („Cut is fine“).
- Links: Variante A. Normale Links im Terminal öffnen wie heute; nur versteckte Ziele (OSC 8) fragen vorher.
- RDP-Zertifikate wie SSH: Nur ein **geändertes** Zertifikat bekommt die native Frage. Der erste Kontakt bleibt bei einer Frage auf der Seite („Like SSH“).

Alles, was hier als **Entscheidung des Bauenden** markiert ist, hat Claude entschieden. Der Auftraggeber kann es beim Lesen korrigieren.

**Branch:** `feat/plan16-hardening`, Worktree `C:\Claude Code\rak-plan16`, abgezweigt von `main` = `1486134` (v1.6.1).

## Warum

RAK soll „Security by Design, rocksolid“ sein, für ein Team von 5 mit einem gemeinsamen Tresor auf einer SMB-Freigabe. Seit Plan 10 haben sich aufgeschobene Punkte gesammelt: aus Plan 10, 12, 13 und 15 und aus zwei Funden vom 3.12.2026. Die meisten sind klein. Einige können aber Daten verlieren oder eine Sicherheitsentscheidung an der nativen Bestätigung vorbeiführen.

Der wichtigste ist **M3**:

- Jede Speicherung schreibt den ganzen Einstellungsstand aus dem Speicher in `settings.json`, atomar, ohne Sperre und ohne die Datei vorher neu zu lesen.
- Laufen zwei RAK-Prozesse mit demselben Datenordner, überschreiben sie gegenseitig ihre Hochwassermarken, Audit-Marken, die Bindungs-Basis, die persönlichen Daten (darunter die seriellen Anschlüsse) und den Zustand des Baums.
- Damit kann der Rollback-Schutz aus Plan 10 still verloren gehen.

## Ziele

1. Pro Datenordner läuft höchstens ein RAK. Ein zweiter Start holt das offene Fenster nach vorne.
2. Die Weboberfläche darf keine Adressen mehr selbst öffnen. Links gehen über den Kern. Ein Link mit verstecktem Ziel fragt nativ mit der echten Adresse.
3. Native Dialoge zeigen Hostnamen ehrlich (IDN), hängen am richtigen Fenster und zeigen nur geprüfte Fingerabdrücke.
4. Zwei Vertrauensentscheidungen, die heute nur die Seite bestätigt, bekommen eine native Bestätigung: einen bekannten Host-Schlüssel löschen und ein geändertes RDP-Zertifikat annehmen.
5. Eine von Hand falsch bearbeitete `settings.json` kostet nie mehr alle Einstellungen.
6. Die offenen Tresor-, Audit- und Export-Kleinigkeiten aus Plan 10 und 13 sind behoben oder dokumentiert.
7. Ein serieller Anschluss, den Windows nicht auflistet, führt nicht mehr in eine Schleife.

## Nicht-Ziele (bleiben aufgeschoben, werden dokumentiert)

- **Der seltene Gabelungs-Fall aus Plan 10.** Nach dem Zurückspielen einer Sicherung erreichen zwei PCs dieselbe Revision mit anderem Inhalt. Der wartende PC verliert dann bei seiner nächsten eigenen Speicherung seine neuesten Einträge. Eine Lösung braucht eine Neugestaltung des Sperrens beim Speichern, also einen eigenen Plan.
- **Nebenläufigkeit:**
  - Argon2 und `canonicalize` laufen auf async-Arbeitern;
  - ein Busy-Retry hält die Service-Sperre bis zu 5 s pro Abfrage.
- **Leistung bei 50 000 Einträgen** (Plan 13, Punkt 12).
- **`cargo fmt --check` in `npm run check`.** Der Code ist nicht rustfmt-formatiert: `cargo fmt --check` meldet allein in `src-tauri` 2 420 Stellen. Eine Neuformatierung würde mit Plan 17 und dem Redesign kollidieren. Nur der eine Leerzeichen-Fehler in `format.rs` wird behoben (Punkt 8).
- **Alles am Updater und an den Release-Skripten.** Das macht Plan 17, auch diese vier Punkte aus Plan 12 (am 3.12.2026 an die Plan-17-Sitzung übergeben):
  - der Update-Hinweis in der Statusleiste;
  - erneut prüfen aus diesem Dialog;
  - 0 % Fortschritt;
  - die Test-Build-Markierung im Info-Dialog.
- **Das neue Aussehen** (PWGen/QRiFi-Stil). Das macht die Redesign-Sitzung auf ihrem eigenen Branch.
- **Die Hash-Domäne des Audit-Logs** (Plan 13, Punkt 2). Sie ist seit 1.5.0 in jedem Tresor festgeschrieben; eine Änderung bräuchte eine Migration der Kette.

## Anti-Ziele (wäre ein Fehlschlag, auch wenn es technisch funktioniert)

- **Kein neues Tresorformat.** Kollegen mit 1.6.x müssen den Tresor weiter öffnen und speichern können.
- `settings.json` bleibt mit 1.6.x lesbar, in beide Richtungen.
- RAK darf wegen der Sperrdatei nie den Start verweigern, außer wenn wirklich ein anderes RAK den Ordner hält (siehe 1.3).
- **Keine neuen Rückfragen auf normalen Wegen.** Neu fragen nur:
  - ein Link mit verstecktem Ziel;
  - das Löschen eines bekannten Host-Schlüssels;
  - das Annehmen eines geänderten RDP-Zertifikats.
- **Keine Doppelbestätigungen bei SSH,** die es heute nicht gibt.

## Rahmen

- **Neue Abhängigkeit:** `tauri-plugin-single-instance` 2.5.x, offizielles Tauri-Plugin, MIT/Apache, Rust ab 1.90. Wir nutzen Tauri 2.12.7 und Rust 1.100.1.
  - Nur Windows und macOS sind relevant.
  - Feature `semver` **nicht** einschalten: Auch zwei verschiedene RAK-Versionen dürfen nicht gleichzeitig laufen, weil sie dieselbe `settings.json` teilen.
- **Direkte Abhängigkeiten, die schon im Baum sind:**
  - `idna` 1.1.0 (über `url`);
  - `same-file` (über `walkdir`).
  - Beide werden direkte Abhängigkeiten. `cargo deny` und `cargo audit` gelten wie immer.
- **npm:** `@tauri-apps/plugin-opener` wird aus der Weboberfläche entfernt (Punkt 2). Ob das npm-Paket ganz rausfliegt, entscheidet der Bauende: Kein anderer Import darf es noch brauchen.
- **Native Dialogtexte** folgen dem bestehenden Muster: deutscher Text, dann englischer Text, Knöpfe auf Deutsch (wie `restore_question`, `trust_key_question`).
- **Texte der Oberfläche** in allen 5 Sprachen. Nicht-ASCII-Änderungen an `src/locales/*.json` nur über ein Node-Skript, danach `npm run translations`.
- **Build auf diesem PC:** `CARGO_BUILD_JOBS=4`, solange Plan 17 oder das Redesign parallel bauen. Prüfung: `npm run check`.
- **Commits:** Identität `Rene <199370694+rensda@users.noreply.github.com>`, Abschluss `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Merge:** Gemerged wird später zusammen mit Plan 17, lokal mit `--no-ff`, nie über GitHub.
- **Überschneidungen:**
  - Plan 17 ändert auch `src-tauri/Cargo.toml`, `Cargo.lock` und `lib.rs` (Updater). Konflikte dort sind klein und werden beim Merge gelöst.
  - Das Redesign ändert Dialoge und CSS. Plan 16 ändert in Dialogen nur Logik und Texte, kein Layout.

## Ansätze

### M3: zwei Prozesse und eine Einstellungsdatei

Zwei Grundwege wurden dem Auftraggeber vorgelegt:

- **Neu einlesen und zusammenführen:** vor jeder Speicherung die Datei lesen und die Karten zusammenführen.
- **RAK läuft nur einmal.**

Der Auftraggeber wählte „nur einmal“: einfach und vollständig. Für die Umsetzung gab es drei Wege:

| Weg | Vorteil | Nachteil |
|---|---|---|
| Nur das Plugin | holt das Fenster nach vorne | geht nach App-ID, nicht nach Datenordner: sieht kein RAK in einer anderen Windows-Sitzung und keinen zweiten PC bei umgeleitetem `%APPDATA%` |
| Nur eine eigene Sperrdatei | exakt pro Datenordner, keine neue Abhängigkeit | ein zweiter Start kann nur eine Meldung zeigen, nicht das Fenster holen |
| **Beides (gewählt)** | das Plugin für den Normalfall, die Sperre als Garantie für den Rest | eine neue Abhängigkeit; installiertes und portables RAK laufen nicht gleichzeitig |

### Links

| Variante | Verhalten |
|---|---|
| **A (gewählt)** | Normale Links im Terminal öffnen mit Strg+Klick sofort (sichtbarer Text = Ziel). OSC-8-Links (verstecktes Ziel) fragen nativ mit der echten Adresse. Support- und Feedback-Link öffnen sofort. |
| C | Jeder Terminal-Link fragt. Am strengsten, aber ein Klick mehr bei jedem Link. |
| B | Alles bleibt, wie es ist: Die Weboberfläche behält das Öffnen-Recht. |

Bei allen anderen Punkten gibt es einen vernünftigen Weg. Er steht unten.

## Entwurf

### 1. Nur ein RAK pro PC (M3)

**1.1 Plugin.**

- `tauri_plugin_single_instance::init(...)` wird als **erstes** Plugin im Builder registriert, vor `dialog` und `opener`.
- Der Rückruf holt das Fenster `main`: `unminimize`, `show`, `set_focus`.
- Argumente und Arbeitsordner des zweiten Starts werden ignoriert: RAK kennt keine Kommandozeilen-Argumente und keine Dateizuordnungen.
- Der zweite Prozess beendet sich im Plugin, bevor ein Fenster entsteht. Die Einstellungen hat er dann nur gelesen (`Settings::load` schreibt nicht).

**1.2 Sperre auf den Datenordner.**

- Datei `rak.lock` im Datenordner, also `%APPDATA%\RAK\rak.lock` (installiert), `.\data\rak.lock` (portabel) oder `~/Library/Application Support/RAK/rak.lock` (Mac).
- Öffnen mit create + write. Dann `std::fs::File::try_lock()` (exklusiv, Standardbibliothek). Die Datei bleibt bis zum Prozessende offen, zum Beispiel in `AppState`.
- Genommen wird sie als Erstes in `setup()`, direkt nach `create_dir_all(&paths.data_dir)` und vor dem Fenster.
- Warum nicht früher in `run()`: Dann würde ein zweiter Start in derselben Sitzung an der Sperre scheitern, bevor das Plugin das Fenster holen kann.
- Das Betriebssystem gibt die Sperre beim Prozessende frei, auch nach einem Absturz. Eine verwaiste Sperre gibt es nicht.
- Über SMB, bei umgeleitetem `%APPDATA%`, wirkt die Sperre auch über PCs hinweg. Fällt ein PC aus dem Netz, gibt der Server die Sperre erst nach dem Timeout seiner Sitzung frei. Das ist hinnehmbar.
- Die Datei `rak.lock` bleibt leer und wird nie gelöscht. Nur die Sperre zählt, nicht ob die Datei existiert. **Entscheidung des Bauenden:** Löschen beim Beenden würde ein Rennen mit einem gleichzeitig startenden RAK öffnen.

**1.3 Wenn die Sperre gehalten wird** (`TryLockError::WouldBlock`):

- Native Meldung ohne Elternfenster, deutsch und englisch, mit dem Datenordner (über `dialog_text`). Sinngemäß: „RAK läuft bereits mit diesem Datenordner, in einer anderen Windows-Sitzung oder auf einem anderen Computer. Beenden Sie es dort zuerst.“ Ein Knopf „OK“.
- Auf dem Mac heißt es statt „Windows-Sitzung“ „Benutzerkonto“. **Entscheidung des Bauenden.**
- Danach endet der Prozess mit Code 0, ohne Fenster und ohne Schreibzugriff.
- **Entscheidung des Bauenden:** Jeder andere Fehler beim Öffnen oder Sperren (zum Beispiel ein schreibgeschützter Ordner) wird ins Diagnoseprotokoll geschrieben, und RAK startet trotzdem. Ein Ordner, in den RAK nicht schreiben kann, scheitert ohnehin beim Speichern; eine Startsperre würde nichts schützen, aber RAK unbenutzbar machen.

**1.4 Folgen**, dem Auftraggeber genannt:

- Installiertes und portables RAK laufen auf einem PC nicht gleichzeitig: Das Plugin sieht dieselbe App-ID.
- Die Notiz „Einklapp-Schalter verbreitern das M3-Rennen“ (Plan 13, final) ist damit erledigt.

**1.5 Tests:**

- Rust-Unit-Test für die Sperr-Hilfe:
  - zweites Sperren desselben Pfads über einen zweiten Datei-Handle → „gehalten“;
  - nach `drop` des ersten Handles → frei;
  - nicht vorhandener Ordner → Fehler, aber kein „gehalten“.
- Das Plugin selbst wird von Hand geprüft (Abnahme).

### 2. Links nur über den Kern (Variante A)

**2.1** Die Weboberfläche verliert das Recht `opener:allow-open-url` (`capabilities/default.json`) und importiert `@tauri-apps/plugin-opener` nicht mehr. Der Kern öffnet weiter selbst (`update/install.rs`, `update_open_page`). Ob `.plugin(tauri_plugin_opener::init())` dafür registriert bleiben muss, prüft der Bauende.

**2.2** Neuer Befehl, zum Beispiel `link_open(kind, url)`:

| `kind` | Verhalten |
|---|---|
| `support` | öffnet die feste Support-Adresse; die Konstante zieht von `src/lib/contact.ts` in den Kern |
| `feature_request` | öffnet die feste `mailto:`-Adresse mit der Version im Betreff; der Aufbau zieht aus `featureRequestMailto` in den Kern |
| `terminal` | `url` aus dem Terminal, sichtbarer Text = Ziel (WebLinksAddon): öffnet sofort |
| `terminal_hidden` | `url` aus einem OSC-8-Link (`linkHandler`): native Frage, dann öffnen |

Ein OSC-8-Link, dessen sichtbarer Text (aus dem Puffer über den `range` des Links gelesen, ohne Leerraum am Rand) genau seiner Adresse entspricht, versteckt nichts. Er gilt deshalb als `terminal` und öffnet ohne Frage. **Entscheidung des Bauenden:** Programme wie `gh` oder `ls --hyperlink` geben oft solche Links aus, und A soll nur bei verstecktem Ziel fragen.

**2.3 Prüfungen für `terminal` und `terminal_hidden`:**

- Mit `url::Url` parsen. Nur `http` und `https` sind erlaubt, sonst `input.invalid`.
- Höchstens 2 048 Zeichen.
- Keine Zugangsdaten in der URL (`user:pass@`); sonst `input.invalid`.

**2.4 Die native Frage für `terminal_hidden`:**

- Sie hängt am Fenster des Tabs (Punkt 3.1).
- Sie zeigt den Host über `dialog_host` (mit IDN-Form, Punkt 3.3) und die ganze Adresse über `dialog_text` (höchstens 500 Zeichen).
- Knöpfe „Öffnen“ und „Abbrechen“.
- Text sinngemäß: „Der Link zeigt auf eine andere Adresse, als er anzeigt. Ziel: …“

**2.5 Bekannte Grenze (dokumentieren).** Die Seite sagt dem Kern, ob ein Link versteckt war. Eine kompromittierte Weboberfläche könnte also eine http(s)-Adresse ohne Frage öffnen. Das ist weniger als heute: Heute darf sie jede http-, https- und mailto-Adresse öffnen. Schutzziel von A ist Ausgabe eines bösartigen Servers, nicht eine kompromittierte Seite.

**2.6 Tests:**

- Rust: Prüfung von Schema, Länge, Zugangsdaten und `kind`, und der Fragetext (mit IDN-Host).
- TS: Der Terminal-Link-Handler ruft für WebLinks `terminal` auf, für OSC 8 `terminal_hidden`, beides nur mit Strg (Mac: Cmd).
- Ein Test, dass `capabilities/default.json` kein `opener:`-Recht mehr enthält.

Nachtrag 2026-12-03 (Entscheidung des Auftraggebers nach dem Abschluss-Review): Jeder OSC-8-Link fragt nativ, unabhängig vom angezeigten Text; Farben kann der Server selbst setzen und abfragen, daher ist „sichtbar“ nicht prüfbar.

### 3. Native Dialoge

**3.1 Elternfenster.** `native_confirm` bekommt das Fenster, aus dem der Befehl kam (Befehle nehmen `window: tauri::Window`), statt immer `main_window(app)`. Ohne Fenster bleibt es beim Hauptfenster. Das gilt für alle heutigen Aufrufe (etwa 10) und die neuen. Grund: Ein Tab in eigenem Fenster bekam die Frage bisher hinter dem Hauptfenster.

**3.2 Fingerabdrücke.**

- Fingerabdrücke, die von der Seite kommen (`session_trust_key` und die neue RDP-Bestätigung), prüft der Kern auf das Format, das RAK selbst erzeugt; ein anderes wird mit `input.invalid` abgelehnt.
- Zusätzlich laufen sie in jedem Dialogtext durch `dialog_text`.
- Das Format liest der Bauende aus dem Code (SSH und RDP können verschieden sein).

**3.3 IDN.**

- `dialog_host` zeigt einen Host mit Nicht-ASCII-Zeichen in Unicode **und** dahinter in ASCII-Form (`xn--…`, über `idna::domain_to_ascii`), zum Beispiel `bänk.example (xn--bnk-sna.example)`.
- Scheitert die Umwandlung, steht hinter dem Namen „(ungültiger internationaler Name / invalid international name)“.
- Das gilt für alle nativen Dialoge, die Hosts zeigen.
- Die Seiten-Dialoge bleiben, wie sie sind. **Entscheidung des Bauenden:** Die native Bestätigung ist die Stelle, an der entschieden wird.

### 4. Native Bestätigungen

**4.1 Bekannten Host-Schlüssel löschen** (`known_host_delete`):

- Nach der Bestätigung auf der Seite fragt der Kern nativ: „Den gespeicherten Schlüssel für {host}:{port} löschen? Beim nächsten Verbinden fragt RAK wieder nach, ob dem Server zu trauen ist. Das gilt für das ganze Team.“
- Knöpfe „Löschen“ und „Abbrechen“. Bei „Abbrechen“ ändert sich nichts.
- Wie bei `session_trust_key` wird erst gefragt und dann unter der Sperre noch einmal geprüft.

**4.2 RDP-Zertifikat** (Entscheidung des Auftraggebers am 3.12.2026: „Like SSH“):

Was der Code heute tut:

| Fall | SSH | RDP |
|---|---|---|
| unbekannt (erster Kontakt) | nur die Seite (`PromptAnswer::HostKey { trust: true }`) | nur die Seite (`RdpEvent::CertQuestion`) |
| geändert | Die Seite kann nicht verbinden; „trotzdem vertrauen“ geht über `session_trust_key` mit nativer Frage | nur die Seite. `trust_cert` speichert das neue Zertifikat im Tresor, für das ganze Team. |

Die Lücke ist also vor allem das **geänderte** RDP-Zertifikat.

Neu, wie SSH:

- Hat die Frage einen alten Fingerabdruck (`CertAsk.old_fingerprint`), fragt der Kern nach „Vertrauen“ auf der Seite nativ, **bevor** er traut und speichert.
- Die Frage nennt Host:Port, alten und neuen SHA-256-Fingerabdruck, „Name passt nicht zum Zertifikat“ und wer es geändert hat.
- Nein im nativen Dialog gilt wie Nein auf der Seite (`CertRejected`).
- Der erste Kontakt bleibt wie bei SSH bei einer Frage auf der Seite.

**4.3** Beide werden im Sicherheitsabschnitt der README beschrieben.

### 5. Einstellungen robust gegen Handbearbeitung

**5.1** Jedes Feld von `Settings` wird nachsichtig gelesen: Ein Wert vom falschen Typ wird zum Standardwert dieses Felds, alle anderen Felder bleiben. Heute gilt das nur für einige Karten (`lenient_map`, `lenient_personal`, `lenient_strings`). Neuere, streng typisierte Felder (etwa die Update-Einstellungen aus Plan 12) lassen das Lesen der ganzen Datei scheitern.

**5.2** Ein Test erzwingt das für **jedes** Feld:

- Für jeden Schlüssel der serialisierten Standard-Einstellungen wird ein Wert falschen Typs eingesetzt.
- Ein bekannter Wert in einem anderen Feld (zum Beispiel eine Hochwassermarke) muss erhalten bleiben.
- So fällt ein künftiges, neues Feld ohne Nachsicht auf.

**5.3** Ist `settings.json` gar kein JSON (oder kein Objekt), kopiert `Settings::load` sie sofort als `settings.broken.json` daneben. Eine ältere Kopie wird ersetzt. Das steht im Diagnoseprotokoll. Bisher verschwand sie still bei der nächsten Speicherung, mit allen Marken. **Entscheidung des Bauenden.** Kopieren beim Laden statt beim Speichern: So muss sich das Speichern nichts merken.

**5.4** Fehlende Datei: wie bisher Standardwerte, ohne Kopie.

### 6. Tresor, Team, Audit, Export

| # | Punkt | Erwartet |
|---|---|---|
| 6.1 | Nach abgelehntem Team-Upgrade und repariertem Rollback versucht jede Abfrage erneut zurückzuschreiben und bekommt `vault.conflict` (Plan 10). | Nach der Ablehnung kein automatischer Neuversuch bei jeder Abfrage. Erst eine Speicherung oder eine neue Antwort auf die Upgrade-Frage versucht es wieder. Zuerst mit einem Test nachstellen. |
| 6.2 | M4 aus Plan 10: Ein Tresor mit neuer `vault_id` an einem Pfad, den der PC nicht kennt, ist „erster Kontakt“ und übernimmt alle Ziele ungefragt. | Der Bauende prüft, ob das genau der Erstkontakt nach M5 ist (so gewollt). Dann: keine Codeänderung, sondern ein Satz unter „Bekannte Grenzen“ in der README. **Entscheidung des Bauenden.** |
| 6.3 | Plan 13, Punkt 9: doppelter `FormatUpgraded 3→4`, wenn ein Kollege die Datei schon umgestellt hat. | `persist` prüft die Version der Datei auf der Platte. Ist sie schon 4, gibt es keine Frage und keinen Eintrag. |
| 6.4 | Plan 13, Punkt 13: `audit_policy_set` berechnet den Plan vor dem Await. | `policy_answer` prüft `audit_policy_plan` nach der nativen Frage erneut. Wurde aus „erhöhen“ inzwischen ein Senken, wird nicht gespeichert, sondern neu gefragt (Fehlercode, die Seite fragt erneut). |
| 6.5 | Plan 13, Punkt 14: Nach dem Kürzen kehrt eine quittierte Warnung für ein Eintragsleben zurück. | Eine Quittung gilt auch, wenn ihr `before_hash` gleich dem `anchor_hash` eines `Pruned`-Eintrags mit `anchor_seq == k−1` ist. Tests: Kürzen nach Quittung; Präfix-Löschung als Angriff wird weiter erkannt. |
| 6.6 | Plan 13, Punkt 7: Ordner in einem Eltern-Zyklus fehlen im vollen Export. Ein Re-Import mit „Auch löschen“ würde ihre Sessions löschen. | Nicht erreichte Ordner werden auf oberster Ebene ausgegeben, so wie der Baum sie zeigt. |
| 6.7 | Plan 13, Punkt 11: Ein Export kann nicht wieder importierbar sein (Port 0, ein Name, den `clean_name` leert, versteckte Zeichen). | Der Export reinigt Namen und Hosts mit `clean_name`. Port 0 wird weggelassen. Test: Export, dann Import ergibt keine Änderung. |
| 6.8 | Ein Export-Ziel, das ein harter Link auf den Tresor ist, wird nicht erkannt (Plan 13, final). | `refuse_vault_file` vergleicht zusätzlich die Datei-Identität (`same_file::Handle`). Das gilt nur, wenn das Ziel existiert. |
| 6.9 | Plan 13, Punkt 5: `api.folderSave` setzt Symbol und Farbe auf `null`, wenn sie fehlen. | Beide Parameter werden Pflicht (TS). |
| 6.10 | Plan 13, Punkte 8 und 10, nur Doku. | (a) „Ältere Datei übernehmen“ schreibt deren älteres Protokoll zurück, alle PCs sehen danach „Protokoll verändert oder gekürzt“. (b) Sperren, während ein Import-, Upgrade- oder Wiederherstellungs-Ereignis wartet, behält die Änderung, verliert aber deren Sammeleintrag. Beides als Sätze in der README. |

Schon auf `main` erledigt und deshalb nicht mehr in diesem Plan:

- Export-Dateinamen pro Zweck und `refuse_vault_file` (Plan 13, Punkt 6; Commit `004d984`);
- geheime Felder im `AuditEntryDto` (Punkt 4);
- die 1.2.1-Beispiele in der README.

### 7. Serieller Anschluss, der nicht in der Liste steht

**Heute:** `serial_params` verwirft einen gespeicherten Anschluss, den die Anschlussliste nicht zeigt, und meldet `serial.port_needed`. Der Dialog bietet „Anderer Anschluss“. Ein dort eingetippter Anschluss (etwa ein virtueller COM-Port, den Windows nicht auflistet) wird gespeichert und beim nächsten Verbinden wieder verworfen: eine Schleife.

**Neu:**

- Ein gespeicherter Anschluss wird **versucht**, auch wenn die Liste ihn nicht zeigt.
- Erst wenn das Öffnen mit „nicht gefunden“ scheitert, kommt `serial.port_needed`, einmal.
- Wählt oder tippt der Benutzer im Dialog einen Anschluss, verbindet RAK genau mit diesem Anschluss. Das gilt auch, wenn er nicht in der Liste steht.
- Die Liste im Sitzungseditor (1.6.1) bleibt, wie sie ist. Ein nicht angeschlossener Anschluss heißt dort weiter „(nicht angeschlossen)“.

**Tests (mit gefälschtem Öffner):**

- nicht gelistet + Öffnen gelingt → verbindet ohne Frage;
- nicht gelistet + nicht gefunden → genau eine `port_needed`;
- im Dialog getippter Anschluss → wird benutzt, keine zweite Frage.

### 8. Texte und Kleinkram

**8.1** Deutsche Texte siezen durchgehend. Heute sind 38 Schlüssel per „Sie“ und 9 per „du“. Die 9 werden umgestellt:

- `errors.ssh.no_common_algorithm`
- `welcome.subtitle`
- `conflict.text`
- `conflict.missing_text`
- `terminal.paste_text`
- `hostkey.text_unknown`
- `hostkey.text_changed`
- `knownhosts.confirm_remove`
- `files.drop_here`

Die Umstellung läuft über ein Node-Skript, danach `npm run translations`.

**8.2** Der Wiederherstellen-Dialog zeigt Ortszeit, die native Frage dagegen UTC. Neu zeigt die Seite die Ortszeit und dahinter die UTC-Zeit in derselben Form wie die native Frage („2026-01-01 00:00 UTC“). So sieht man in beiden dieselbe Zeit.

**8.3** `format.rs`: `UnsupportedVersion( 5)` → `UnsupportedVersion(5)`.

**8.4** `tests/secrets_on_disk.rs` räumt seinen Ordner `rak-secrets-<pid>` auch bei einem Fehlschlag auf (Drop-Wächter).

**8.5** Veraltete Kommentare aus Plan 13, Punkt 16:

- `model.rs`: v2/v3-Doku;
- `needs_v2`: nur noch von einem Test benutzt;
- `tests/store.rs:752`: „as RAK 1.1 left it“.

**8.6** Der Dialog „Anderer Anschluss“ ist durch Punkt 7 abgedeckt. Der Text der rak-sign-Hashfrage gehört Plan 17.

## Abnahme (von Hand)

**Windows (dieser PC):**

1. RAK starten. Ein zweiter Start über das Startmenü holt das Fenster nach vorne, auch wenn es minimiert war. Es gibt keinen zweiten Prozess.
2. Portables RAK starten, während das installierte läuft: Das portable startet nicht und holt das installierte Fenster.
3. In einer SSH-Sitzung `printf '\e]8;;https://example.com\e\\Bank\e]8;;\e\\\n'` ausgeben. Strg+Klick auf „Bank“ zeigt die native Frage mit `example.com`. Ein normaler Link öffnet ohne Frage.
4. Einen bekannten Host-Schlüssel löschen: Die native Frage erscheint, „Abbrechen“ lässt ihn stehen.
5. RDP zu einem Host, dessen Zertifikat sich geändert hat (zum Beispiel neu erzeugt): Nach „Vertrauen“ auf der Seite kommt die native Frage mit altem und neuem Fingerabdruck. Ein ganz neuer Host fragt nur auf der Seite.
6. `settings.json` von Hand kaputt machen (ein Feld falscher Typ): Die Marken bleiben. Ganz kaputt: `settings.broken.json` liegt daneben.

**Mac (Sitzung „RAK - MacOS“, über den Auftraggeber):**

- `npm run check` grün.
- `open -n` startet kein zweites RAK.
- Ein zweites macOS-Benutzerkonto kann sein eigenes RAK starten. Geht das nicht wegen des Plugin-Sockets in `/tmp`, wird es als Grenze dokumentiert.

## Was dem Bauenden bleibt

- **Wie die Meldung in 1.3 ohne Fenster gezeigt wird.** `tauri-plugin-dialog` mit `blocking_show` darf nicht auf dem Haupt-Thread warten. Möglich sind direkt `MessageBoxW` (Windows) und `NSAlert` (Mac), oder die Meldung nach dem Start der Ereignisschleife und danach `exit(0)`, ohne Fenster.
- Die genauen Fehlercodes und die Namen der neuen Befehle.
- Die Texte in fr/es/it.
- Ob der Kern für den Link-Befehl die Plugin-Registrierung von `opener` noch braucht (2.1).
- Die Reihenfolge der Aufgaben. Empfehlung: zuerst M3 (1), dann Links (2), Dialoge (3, 4), Einstellungen (5), dann der Rest.
