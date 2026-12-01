# „Nach Updates suchen“ – Design (Plan 12, RAK 1.4)

Stand: 2026-12-01. Vom Auftraggeber im Gespräch entschieden: Reihenfolge, Schlüsselort, Mac-Verhalten, Ansatz, Prüfsummen-Abgleich der Mac-Dateien vor dem Signieren, Aufbewahrung des Reserve-Schlüssels. Mit „(meine Wahl)“ markierte Punkte sind Vorschläge des Entwurfs, die der Auftraggeber beim Lesen prüft.

## Absicht und Warum

RAK soll sich einfacher aktuell halten lassen. Anlass ist das Team: fünf Personen arbeiten mit einem geteilten Tresor auf einer Freigabe.

- **Rückfall-Schutz:** Der Schutz aus 1.3 wirkt erst voll, wenn alle 1.3 haben.
- **Felder gehen verloren:** Ältere RAK-Versionen verwerfen beim Speichern Felder, die sie nicht kennen. Die geplanten Ordner-Symbole und das Änderungsprotokoll (folgender Plan) brauchen deshalb ein neues Dateiformat und ein Team auf derselben Version.
- **Reihenfolge:** Darum kommt das Update vor allen anderen Plänen. Der Auftraggeber hat die Reihenfolge Updater → Baum/Symbole/Protokoll → neue Protokolle bestätigt.

Neue Plannummern:

| Plan | Inhalt |
|---|---|
| 12 | dieses Design (Updater) |
| 13 | Baum, Favoriten-Ordner, Ordner-Symbole, Änderungsprotokoll |
| 14 | serielle Konsole, Apple-Bildschirmfreigabe, Hyper-V-Konsole |
| 15 | Rest der Lieferkette (CI-Build, Dependabot, SECURITY.md) |

## Ziele

- **Beim Start prüfen:** RAK fragt beim Start im Hintergrund, ob es eine neuere Version gibt. Das ist standardmäßig an und lässt sich in den Einstellungen abschalten (Entscheidung des Auftraggebers: „Überprüfung beim Start bitte“).
- **Manuell prüfen:** „Hilfe → Nach Updates suchen…“ prüft jederzeit von Hand.
- **Neue Version anzeigen:** Bei einer neuen Version zeigt RAK die Änderungen an. Mit „Jetzt installieren“ lädt RAK die Installationsdatei, prüft sie und übergibt sie:
  - **Windows (installiert):** das MSI in der Sprache der Oberfläche, gestartet mit dem Windows-Installer.
  - **macOS:** RAK lädt die DMG, prüft sie, öffnet sie im Finder und beendet sich (Entscheidung: Variante a). Der Benutzer zieht RAK wie bisher nach „Programme“.
  - **Windows portabel:** nur ein Link auf die Release-Seite.
- **Nur neuere Versionen:** Es wird nie auf eine ältere oder gleiche Version gewechselt.
- **Echtheit:** Eine Version gilt nur als echt, wenn ein vom Auftraggeber signiertes Verzeichnis sie beschreibt. HTTPS und GitHub allein genügen nicht.

## Nicht-Ziele

- **Kein Update ohne Zutun:** kein automatisches Installieren im Hintergrund. Installiert wird nur nach Klick und Bestätigung.
- **Kein In-place-Update auf dem Mac:** RAK ersetzt das Programm nicht selbst (Variante b, abgelehnt).
- **Kein CI-Build in diesem Plan:** Der Schlüssel kommt erst später in CI (Plan 15).
- **Keine Kanäle:** keine Beta- oder Vorabversionen. Entwürfe und Vorabversionen auf GitHub werden ignoriert.
- **Kein Delta-Update:** keine Teil-Downloads.

## Anti-Ziele

Ein Updater wäre trotz Funktion ein Fehlschlag, wenn er Folgendes tut:

- etwas installiert oder öffnet, das nicht vom Release-Schlüssel signiert ist;
- eine ältere Version als „neu“ anbietet (Downgrade, vgl. CVE-2026-95625 im Tauri-Updater);
- ohne Bestätigung ein Programm startet oder RAK beendet, besonders mit ungespeicherten Tresor-Änderungen;
- der Oberfläche erlaubt, eine URL oder einen Pfad vorzugeben, der dann geladen oder ausgeführt wird;
- beim Start blockiert oder bei fehlendem Netz Fehlermeldungen zeigt;
- persönliche Daten an GitHub sendet (z. B. Benutzername, Tresor-Namen).

## Rahmenbedingungen

- **Stack:** Tauri 2, Rust-Kern (`src-tauri`), React-Oberfläche. RAK enthält bereits `reqwest` (über Tauri), `ed25519-dalek` 3, `semver`, `rustls`. Es kommt keine große neue Bibliothek dazu. Ob `reqwest` mit den nötigen TLS-Features direkt genutzt wird oder ein kleiner Client, entscheidet der Builder.
- **Bestehende Muster:**
  - Native Bestätigungen des Kerns: `native_confirm` in `commands.rs`, „kein Oberflächen-Skript allein“.
  - Allow-List der Befehle an drei Stellen: `build.rs`, `capabilities/default.json`, `generate_handler!`.
  - Texte in 5 Sprachen, Anrede „Sie“; Änderungen an den Sprachdateien nur über das Node-Merge-Skript, danach `npm run translations`.
  - `npm run check` als Tor.
- **Portabler Modus:** erkennbar an `portable.flag` (`settings.rs`, `portable`).
- **Release:**
  - Windows baut `scripts/release.ps1` nach `dist-release/<version>/`: 5 MSIs, portable ZIP, SBOMs und `SHA256SUMS.txt`.
  - Der Mac baut `scripts/release-macos.sh`: DMG, `SHA256SUMS-macos.txt` und SBOM. Die Mac-Dateien kommen über einen temporären Branch zum Windows-PC und werden dort hochgeladen.
  - Releases sind endgültig, nicht Entwurf.
- **Repository:** öffentlich, `rensda/remote-army-knife`. Tags `vX.Y.Z`. MSI-Sprachen: `de-DE`, `en-US`, `fr-FR`, `es-ES`, `it-IT`.
- **Erster Wechsel:** 1.3 hat noch keinen Updater. 1.4.0 muss auf jedem PC einmal von Hand installiert werden; ab dann geht es über RAK.

## Ansätze

1. **Eigener Updater im Rust-Kern (gewählt).**
   - **Ablauf:** Der Kern fragt GitHub nach dem neuesten Release, lädt ein signiertes Verzeichnis, prüft die Signatur gegen eingebaute öffentliche Schlüssel und die Versionsnummer, lädt die passende Datei, prüft ihre Prüfsumme und übergibt sie an den Installer oder den Finder.
   - **Vorteile:** Nutzt vorhandene Bibliotheken. Passt zu MSI je Sprache, zu Mac-Variante a, zur nativen Bestätigung und zum Schlüssel auf dem PC.
2. **Offizielles Tauri-Updater-Plugin (verworfen).**
   - Erwartet eine Installationsdatei je Plattform; MSI je Sprache geht nur über Umwege.
   - Macht auf dem Mac genau das In-place-Update, das nicht gewünscht ist.
   - Hat ein eigenes Schlüsselformat.
   - Gibt der Oberfläche neue Befehle, was die Angriffsfläche vergrößert.
   - Hatte bereits eine Downgrade-Lücke.
3. **Separates Update-Programm (verworfen).** Eine zusätzliche Datei, die installiert und gepflegt werden muss, ohne Gewinn.

## Entwurf

### Signiertes Verzeichnis (`update-manifest.json`)

Jedes Release bekommt zwei zusätzliche Dateien:

- **`update-manifest.json`:** UTF-8-JSON.
- **`update-manifest.json.sig`:** die Ed25519-Signatur über die exakten Bytes der JSON-Datei, als 64 Byte roh oder Base64. Das Format legt der Builder fest; es muss dokumentiert sein.

Inhalt des Verzeichnisses:

```json
{
  "format": 1,
  "product": "app.rak.remote-army-knife",
  "version": "1.4.0",
  "released": "2026-12-15",
  "notes": "<Abschnitt 1.4.0 aus CHANGELOG.md, Markdown als Text>",
  "assets": [
    { "name": "RAK_1.4.0_x64_de-DE.msi", "kind": "windows-msi", "lang": "de-DE", "size": 11501568, "sha256": "…" },
    { "name": "RAK_1.4.0_x64_portable.zip", "kind": "windows-portable", "size": 11192005, "sha256": "…" },
    { "name": "RAK_1.4.0_universal.dmg", "kind": "macos-dmg", "size": 23639095, "sha256": "…" }
  ]
}
```

Regeln für das Verzeichnis:

- **Version im signierten Inhalt:** `product` und `version` stehen im signierten Inhalt. RAK nimmt ein Verzeichnis nur an, wenn alle drei Bedingungen gelten:
  - die Signatur ist gültig;
  - `product` ist RAKs eigener Identifier;
  - `version` gleicht der Version des Release-Tags und ist größer als die laufende Version (SemVer, ohne Vorabversionen).

  So lässt sich ein älteres, gültig signiertes Verzeichnis nicht als „neu“ unterschieben.
- **Änderungstext:** `notes` kommt aus dem signierten Verzeichnis, nicht aus dem (unsignierten) Release-Text auf GitHub. Die Oberfläche zeigt ihn als reinen Text, ohne HTML und ohne Links zum Anklicken (meine Wahl).
- **Grenzen:** höchstens 64 KiB für das Verzeichnis, höchstens 64 Einträge in `assets`.

### Schlüssel

Der Release-Schlüssel ist Ed25519. Entschieden: Er liegt auf dem Windows-PC des Auftraggebers, nicht in CI. Ausgestaltung (meine Wahl):

- **Zwei Schlüssel:**
  - **„Release“:** liegt verschlüsselt auf dem PC unter `%USERPROFILE%\.rak-release\update-key.enc`, außerhalb des Repos.
  - **„Reserve“:** liegt nur offline (Entscheidung des Auftraggebers): nur verschlüsselt, als Datei auf zwei USB-Sticks, mit einem **eigenen** Passwort. Dieses Passwort steht auf Papier und wird getrennt von den Sticks aufbewahrt (z. B. Sticks im Schrank, Passwort im Safe oder bei den Unterlagen). Es liegt nicht im Passwort-Manager des PCs, damit es bei einem kompromittierten PC sauber bleibt. Es gibt keinen Klartext-Ausdruck des Schlüssels. **Geändert 2026-12-01 (Entscheidung des Auftraggebers bei Task 7):** Statt der USB-Sticks liegt die verschlüsselte Datei im Cloud-Speicher des Auftraggebers; das eigene Passwort auf Papier bleibt. Damit hängt die Sicherheit des Reserve-Schlüssels an diesem Passwort (Argon2id) und am Cloud-Konto (Zwei-Faktor empfohlen).

  RAK enthält beide öffentlichen Schlüssel und akzeptiert eine Signatur von einem der beiden. Geht der Release-Schlüssel verloren oder wird er kompromittiert, signiert der Reserve-Schlüssel ein Update, das einen neuen Schlüsselsatz einbaut. Ohne Reserve müssten alle PCs von Hand neu installieren.
- **Verschlüsselung der Schlüsseldateien:** Passwort mit Argon2id, Inhalt mit XChaCha20-Poly1305. Das sind dieselben Bausteine wie im Tresor (`rm-vault`). Das Passwort des Release-Schlüssels gehört in den Passwort-Manager des Auftraggebers; das des Reserve-Schlüssels nicht (siehe oben).
- **Werkzeug `rak-sign`:** ein neues Werkzeug im Workspace, z. B. `tools/rak-sign` als Rust-Programm. Befehle:
  - `keygen --name release|reserve --out <datei>`: erzeugt einen Schlüssel, fragt zweimal nach einem Passwort, schreibt die verschlüsselte Datei und gibt den öffentlichen Schlüssel zum Einbauen aus. Für den Reserve-Schlüssel wird `--out` direkt auf den USB-Stick gerichtet; die zweite Kopie entsteht durch Kopieren der Datei.
  - `sign <version> [--key <datei>]`: baut `update-manifest.json` und signiert es. Ohne `--key` wird der Release-Schlüssel benutzt, mit `--key` z. B. der Reserve-Schlüssel vom Stick. Die Signatur wird sofort gegen die eingebauten öffentlichen Schlüssel geprüft. Eingaben:
    - `dist-release/<version>/SHA256SUMS.txt` mit den Windows-Dateien;
    - `dist-release/<version>-macos/` mit DMG, `SHA256SUMS-macos.txt` und SBOM (so schreibt `release-macos.sh` heute; das Skript bleibt unverändert);
    - die Dateigrößen;
    - den CHANGELOG-Abschnitt.
  - `verify <dir>`: prüft wie RAK selbst.

  Das Werkzeug liest Passwörter nur interaktiv, nie aus Argumenten oder Umgebungsvariablen.

### Release-Ablauf (neu)

1. Windows-Release bauen wie bisher (`npm run release`).
2. Mac-Release bauen. `release-macos.sh` gibt am Ende die SHA-256 der DMG aus.
3. Die Mac-Dateien nach `dist-release/<version>-macos/` auf den Windows-PC holen. Bevorzugt geht das direkt über das lokale Netz, z. B. über eine Freigabe auf dem Windows-PC, also nicht über GitHub. Wenn das nicht passt, geht es wie bei 1.3.0 über einen temporären Branch.
4. `npm run release:sign -- <version>` fragt das Schlüsselpasswort und erzeugt das Verzeichnis und die Signatur. **Prüfsummen-Abgleich (Entscheidung des Auftraggebers):** Vor dem Signieren zeigt das Werkzeug die SHA-256 der DMG und fragt: „Stimmt dieser Wert mit dem überein, den der Mac nach dem Build angezeigt hat? (ja/nein)“. Nur bei „ja“ wird signiert. So kann eine auf dem Transportweg, etwa auf GitHub, ausgetauschte DMG nicht signiert werden.
5. GitHub-Release mit allen Dateien veröffentlichen, einschließlich Verzeichnis und Signatur.

Ein Release ohne gültiges Verzeichnis wird von RAK nicht angeboten. Fehlt es noch, z. B. weil die Mac-Dateien fehlen, sieht der Updater „aktuell“; das ist sicher. Wird das Verzeichnis erst nachgereicht, bieten die PCs das Update ab dann an.

Ob Schritt 3 die Mac-Dateien zwingend verlangt, entscheidet der Builder. Mein Vorschlag: verlangen, damit Mac und Windows immer zusammen kommen. Für einen Notfall nur mit Windows-Dateien gibt es einen Schalter `--windows-only`.

### Prüfung im Kern

Befehl `update_check(manual: bool) -> UpdateCheck`. Die Oberfläche übergibt keine URL und keinen Pfad.

1. **Neuestes Release abfragen:** `GET https://api.github.com/repos/rensda/remote-army-knife/releases/latest` (ohne Entwürfe und Vorabversionen).
2. **Version vergleichen:** Ist der Tag `vX.Y.Z` nicht größer als die laufende Version, lautet das Ergebnis `upToDate`.
3. **Verzeichnis prüfen:** Ist sie größer, lädt RAK `update-manifest.json` und `.sig` aus den Assets dieses Releases und prüft beides wie oben beschrieben. Bei einem Fehler lautet das Ergebnis `invalid`: manuell mit Hinweis „Die neue Version konnte nicht geprüft werden“, beim Start still.
4. **Ergebnis an die Oberfläche:** Version, Datum, `notes`, und ob auf diesem PC installierbar (`install`: installiert unter Windows oder macOS) oder nur verlinkbar (`link`: portabel; macOS-Version ohne DMG im Verzeichnis).

Der Kern merkt sich das geprüfte Verzeichnis in `AppState`. Die Installation nutzt genau dieses.

**Netzregeln:**

- Nur HTTPS.
- Erlaubte Hosts: `api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`. Die beiden letzten sind die Weiterleitungsziele für Downloads; die genaue Liste prüft der Builder gegen das heutige GitHub.
- Höchstens 5 Weiterleitungen, jede gegen die Liste geprüft.
- Zeitlimits: Verbindungsaufbau etwa 10 s, gesamt für die API etwa 20 s.
- User-Agent `RAK-Updater/<version>`, ohne Benutzer- oder Rechnernamen.
- Kein Cookie, keine Anmeldung bei GitHub.
- Proxy: Systemproxy beziehungsweise `HTTPS_PROXY`, soweit der verwendete Client das unterstützt. Details entscheidet der Builder.

### Prüfung beim Start und Einstellung

- **Neue Einstellung:** `update_check_on_start: bool`, Vorgabe `true`, persönlich in `settings.json`.
- **Ort in den Einstellungen:** „Einstellungen → Allgemein“, Text: „Beim Start nach Updates suchen. RAK fragt dazu GitHub nach der neuesten Version; dabei sieht GitHub Ihre IP-Adresse.“
- **Ablauf:** Die Startprüfung läuft etwa 10 s nach dem Start im Hintergrund. Höchstens einmal je 12 Stunden, gemerkt in den Einstellungen (meine Wahl), um GitHubs Grenze von 60 anonymen Abfragen pro Stunde und IP nicht zu berühren.
- **Fehler:** Fehler bei der Startprüfung bleiben still.
- **Neue Version gefunden:** Ein Hinweis in der Statusleiste: „Version 1.4.1 verfügbar“ mit „Ansehen“. Kein Fenster beim Start.

### Dialog „Nach Updates suchen“

Erreichbar über „Hilfe → Nach Updates suchen…“ und den Hinweis in der Statusleiste. Zustände:

- **Prüfung läuft.**
- **„RAK ist aktuell (Version 1.4.0).“**
- **Neue Version:** „Version 1.4.1 vom 15.12.2026“, darunter die Änderungen als Text mit Bildlauf. Knöpfe: „Jetzt installieren“ (bei `install`) oder „Download-Seite öffnen“ (bei `link`), und „Später“.
- **Fehler:** z. B. „Keine Verbindung zu GitHub“ oder „Die neue Version konnte nicht geprüft werden“, mit „Erneut versuchen“.

Ein „Diese Version überspringen“ gibt es nicht. Wer keine Hinweise will, schaltet die Startprüfung ab (meine Wahl, um den Plan klein zu halten).

### Installation

Befehl `update_install()` ohne Argumente; er nutzt das in `AppState` gemerkte, geprüfte Verzeichnis.

1. **Bestätigung:** Native Bestätigung des Kerns, zweisprachig wie die anderen nativen Fenster: „RAK 1.4.1 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der Windows-Installer.“ Auf dem Mac stattdessen: „… öffnet die Installationsdatei im Finder. Ziehen Sie Remote Army Knife dann in den Ordner Programme.“ Knöpfe „Installieren“ und „Abbrechen“.
2. **Datei wählen:**
   - Windows: das MSI mit `lang` gleich der Oberflächensprache; gibt es keins, `en-US`.
   - macOS: `macos-dmg`.
3. **Laden:** in einen neuen, zufällig benannten Ordner unter dem Temp-Ordner. Größe höchstens die `size` aus dem Verzeichnis und höchstens 200 MiB. SHA-256 muss gleich sein. Bei Abweichung wird die Datei gelöscht und gemeldet, nichts gestartet.
4. **Übergeben:**
   - **Windows:** Die Datei bleibt bis zum Start mit Schreibsperre geöffnet (`FILE_SHARE_READ`), damit sie zwischen Prüfung und Start nicht ausgetauscht werden kann. RAK startet `msiexec /i "<Datei>"` mit normaler Oberfläche; eine UAC-Abfrage erscheint wie bei jeder Installation. Danach sperrt RAK den Tresor (ungespeicherte Änderungen landen wie bei jeder Sperre in der Wiederherstellungskopie), trennt die Verbindungen und beendet sich.
   - **macOS:** RAK öffnet die DMG mit `open`, sperrt den Tresor, trennt die Verbindungen und beendet sich.
5. **Fortschritt:** Die Oberfläche zeigt den Download-Fortschritt. Abbrechen ist möglich; dann wird die Teil-Datei gelöscht.

Zur Quarantäne auf dem Mac (meine Wahl): RAK setzt an der geladenen DMG kein Quarantäne-Attribut. Die Prüfung von Signatur und Prüfsumme ersetzt hier Apples Erststart-Prüfung, und der Benutzer muss nicht bei jedem Update „Trotzdem öffnen“ wählen. Die Alternative wäre das Attribut zu setzen: dann gilt Apples Ablauf wie bei einem Browser-Download.

### Sicherheit (Zusammenfassung)

| Bedrohung | Schutz |
|---|---|
| Übernommenes GitHub-Konto tauscht Dateien | Signatur des Verzeichnisses (Schlüssel nicht auf GitHub); Prüfsumme je Datei; Abgleich der DMG-Prüfsumme mit dem Mac vor dem Signieren (für den Fall, dass die Mac-Dateien über GitHub kommen) |
| Mitlesen oder Ändern unterwegs | TLS und Signatur |
| Downgrade oder Wiedereinspielen eines alten Release | `version` im signierten Inhalt, gleich Tag, größer als laufende Version |
| Riesige Antworten | Größengrenzen für Verzeichnis und Dateien |
| Kompromittierte Seite (Skript) | Keine URL oder Pfad von der Oberfläche; Installation nur nach nativer Bestätigung; Befehle ohne Argumente |
| Austausch der geladenen Datei durch ein lokales Programm | Schreibsperre bis zum Start; ein Rest bleibt, wenn ein Programm unter demselben Benutzer schon vorher Zugriff hat (das könnte auch RAK selbst verändern) |
| Gestohlener Release-Schlüssel | Passwortschutz; Wechsel über den Reserve-Schlüssel; ein Rest bleibt |
| Zurückhalten von Updates („freeze“) | Nicht erkennbar; ein Rest bleibt |

**Grenzen (bleiben bewusst offen):**

- Portable-Nutzer folgen der Release-Seite und laden ein Zip, das RAK nicht prüft; auch die `SHA256SUMS`, mit denen sie vergleichen könnten, liegen auf GitHub.
- Ein übernommenes GitHub-Konto kann Releases zurückhalten, löschen oder ein älteres als „latest“ markieren („freeze“), aber RAK nichts installieren lassen.
- Zwischen dem Start des Installers (`msiexec` unter Windows, `open` am Mac) und dem Lesen der Datei gibt es ein kurzes Fenster, in dem ein anderes Programm desselben Benutzers sie tauschen könnte. Am Mac gibt es keine Dateisperre und kein Quarantäne-Flag.
- Wer die Release-Schlüsseldatei samt Passwort stiehlt, kann Updates signieren; der Reserve-Schlüssel dient dazu, ihn zu ersetzen.

### Test-Build für die Abnahme von Hand (meine Wahl)

Repository-Adresse und öffentliche Schlüssel sind fest eingebaut. Ein Test-Release im echten Repository würde allen fünf PCs als „latest“ angeboten. Darum gibt es einen Test-Schalter:

- **Cargo-Feature `update-test`:** tauscht die Adresse gegen einen lokalen Testserver (`127.0.0.1`, auch per HTTP, nur in diesem Feature) und die eingebauten öffentlichen Schlüssel gegen Test-Schlüssel. Deren geheimer Teil liegt nur als Test-Datei im Repo und ist ausdrücklich wertlos.
- **Kennzeichnung:** Ein solcher Build zeigt im Fenstertitel und im Über-Dialog „TEST-BUILD (Updates)“.
- **Testserver:** Ein kleines Skript (z. B. `scripts/update-test-server.mjs`) liefert Release-JSON, Verzeichnis, Signatur und eine Installationsdatei mit höherer Version. Damit lassen sich auf Windows die Übergabe an `msiexec` und auf dem Mac `open` mit der nativen Bestätigung echt durchklicken.
- **Schutz der Release-Skripte:** `release.ps1` und `release-macos.sh` verweigern einen Build mit diesem Feature. RAK fragt der Release-Build beim Prüfschritt ab, ob die echten Schlüssel eingebaut sind.

### Mac-Teil

Parallel in der Mac-Sitzung:

- DMG öffnen, beenden, native Bestätigung auf dem Mac;
- Abnahme mit dem Test-Build und dem Testserver;
- `scripts/release-macos.sh` bekommt nur eine Zeile, die am Ende die SHA-256 der DMG deutlich ausgibt (für den Abgleich vor dem Signieren), plus den Schutz gegen das Test-Feature. Sonst ändert es sich nicht.

Die Mac-Prüfsummen fließen auf dem Windows-PC ins Verzeichnis ein.

### Tests (Mindestumfang)

- **Verzeichnis prüfen:**
  - gültige Signatur von Release- und Reserve-Schlüssel;
  - falscher Schlüssel, geänderte Bytes, falsches `product`;
  - `version` ungleich Tag, gleich oder kleiner als die laufende Version;
  - zu groß, zu viele Einträge.
- **Dateiwahl:** Sprache vorhanden, Rückfall auf `en-US`, portabel → `link`, Mac → DMG.
- **Download:** Größe überschritten, Prüfsumme falsch (Datei gelöscht, nichts gestartet), Host außerhalb der Liste, Weiterleitung auf fremden Host.
- **Befehle:** `update_install` ohne vorheriges `update_check` wird abgelehnt.
- **Werkzeug `rak-sign`:**
  - `keygen`, dann `sign`, dann `verify` ergibt dasselbe, was RAK akzeptiert;
  - falsches Passwort;
  - fehlende Mac-Datei ohne `--windows-only`;
  - Prüfsummen-Abgleich mit „nein“ signiert nichts;
  - `--key` mit dem Reserve-Schlüssel.
- **Release-Schutz:** `release.ps1` lehnt einen Build mit `update-test` ab.
- **Ende-zu-Ende in einem Test:** Ein lokaler HTTPS-Testserver liefert Release-JSON, Verzeichnis und Datei (Host-Liste im Test überschreibbar, nur in Tests). Die Prüfung erkennt die neue Version, die Installation lädt und prüft, und das Starten wird im Test durch einen Stub ersetzt.
- **Oberfläche (Vitest):**
  - Statusleisten-Hinweis;
  - Dialogzustände;
  - Einstellung ein/aus;
  - der Änderungstext wird als Text gezeigt, nicht als HTML.

## Was dem Builder bleibt

- HTTP-Client und TLS-Features; Proxy-Unterstützung.
- Genaue Host-Liste nach heutigem GitHub.
- Zeitlimits und Wiederholungen.
- Signaturformat (roh oder Base64).
- Aufbau von `rak-sign` (eigenes Crate oder `xtask`).
- Layout der Dialoge.
- Wo die 12-Stunden-Marke gespeichert wird.
- Wie RAK sich nach der Übergabe sauber beendet (vorhandene Beenden-Logik nutzen).
