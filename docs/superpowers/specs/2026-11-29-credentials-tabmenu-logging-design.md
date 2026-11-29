# RAK – Anmeldedaten-Verwaltung, Tab-Menü und Sitzungsaufzeichnung – Design

Stand: 2026-11-29 · Status: Entwurf zur Freigabe · Baut auf: `2026-11-28-remote-manager-design.md` (im Folgenden „Haupt-Spec“) und RAK 1.0.0 (`main` @ cba3771)

Kennzeichnung: **(A)** = vom Auftraggeber so gewollt · **(V)** = Vorschlag von Claude, vom Auftraggeber noch nicht ausdrücklich bestätigt · **(C)** = nach der Umsetzer-Prüfung von Claude entschieden.

## 1. Worum es geht und warum

Drei Erweiterungen, gewünscht vom Auftraggeber für die tägliche Admin- und Support-Arbeit:

1. **Anmeldedaten-Verwaltung („Credential Manager“)** (A).
   - Benutzername und Passwort werden **einmal zentral** eingetragen; Sessions wählen den Eintrag per Dropdown.
   - Wird das Passwort zentral geändert, verwenden **alle Sessions, die sich darauf beziehen, sofort das neue**.
   - Jedes zentrale Passwort existiert im Tresor **genau einmal**: keine Kopien, kein „Kuddelmuddel“. Es liegt im selben Tresor und ist genauso verschlüsselt wie heute.
   - *Warum:* Passwortwechsel (z. B. Domain-Admin) in einem Schritt statt in jeder Session; weniger Tippfehler; Überblick, wer welche Anmeldung nutzt.
2. **Rechtsklick-Menü auf den Tabs** (A): eine Sitzung direkt aus dem Tab beenden.
   - Ein Abmelden der Windows-Sitzung bei RDP war gewünscht. Es geht aber nur durch blindes Tippen von Win+R → `logoff` in die Sitzung, und dieser Text kann im falschen Fenster landen. Deshalb hat der Auftraggeber entschieden: **kein Abmelden, nur „Sitzung beenden“** (A).
3. **Aufzeichnung von SSH- und Telnet-Sitzungen** (A).
   - Pro Session im Editor ein- und ausschaltbar; schreibt **lesbaren Text** in eine Datei.
   - Der Dateiname wird **automatisch aus Hostname und Zeitstempel** erzeugt.
   - *Warum:* Support-Fälle dokumentieren und das Log weitergeben.

## 2. Ziele, Nicht-Ziele, Anti-Ziele

### Ziele
- Zentrale Einträge mit Benutzername und Passwort, verwaltet in einem eigenen Dialog. Sessions verweisen darauf.
- Tab-Kontextmenü mit Sitzung beenden, Erneut verbinden, Strg+Alt+Entf senden (RDP, VNC), Duplizieren, Bearbeiten, Schließen, Aufzeichnung und Schriftgröße.
- Lesbare Logdateien für SSH und Telnet, auch mitten in einer Sitzung start- und stoppbar.

### Nicht-Ziele (später, nicht jetzt)
- SSH-Schlüssel als zentrale Einträge (V: Schlüssel bleiben pro Session; sie werden selten geteilt).
- Logs mit Zeitstempel pro Zeile oder Rohdaten mit Steuerzeichen (vom Auftraggeber abgewählt: „lesbarer Text“).
- Aufzeichnung von RDP, VNC oder SFTP (Bild bzw. kein Terminal).
- Gemeinsame Einträge über mehrere Tresore hinweg.

### Anti-Ziele (wäre ein Fehlschlag, auch wenn es „funktioniert“)
- Ein zentrales Passwort liegt in mehr als einer Kopie im Tresor, oder eine Session hält eine eigene Kopie, die veralten kann.
- Ein zentrales Passwort erreicht die Oberfläche, IPC, Logs oder die Platte im Klartext. Ausnahme wie heute: ausdrückliches Anzeigen oder Kopieren durch den Benutzer (Haupt-Spec 6.4).
- Eine Logdatei enthält ein gespeichertes Passwort oder Tastatureingaben.
- RAK tippt ungefragt oder blind Text in eine entfernte Sitzung.
- Ein bestehender Tresor öffnet nach dem Update nicht mehr oder verliert Daten.

## 3. Rahmenbedingungen

- Alle Regeln der Haupt-Spec gelten weiter, besonders 6 (Tresor), 6.4 (Geheimnisse zur Laufzeit), 8 (Härtung), 10 (5 Sprachen) und 14 (Test „keine Geheimnisse auf der Platte“).
- Verschlüsselung und Header-Aufbau bleiben unverändert. Der verschlüsselte Inhalt (`VaultData`) bekommt neue Felder.
- **Kompatibilität (C):**
  - Bestehende Tresore öffnen ohne Umbau.
  - RAK 1.0.0 prüft weder die Inhalts-Schemaversion noch unbekannte Felder. Hätte ein Tresor zentrale Einträge und Format-Version 1, würde 1.0.0 ihn öffnen und die Einträge beim nächsten Speichern still verwerfen.
  - Deshalb schreibt die neue Version die **Header-Format-Version 2**, sobald der Tresor zentrale Einträge enthält (oder eine Session darauf verweist). Sonst bleibt sie bei 1.
  - So zeigt 1.0.0 bei solchen Tresoren die vorhandene klare Meldung „mit einer neueren Version erstellt“ und kann nichts verwerfen. Tresore ohne zentrale Einträge bleiben mit 1.0.0 nutzbar.
  - Die neue Version liest Version 1 und 2.
- Portabler Modus: nichts außerhalb des Programmordners, auch keine Logs (Haupt-Spec 11).

## 4. Erwogene Ansätze

### Anmeldedaten
- **Gewählt (einziger sinnvoller Weg):** Sessions *verweisen* per ID auf einen zentralen Eintrag. Der Kern löst den Verweis erst beim Verbinden auf.
- **Verworfen:** Benutzer und Passwort beim Auswählen in die Session kopieren und bei jeder Änderung alle Kopien nachziehen. Das widerspricht dem Anti-Ziel „nur eine Kopie“, und die Kopien können auseinanderlaufen.

### Aufzeichnung
- **Gewählt (vom Auftraggeber bestätigt):** Der Text wird **aus dem Terminalbild** gelesen, Zeile für Zeile, sobald sie fertig ist, also genau so, wie sie auf dem Bildschirm steht. Die Oberfläche liefert die Zeilen, der Kern schreibt sie in eine Datei, deren Pfad der Kern bestimmt.
- **Verworfen:** Steuerzeichen im Kern aus dem Datenstrom filtern. Backspace und überschriebene Zeilen würden als Wirrwarr im Log landen.

### RDP-Abmelden – verworfen (A)
- Das RDP-Protokoll bietet dem Client kein „Abmelden“; auch mstsc kann nur trennen.
- Der einzige Weg wäre, blind Win+R → `logoff` → Enter in die Sitzung zu tippen. Öffnet sich der Ausführen-Dialog nicht, landet der Text im aktiven Fenster.
- Entscheidung des Auftraggebers: weglassen. Das Menü bietet „Sitzung beenden“.

## 5. Design

### 5.1 Anmeldedaten-Verwaltung

**Tresor-Inhalt (Kern, `rm-vault`):**
- `VaultData.credentials: Vec<Credential>`. Ein `Credential` hat:
  - `id: Uuid`
  - `name: String` (eindeutig, Groß- und Kleinschreibung egal)
  - `username: String`
  - `password: Secret`
  - `notes: String`
  - `modified_ms`
- Eine Session verweist über eine neue Anmeldeart `Auth::Credential { id }`.
  - Benutzername und Passwort kommen dann ausschließlich aus dem Eintrag.
  - Das Feld `Session.username` der Session wird in diesem Fall nicht verwendet.
- **Genau eine Kopie:** Das Passwort steht nur im `Credential`. Eine Session mit `Auth::Credential` speichert kein Passwort.
- **Kompatibilität:** Laden alter Tresore ohne `credentials` funktioniert (leere Liste). Format-Version wie in Abschnitt 3 (C).

**Verbinden:**
- Die vorhandenen Parameter-Bauer (`connect_params`, `telnet_params`, `rdp_params`, `vnc_params` in `service.rs`) lösen `Auth::Credential` auf. Daraus werden Benutzer und Passwort wie bei einem eigenen Passwort.
- Das gilt auch für den SSH-Tunnel einer VNC-Session.
- VNC verwendet nur das Passwort; VNC kennt keinen Benutzernamen.
- **Verweist eine Session auf einen gelöschten Eintrag**, verhält sie sich wie eine Session ohne gespeichertes Passwort: Beim Verbinden wird gefragt. Das ist kein Fehler.
- **Passwort beim Verbinden falsch** und der Benutzer gibt ein neues mit „Speichern“ ein:
  - Gehört die Session zu einem zentralen Eintrag, wird **der Eintrag** aktualisiert.
  - Die Rückfrage sagt das ausdrücklich: „Gilt für alle N Sessions mit ‚Domain-Admin‘.“ (V)
- Laufende Verbindungen behalten ihre Kopie für „Erneut verbinden“ wie heute. Nach einer zentralen Änderung nimmt ein neues Verbinden das neue Passwort.

**Oberfläche:**
- **Menü:** „Anmeldedaten…“ öffnet den Verwaltungsdialog.
  - Liste mit Name, Benutzername und Anzahl der nutzenden Sessions.
  - Aktionen: Neu, Bearbeiten, Löschen.
  - Passwort anzeigen und kopieren wie im Session-Editor, mit denselben Schutzregeln (Zwischenablage nach 30 s leeren, nicht in den Verlauf).
- **Löschen eines benutzten Eintrags:** Rückfrage mit Anzahl und Liste der Sessions.
  - Danach behalten die Sessions den Benutzernamen (wird aus dem Eintrag übernommen) und fragen beim Verbinden nach dem Passwort. (V)
- **Doppelte Einträge vermeiden (A):** Beim Speichern eines Eintrags mit genau gleichem Benutzer und Passwort wie ein vorhandener Eintrag weist RAK darauf hin und bietet an, den vorhandenen zu verwenden. Der Vergleich passiert im Kern; die Oberfläche bekommt nur den Namen.
- **Session-Editor, Reiter „Anmeldung“:**
  - Das Dropdown „Anmeldedaten“ bietet „Eigene Anmeldedaten“ (wie heute) oder jeden zentralen Eintrag.
  - Mit einem Eintrag werden Benutzer- und Passwortfeld ausgeblendet. Sichtbar sind dann nur der gewählte Eintrag mit Benutzernamen und eine Verknüpfung „Eintrag bearbeiten“.
  - Für SSH bleiben die Anmeldearten Schlüssel und Agent wie heute; ein zentraler Eintrag ist dort eine weitere Wahl neben „Passwort“.
- **Übernahme aus bestehenden Sessions (A):** Im Verwaltungsdialog eine Funktion „Gleiche Anmeldedaten zusammenfassen“.
  - Sie findet Sessions mit identischem Benutzer und Passwort; der Vergleich passiert im Kern, die Oberfläche bekommt nur Gruppen mit Session-Namen und Benutzernamen.
  - Pro Gruppe bestätigt der Benutzer und gibt einen Namen für den neuen Eintrag ein. Danach verweisen die Sessions auf den Eintrag, und ihre bisherigen Passwort-Kopien werden entfernt.
  - Das Ganze ist ein einziges Speichern: Entweder ist alles umgestellt oder nichts.

**Sicherheit:**
- Zentrale Passwörter gehen wie Session-Passwörter nie an die Oberfläche, außer über das ausdrückliche Anzeigen oder Kopieren.
- Die DTOs tragen nur `hasPassword` und Zählerstände.
- Der Test „keine Geheimnisse auf der Platte“ verbindet zusätzlich eine Session über einen zentralen Eintrag.

### 5.2 Tab-Kontextmenü

Rechtsklick auf einen Tab. Es erscheinen nur die Einträge, die für Protokoll und Zustand Sinn ergeben:

| Eintrag | SSH | Telnet | SFTP | RDP | VNC | Wirkung |
|---|---|---|---|---|---|---|
| Sitzung beenden | ✔ | ✔ | ✔ | ✔ | ✔ | Verbindung beenden, der Tab bleibt mit „Erneut verbinden“. Bei SSH/Telnet endet damit die Shell. Bei RDP läuft die Windows-Sitzung auf dem Server weiter (wie bei mstsc „Trennen“). |
| Erneut verbinden | ✔ | ✔ | ✔ | ✔ | ✔ | Nur im getrennten Zustand, oder als „trennen und neu verbinden“. |
| Strg+Alt+Entf senden | – | – | – | ✔ | ✔ | Sendet Strg+Alt+Entf an den entfernten Rechner, wie Strg+Alt+Ende oder der vorhandene Knopf (A). Ausgegraut, solange die Verbindung nicht steht und bei VNC „nur anzeigen“. |
| Aufzeichnung starten / beenden | ✔ | ✔ | – | – | – | Siehe 5.3. |
| Schriftgröße für diese Session speichern | ✔ | ✔ | – | – | – | Siehe 5.4; nur bei gespeicherten Sessions. |
| Duplizieren | ✔ | ✔ | ✔ | ✔ | ✔ | Neuer Tab mit derselben Session bzw. demselben Schnellverbindungsziel. |
| Session bearbeiten… | ✔ | ✔ | ✔ | ✔ | ✔ | Nur bei gespeicherten Sessions; öffnet den Editor. |
| Schließen | ✔ | ✔ | ✔ | ✔ | ✔ | Wie ✕. |
| Andere Tabs schließen | ✔ | ✔ | ✔ | ✔ | ✔ | Mit Rückfrage, wenn mehr als ein verbundener Tab betroffen ist (V). |

### 5.3 Sitzungsaufzeichnung (SSH, Telnet)

**Einstellungen pro Session** (Editor, Reiter „Erweitert“):
- „Sitzung aufzeichnen“ (ein/aus, Standard aus).
- „Ordner“ (optional). Standard:
  - installiert: `Dokumente\RAK\Logs`
  - portabel: `.\logs` neben `RAK.exe`
- Hinweistext: „Die Logdatei ist nicht verschlüsselt. Sie enthält, was der Server anzeigt, keine Eingaben.“

Ist die Option an, beginnt die Aufzeichnung mit jedem Verbinden. Über das Tab-Menü lässt sie sich jederzeit starten und beenden, auch bei Schnellverbindungen; dann wird in den Standardordner geschrieben.

**Datei:**
- **Name:** automatisch `‹Host›_‹JJJJ-MM-TT_hh-mm-ss›.txt` (A). Der Host wird für Dateinamen bereinigt (wie `sanitize_local_name`). Gibt es den Namen schon, wird `-2`, `-3` … angehängt.
- **Kopf:** RAK-Version, Session-Name, Protokoll, Host:Port, Benutzer, Startzeit.
- **Ende:** Endzeit und der Grund (getrennt, abgemeldet, Aufzeichnung beendet).
- **Format:** UTF-8, Zeilenende CRLF.
- **Inhalt:** lesbarer Text, so wie die Zeilen auf dem Bildschirm stehen:
  - ohne Farb- und Steuerzeichen;
  - umgebrochene lange Zeilen wieder zusammengefügt;
  - die gerade begonnene Zeile beim Beenden noch geschrieben.

**Ablauf:**
- Die Oberfläche liest jede Zeile aus dem Terminalbild, sobald der Cursor sie verlassen hat, und schickt sie an den Kern.
- Der Kern öffnet die Datei selbst, beim Start der Aufzeichnung. Den Pfad bildet er aus Session-Einstellung bzw. Standardordner. Die Oberfläche kann keinen Pfad vorgeben.
- Der Kern hängt die Zeilen an und schließt die Datei bei Trennen, Schließen des Tabs, „Aufzeichnung beenden“ oder Programmende.
- **Sperren des Tresors (C):** Die Aufzeichnung läuft weiter, solange die Verbindung läuft; sie hängt an der Verbindung, nicht am Tresor.
  - Grund: Die Verbindung selbst läuft beim Sperren weiter. Ein Support-Log mit Lücke wäre wertlos, und das Log enthält nur, was der Server ausgibt (siehe Sicherheit).
  - In der Datei steht dann eine Zeile „[Tresor gesperrt hh:mm:ss]“.
- **Schreibfehler** (z. B. Platte voll): Aufzeichnung beenden und Hinweis im Tab.

**Anzeige:** Während der Aufzeichnung ein roter Punkt ● im Tab und „● Aufzeichnung: ‹Datei›“ in der Statusleiste.

**Vollbildprogramme (C):**
- Programme wie `top`, `vim` oder `less` und die Menüs alter Geräte nutzen den alternativen Bildschirm.
- Für sie schreibt RAK keine Einzelzeilen, sondern einen **Schnappschuss des sichtbaren Bildschirms**, eingerahmt von „[Vollbildanzeige hh:mm:ss]“. Der Schnappschuss entsteht beim Verlassen des Vollbildmodus und beim Beenden der Aufzeichnung.
- Menüs, die per Cursorsteuerung im normalen Bildschirm zeichnen, werden zeilenweise erfasst, wie sie am Ende auf dem Schirm standen.

**Sicherheit (C):**
- Aufgezeichnet wird, was der Server anzeigt. Dazu gehören auch Befehle, die der Server beim Tippen zurückgibt, aber keine Passwort-Eingaben, die der Server nicht anzeigt.
- Der Hinweistext im Editor sagt das so.
- **Gespeicherte Geheimnisse werden aktiv entfernt:** Der Kern prüft jede Zeile vor dem Schreiben auf das gespeicherte Passwort der Session bzw. des zentralen Eintrags und ersetzt jedes Vorkommen durch `********`. Das deckt Geräte ab, die ein gesendetes Passwort zurückgeben.
- Ein Test mit einem Server, der Eingaben zurückgibt, sendet das gespeicherte Passwort und prüft, dass es in der Logdatei nicht vorkommt, weder in UTF-8 noch in UTF-16.

### 5.4 Zoom in SSH- und Telnet-Tabs

Gewünscht vom Auftraggeber (A): die Schrift im Terminal schnell größer oder kleiner machen, mit Strg + Mausrad oder ähnlich.

- **Bedienung:**
  - Strg + Mausrad, Strg + Plus und Strg + Minus ändern die Schriftgröße des Terminals in diesem Tab in 1-pt-Schritten, von 8 bis 32 pt.
  - Strg + 0 setzt auf die Schriftgröße der Session zurück. Diese steht schon heute im Editor (`font_size`).
- **Ausgangswert:** die Schriftgröße der Session. Der Zoom gilt nur für den Tab (V).
- **Dauerhaft übernehmen (V):** Das Tab-Menü bekommt „Schriftgröße für diese Session speichern“. Damit wird der aktuelle Zoom zur Schriftgröße der Session; das ist nur bei gespeicherten Sessions möglich.
- **Darstellung:** Nach dem Zoomen passt sich das Terminal an die neue Zeichengröße an (neue Spalten- und Zeilenzahl an den Server, wie beim Ändern der Fenstergröße). Kurz erscheint „120 %“ bzw. „14 pt“ im Tab.
- **Strg + Mausrad** darf nicht die ganze Oberfläche zoomen (Standardverhalten des WebView). Im Terminal wird das Ereignis abgefangen; außerhalb der Terminals bleibt es wie heute.
- **SFTP, RDP und VNC** sind nicht betroffen. RDP und VNC skalieren bereits selbst.

### 5.5 Sprachen

Alle neuen Texte gibt es in den 5 Sprachen über das Merge-Skript. Die Übersetzungstabelle (`docs/translations.html`) wird neu erzeugt.

## 6. Dem Umsetzer überlassen

- Aufbau und Layout des Verwaltungsdialogs; Reihenfolge der Menüeinträge.
- Wie die Zoom-Anzeige im Tab aussieht und wie lange sie bleibt.
- Wie die Oberfläche fertige Zeilen erkennt (xterm-Puffer, Umbruch-Kennzeichen).
- Ob Zeilen gesammelt oder einzeln an den Kern gehen.
- Name und Form der neuen Befehle; jeder neue Befehl kommt in die Allow-Liste (Haupt-Spec 8).
- Wie die Schemaversion erhöht wird, solange die Kompatibilitätsregel aus Abschnitt 3 erfüllt ist.
