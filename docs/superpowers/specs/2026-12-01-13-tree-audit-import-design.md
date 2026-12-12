# Plan 13: Baum, Ordner-Symbole, Änderungsprotokoll, Bulk-Import/-Export – Entwurf

Stand: 2026-12-01. Ziel-Release: **RAK 1.5.0**. Auftraggeber: René (Team von 5 Personen, ein gemeinsamer Tresor auf einer SMB-Freigabe, Windows und macOS).

## 1. Absicht und Warum

RAK soll im Teamalltag mit vielen Sitzungen übersichtlicher und schneller zu bedienen sein, und Änderungen am gemeinsamen Tresor sollen nachvollziehbar werden.

- **Mehr Platz für Tabs:** Die Seitenleiste soll sich mit einem immer sichtbaren Knopf ein- und ausblenden lassen (wie in der Claude-Desktop-App), nicht nur über das Menü.
- **Schneller zu den häufigen Sitzungen:** ein Favoriten-Ordner ganz oben im Baum.
- **Orientierung in großen Bäumen:** Ordner bekommen ein Symbol und eine Farbe (Kunde, Standort, Rechenzentrum …), für das ganze Team gleich.
- **Nachvollziehbarkeit:** Ein Änderungsprotokoll zeigt, wer wann was am Tresor geändert hat (Entwurf vom Auftraggeber am 2026-11-30 bestätigt: „ja perfekt so stelle ich mir das vor“).
- **Große Netzwerkstrukturen in Notepad bearbeiten:** Die Sitzungsliste lässt sich als einfache, sprechende XML-Datei exportieren, in einem Texteditor umbauen und auf einen Schlag wieder importieren. Ohne Passwörter und andere Sicherheitsdaten.

Leitlinie bleibt „Security by Design, rocksolid“.

## 2. Ziele, Nicht-Ziele, Anti-Ziele

**Ziele**
- Alle fünf Teile in einem Release 1.5.0, mit **einem** Wechsel des Tresorformats (Abschnitt 8).
- Nichts davon schwächt die Schutzmechanismen aus 1.3 (Rollback-Schutz, bestätigte Ziele, native Bestätigungen).

**Nicht-Ziele**
- Kein Import aus Fremdformaten (mRemoteNG, MobaXterm, RoyalTS …). Nur das eigene XML.
- Lesende Zugriffe (Öffnen, Verbinden, Export) werden nicht protokolliert. Das Protokoll zeichnet nur Änderungen am Tresor auf.
- Keine Bearbeitung von Zugangsdaten oder bekannten Hosts per Datei.
- Keine frei wählbaren Symbole oder Farben (keine Bilddateien, kein Farbwähler).

**Anti-Ziele (wäre ein Fehlschlag, auch wenn es technisch läuft)**
- Ein Passwort, Schlüssel, eine Passphrase oder ein Host-Fingerabdruck landet in der Exportdatei oder im Protokoll.
- Ein Import leitet ein gespeichertes Passwort unbemerkt an ein neues Ziel weiter (siehe 7.6).
- Eine alte oder gekürzte Datei löscht ohne bewusste, doppelte Bestätigung Sitzungen der Kollegen.
- Ein Kollege mit 1.4 speichert und Symbole, Farben oder Protokolleinträge gehen dabei stillschweigend verloren.
- Das Protokoll lässt sich unbemerkt kürzen oder umschreiben.

## 3. Rahmenbedingungen

- Tauri 2 (Rust-Kern + React/TS). Tresor-Logik in `crates/rm-vault` (`model.rs`, `merge.rs`, `format.rs`, `store.rs`), App-Logik in `src-tauri/src/service.rs`, Baum in `src/layout/SessionTree.tsx`, Hauptfenster in `src/layout/MainWindow.tsx`.
- Gemeinsamer Tresor: Speichern läuft unter der Schreibsperre (`writelock.rs`) und führt per Drei-Wege-Merge pro Datensatz zusammen (`merge.rs`). Neue Daten müssen dort sauber mitlaufen.
- Persönliche Werte (Favoriten, Schriftgröße, Telnet-Bestätigung, bestätigte Ziele) liegen bei **Team-Tresoren** seit 1.2/1.3 in den lokalen Einstellungen (`settings.rs`). In **persönlichen Tresoren** steht der Favorit weiterhin in `Session.favorite` im Tresor (`service.rs`). Das bleibt so (meine Entscheidung): Der Favoriten-Ordner liest den wirksamen Wert (`SessionSummary.favorite`), egal woher. Favoriten-Wechsel werden in keinem Tresor protokolliert, und der Export schreibt keine Favoriten.
- Dateipfade nur aus den eigenen Dateidialogen des Kerns (Regel aus Plan 10). Das gilt auch für Import und Export.
- Heikle Schritte bestätigt ein natives Fenster des Kerns, nicht die Seite (Regel aus Plan 10).
- Texte in 5 Sprachen (de, en, fr, es, it). Änderungen mit Nicht-ASCII-Zeichen an Locale-Dateien nur über ein Node-Skript, danach `npm run translations`.
- Keine neuen Abhängigkeiten ohne Rückfrage beim Auftraggeber. `quick-xml` ist bereits (transitiv) im Lockfile.
- `npm run check` muss grün bleiben. Neue Tests für jede Regel in diesem Dokument.

## 4. Ansätze

| | Ansatz | Abwägung |
|---|---|---|
| **A** | **Alles in einem Plan, ein Release 1.5.0** (gewählt vom Auftraggeber) | Ein Formatwechsel, ein Pflicht-Update. Größerer Plan (etwa 14 Aufgaben); Import/Export kommt erst mit dem Protokoll. |
| B | Zwei Releases: 1.5 ohne Formatwechsel (Knopf, Favoriten, Import/Export), 1.6 mit Symbolen/Farben und Protokoll | Schneller Nutzen, das heikle Protokoll in einem eigenen Plan. Vom Auftraggeber nicht gewählt. |
| C | Zwei Pläne mit je eigenem Formatwechsel | Zwei Pflicht-Updates fürs Team. Verworfen. |

Der Auftraggeber hat **A** gewählt. Das Pflicht-Update aller Teammitglieder auf 1.5 ist ausdrücklich in Ordnung („ja das ist in ordnung … das sie auf die neue Version müssen“).

## 5. Seitenleiste ein-/ausblenden (entschieden)

Heute: Ansicht → „Seitenleiste anzeigen“ (Zustand nur im Speicher, kein Kürzel).

- **Knopf** mit Seitenleisten-Symbol ganz links oben, **immer sichtbar und an derselben Stelle**, ob die Leiste offen oder geschlossen ist (wie in der Claude-Desktop-App). Tooltip: „Seitenleiste ein-/ausblenden (Strg+Umschalt+B)“, auf macOS mit ⌘⇧B.
- **Tastenkürzel Strg+Umschalt+B** (macOS ⌘⇧B). Nicht Strg+B, weil tmux und Editoren das in SSH-Sitzungen brauchen.
- **RAK merkt sich den Zustand** in den lokalen Einstellungen und startet so, wie man es verlassen hat. Die Breite merkt es sich schon.
- Der Menüeintrag unter Ansicht bleibt. Bestehende Wege, die die Leiste öffnen (Strg+T, „+“ für einen neuen Tab), öffnen sie weiterhin.
- Wohin genau der Knopf kommt (Zeile der Tab-Leiste oder über der Suche, solange er an derselben Bildschirmstelle bleibt), entscheidet der Umsetzer.

## 6. Favoriten-Ordner (entschieden)

- Ein **virtueller Ordner „Favoriten“** mit Stern-Symbol ganz oben im Baum. Er listet **zusätzlich** alle Sitzungen, die *dieser Nutzer* als Favorit markiert hat. Der echte Baum darunter bleibt unverändert.
- Favoriten sind persönlich (lokale Einstellungen), der Ordner ist es also auch. Der Tresor ändert sich dafür nicht.
- **Meine Entscheidungen** (vom Auftraggeber noch nicht ausdrücklich bestätigt):
  - Der Ordner erscheint nur, wenn es mindestens einen Favoriten gibt.
  - Auf- und Zuklappen merkt sich RAK lokal.
  - Eine Sitzung auf „Favoriten“ ziehen macht sie zum Favoriten. Aus dem Ordner herausziehen verschiebt nichts (er ist nur eine Ansicht); entfernt wird ein Favorit wie bisher über das Kontextmenü.
  - Doppelklick, Kontextmenü und Suche funktionieren dort wie im echten Baum; die Suche filtert auch den Favoriten-Ordner.
  - Der Favoriten-Ordner hat kein Symbol- und Farbmenü und lässt sich nicht umbenennen, löschen oder verschieben.

## 7. Ordner-Symbole und -Farben (entschieden)

- Jeder Ordner hat ein **Symbol** und eine **Farbe**, im Tresor gespeichert und damit fürs Team gleich. Neue Felder am `Folder`: `icon` und `color`, beide optional (fehlt = Standard).
- **Symbole (10):** Ordner (Standard), Firma/Gebäude, Standort (Pin), Rechenzentrum/Rack, Cloud, Netzwerk/Switch, Kunde/Person, Labor, Sicherheit/Schild, Zuhause. Gespeichert als feste Schlüssel (`folder`, `company`, `site`, `datacenter`, `cloud`, `network`, `customer`, `lab`, `security`, `home`).
- **Farben:** eine feste Palette von etwa 8 Farben plus „keine Farbe“, die in hellem und dunklem Design lesbar ist. Gespeichert als feste Schlüssel (z. B. `blue`, `green` …), nicht als Hex-Werte, damit das Aussehen pro Design gewählt werden kann.
- **Bedienung:** Rechtsklick auf einen Ordner → „Symbol und Farbe…“, und dieselbe Auswahl im Ordner-Dialog.
- Unbekannte Schlüssel (aus einer späteren Version) werden als Standard angezeigt und beim Speichern **unverändert erhalten**, nicht gelöscht.
- Symbole als eigene kleine SVGs im Code (keine neue Abhängigkeit, kein Emoji mehr wie heute `📁`). So sehen sie auf Windows und macOS gleich aus.
- Merge: Symbol und Farbe sind Teil des Ordner-Datensatzes und laufen durch den bestehenden Drei-Wege-Merge. Ändern zwei Kollegen gleichzeitig denselben Ordner unterschiedlich, ist das ein normaler Konflikt.

## 8. Tresorformat 4 und Kompatibilität

- Symbole, Farben und das Protokoll stehen im verschlüsselten Tresor. RAK 1.4 kennt sie nicht und würde sie beim Speichern verwerfen. Deshalb schreibt 1.5 **Formatversion 4** (`FORMAT_VERSION` von 3 auf 4).
- **Jeder Tresor wird mit dem ersten Speichern in 1.5 zu Version 4**, auch persönliche Tresore, weil jedes Speichern Protokolleinträge erzeugt.
- 1.4 und älter lehnen Version 4 ab (`vault.unsupported_version`). Der Umsetzer prüft, dass 1.4 dabei eine verständliche Meldung zeigt, und dass sie auf das Update verweist. Ist die Meldung von 1.4 unverständlich, wird das in README und Changelog deutlich erklärt („Alle im Team zuerst auf 1.5 aktualisieren“).
- Vor dem ersten Speichern als Version 4 in einem **Team-Tresor** fragt RAK einmal nach (wie bei der Team-Umstellung in 1.2): „Dieser Tresor wird für RAK 1.5 umgestellt. Kollegen mit RAK 1.4 oder älter können ihn danach nicht mehr öffnen, bis sie aktualisieren.“
- **Lehnt der Nutzer ab** (meine Entscheidung, nach dem bestehenden Muster der Frage `vault.upgrade_question` aus 1.2): Die Änderung wartet im Speicher, der Speicherproblem-Dialog und die Statusleiste bieten das Speichern erneut an, und RAK schreibt **nie** eine Version 3, die Protokoll oder Symbole verliert. Bis zur Zustimmung wird also nichts gespeichert; beim Sperren landet die wartende Änderung wie heute in der Wiederherstellungskopie.
- 1.5 öffnet weiterhin alle älteren Versionen (1–3).
- Rollback-Schutz und Wiederherstellung aus Sicherung (Plan 10) bleiben unverändert und funktionieren mit Version 4.

## 9. Änderungsprotokoll (bestätigt am 2026-11-30, hier ausgearbeitet)

### 9.1 Was der Nutzer sieht

- **Tresor → „Änderungsprotokoll…“** öffnet eine Liste mit Spalten: Zeit, Benutzer@Rechner, Aktion, Art (Ordner, Sitzung, Zugangsdaten, Bekannter Host, Tresor), Name, geänderte Felder.
- **Filter:** nach Benutzer, Zeitraum und Sitzung (bzw. Datensatz).
- **Export** der gefilterten Liste als **CSV** oder **JSON**, über den eigenen Dateidialog des Kerns.
- Zeigt die Integritätsprüfung (9.4) ein Problem, steht oben ein deutlicher Hinweis.

### 9.2 Was protokolliert wird

Jede Änderung, die gespeichert wird:
- Ordner, Sitzung, Zugangsdaten, bekannter Host: angelegt, geändert, gelöscht, verschoben.
- Tresor-Ereignisse: Master-Passwort geändert, Wiederherstellung aus Sicherung, „Meinen Stand zurückschreiben“ nach einem Rollback, Umstellung auf Format 4, Import (siehe 10), Kürzung des Protokolls (9.5).
- Bei „geändert“ die **Namen der geänderten Felder** und bei unkritischen Feldern alter → neuer Wert (z. B. `host: 10.0.0.1 → 10.0.0.2`).
- **Geheimnisse nie mit Wert:** Passwort, privater Schlüssel, Passphrase erscheinen nur als „Passwort geändert“ bzw. „Schlüssel geändert“. Auch keine Hashes oder Längen davon.
- Merge-Ergebnisse (übernommene Änderungen von Kollegen) werden nicht doppelt protokolliert. Jeder Eintrag stammt von dem Rechner, der die Änderung gemacht hat.
- **Wann die Einträge entstehen** (meine Entscheidung): nicht beim Bearbeiten, sondern **beim Schreiben**, aus dem Vergleich „zuletzt gelesener Stand (base) → tatsächlich geschriebener, zusammengeführter Stand“, beschränkt auf Datensätze, die *dieser* Rechner geändert hat (dieselbe Unterscheidung, die `stamp_kind` in `merge.rs` für `modified_by` schon trifft). Wählt der Nutzer im Konfliktdialog die Version des Kollegen, entsteht für seine verworfene Änderung kein Eintrag. So steht im Protokoll nur, was wirklich in der Datei gelandet ist.
- Tresor-Ereignisse ohne Datensatz (Master-Passwort, Wiederherstellung, Zurückschreiben, Umstellung, Import-Sammeleintrag, Kürzung, Bestätigung eines Prüfhinweises) merkt sich der Kern als wartende Ereignisse und schreibt sie beim nächsten Schreiben mit.
- Ein Import erzeugt einen Eintrag pro geändertem Datensatz, jeweils mit dem Vermerk „per Import“, plus einen Sammeleintrag „Import: 12 neu, 5 geändert, 3 gelöscht“.

### 9.3 Speicherung und Kette

- Die Einträge liegen **im verschlüsselten Tresor**, als neue Liste in `VaultData`. Sie werden nur angehängt, nie geändert.
- Jeder Eintrag hat: laufende Nummer, Zeit (UTC, ms), `benutzer@rechner`, Aktion, Art, Datensatz-ID, Name zum Zeitpunkt, geänderte Felder, Vermerk (z. B. „per Import“), Hash des vorigen Eintrags und den eigenen Hash (SHA-256 über die kanonische Form des Eintrags inklusive Vorgänger-Hash).
- **Verkettung beim Schreiben:** Neue Einträge warten im Speicher. Erst beim eigentlichen Schreiben, unter der Schreibsperre und nach dem Zusammenführen mit der Datei auf der Freigabe, bekommen sie ihre Nummern und werden an das Ende der Kette der Datei angehängt. Weil die Schreibsperre Schreibvorgänge nacheinander ordnet, bleibt die Kette linear, auch bei gleichzeitiger Arbeit mehrerer Kollegen.
- Der Merge behandelt die Protokoll-Liste nicht als Datensätze mit Konflikten. Die Einträge der Datei bleiben unverändert, die eigenen wartenden werden angehängt.

### 9.4 Integritätsprüfung

- Jeder Rechner merkt sich in seinen lokalen Einstellungen pro Tresor eine **Kettenmarke**: laufende Nummer und Hash des neuesten Eintrags, den er gesehen hat. Das ist analog zur Rollback-Marke aus Plan 10.
- Beim Öffnen und bei jeder Übernahme der Datei prüft RAK:
  1. Die Kette ist in sich lückenlos und alle Hashes stimmen.
  2. Der Eintrag mit der gemerkten Nummer existiert noch und hat den gemerkten Hash (sofern er nicht durch eine protokollierte Kürzung entfernt wurde, 9.5).
- Schlägt das fehl: deutlicher Hinweis „Das Änderungsprotokoll wurde verändert oder gekürzt“ im Protokollfenster und in der Statusleiste. Der Tresor bleibt nutzbar; das Protokoll wird nicht repariert und nicht überschrieben.
- **Nach einem Fehlschlag** (meine Entscheidung): Die Kettenmarke dieses Rechners bewegt sich **nicht** weiter, der Hinweis bleibt also bei jedem Öffnen stehen. Neue Einträge werden trotzdem an das Ende der Kette in der Datei angehängt (sonst könnte niemand mehr speichern). Der Nutzer kann im Protokollfenster „Hinweis gesehen“ wählen, nach einer nativen Bestätigung. Das schreibt einen Protokolleintrag „Prüfhinweis bestätigt (gemerkt: Nr. X, gefunden: …)“ und setzt erst dann die Marke auf den aktuellen Stand. Der Befund geht so selbst ins Protokoll ein und verschwindet nicht still.
- **Wiederherstellung aus Sicherung und „Meinen Stand zurückschreiben“** (meine Entscheidung): Beide stellen Sitzungen, Ordner usw. wieder her, **nicht das Protokoll**. Bei der Wiederherstellung übernimmt RAK das Protokoll der aktuellen Datei bzw. des Stands im Speicher, je nachdem, welches die längere gültige Kette hat, die die eigene Marke enthält, und hängt den Eintrag „Wiederherstellung aus Sicherung (Revision …)“ an. Beim Zurückschreiben ist das Protokoll im Speicher ohnehin die Obermenge. Andere Rechner sehen dadurch keinen Fehlalarm. *Umsetzung (Nachtrag 2026-12-12):* RAK vergleicht die Ketten nicht. Die Wiederherstellung nimmt immer die Kette der Datei (Merge-Pfad), das Zurückschreiben nach einem Rollback die Kette im Speicher. In allen erreichbaren Fällen ist das Ergebnis dasselbe wie beschrieben (Final-Review Plan 13, Punkt 17).
- **Ehrliche Grenze (bestätigt):** `benutzer@rechner` ist selbst gemeldet. Wer das Master-Passwort hat, kann neue, falsche Einträge schreiben. Erkannt wird nur das Löschen oder Umschreiben **bereits gesehener** Einträge. Das steht so in README und im Protokollfenster.

### 9.5 Aufbewahrung

- Grenze: Einträge älter als **2 Jahre** oder über **50.000 Einträge** werden beim Schreiben entfernt, die ältesten zuerst. Beide Werte sind einstellbar und gelten für den ganzen Tresor (gespeichert im Tresor, nicht pro Rechner).
- **Ändern der Grenzen** (meine Entscheidung): in Tresor → Änderungsprotokoll → „Aufbewahrung…“. Mindestwerte **90 Tage** und **1.000 Einträge**. Ein Senken der Grenzen braucht eine native Bestätigung mit der Zahl der Einträge, die dadurch wegfallen, und ist selbst ein Protokolleintrag (alter → neuer Wert). Die Einstellung ist ein eigener Tresor-Datensatz, der im Merge wie ein normaler Datensatz behandelt wird (gleichzeitige unterschiedliche Änderung = Konflikt). Wer das Master-Passwort hat, kann so trotzdem bis auf die Mindestwerte kürzen; das fällt unter die ehrliche Grenze in 9.4.
- Eine Kürzung ist selbst ein Protokolleintrag. Er enthält die Nummer und den Hash des letzten entfernten Eintrags als neuen Anker. Die Prüfung 9.4 akzeptiert eine gemerkte Marke unterhalb dieses Ankers, wenn die Kürzung ordnungsgemäß protokolliert ist.
- **Wie gekürzt wird** (nach dem Review vom 2026-12-02 festgelegt): in Schüben, damit nicht jedes Speichern einen Kürzungseintrag schreibt. Über der Höchstzahl wird auf 90 % davon gekürzt, nach Alter erst, wenn der älteste Eintrag die Grenze um ein Zehntel (mindestens einen Tag) überschritten hat. Das Alter misst RAK an der Zeit des Teams, nicht an der Uhr des speichernden Rechners: am neuesten Eintrag eines anderen Schreibers, höchstens bis zur eigenen Uhrzeit. Ein Rechner, dessen Uhr Jahre vorgeht, löscht so nichts. Es bleiben **immer mindestens 1.000 Einträge**, auch nach Alter. Ein kleines Team behält deshalb auch Einträge, die älter als die Altersgrenze sind.
- **Was die Prüfung 9.4 als Kürzung gelten lässt:** Beginnt das Protokoll nach einer Kürzung, muss es mindestens 1.000 Einträge enthalten, egal wo die eigene Marke liegt. Die Zeit im Kürzungseintrag zählt nicht, weil die Uhr des kürzenden Rechners falsch gehen kann. Eine Kürzung auf weniger als 1.000 Einträge schreibt RAK nie. Jeder Rechner mit Marke meldet sie als „verändert oder gekürzt“. Die ehrliche Grenze aus 9.4 ist damit nur noch eine gefälschte Kürzung, die mindestens 1.000 Einträge stehen lässt.
- Größe: 50.000 Einträge sind grob 10 MB im Tresor, und jedes Speichern schreibt den ganzen Tresor über die Freigabe. Der Umsetzer misst Speicherdauer und Dateigröße mit 50.000 Einträgen und dokumentiert das Ergebnis. Ist es zu langsam, ist eine kompaktere Speicherung (z. B. Kompression im verschlüsselten Teil) seine Entscheidung.

## 10. Bulk-Import/-Export als XML (entschieden)

### 10.1 Zweck

Große Netzwerkstrukturen in einem einfachen Texteditor bearbeiten und dann auf einen Schlag ins Programm übernehmen. Die Datei soll einfach und sprechend sein; XML war der Vorschlag des Auftraggebers.

### 10.2 Bedienung

- **Datei → „Sitzungsliste exportieren…“** schreibt den ganzen Baum.
- **Rechtsklick auf einen Ordner → „Diesen Ordner exportieren…“** schreibt nur diesen Teilbaum (meine Entscheidung).
- **Datei → „Sitzungsliste importieren…“** liest eine Datei, zeigt eine Vorschau und ändert erst nach Bestätigung.
- Pfade nur über die eigenen Dateidialoge des Kerns.

### 10.3 Dateiformat (Version 1)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<rak-sessions version="1">
  <folder id="…" name="Kunde A" icon="company" color="blue">
    <folder id="…" name="Standort Wien" icon="site">
      <session id="…" name="core-sw01" protocol="ssh" host="10.1.0.1" port="22" user="admin" credential="Netzwerk-Admin"/>
      <session id="…" name="fw01" protocol="ssh" host="10.1.0.254" user="admin" auth="password"/>
      <session id="…" name="dc01" protocol="rdp" host="dc01.kunde-a.local"/>
    </folder>
  </folder>
  <session name="Testlabor" protocol="vnc" host="192.168.50.10" notes="nur lesen"/>
</rak-sessions>
```

- **Elemente:** `rak-sessions` (Wurzel, `version="1"`), `folder` (verschachtelbar), `session`.
- **Ordner-Attribute:** `id` (vom Export, optional), `name` (Pflicht), `icon`, `color`.
- **Sitzungs-Attribute:**
  - `id` (vom Export, optional);
  - `name`, `protocol` (`ssh`, `telnet`, `sftp`, `rdp`, `vnc`), `host` sind Pflicht;
  - `port`: fehlt = Standard des Protokolls;
  - `user`;
  - `credential`: Name eines zentralen Zugangsdaten-Eintrags im Tresor;
  - `auth`: `none`, `agent`, `password`, `key`; nur Auskunft, siehe 10.5;
  - `notes`.
- Sitzungsoptionen (Schriftgröße, RDP-Auflösung, Tunnel …) sind in Version 1 **nicht** in der Datei. Bei einer bestehenden Sitzung bleiben sie unverändert; neue Sitzungen bekommen die Standardwerte (meine Entscheidung, hält die Datei einfach).
- Export: eine Sitzung pro Zeile, Attribute in fester Reihenfolge, Einrückung mit zwei Leerzeichen, UTF-8, Ordner und Sitzungen alphabetisch wie im Baum. Kein Persönliches (Favoriten) in der Datei.

### 10.4 Was nie in der Datei steht

Passwörter, private Schlüssel, Passphrasen, Inhalte zentraler Zugangsdaten (nur ihr **Name**), bekannte Hosts und Fingerabdrücke, persönliche Einstellungen, bestätigte Ziele. Ein Test stellt sicher, dass der Export eines Tresors mit gesetzten Geheimnissen keinen ihrer Werte enthält.

### 10.5 Import: Zuordnung und Wirkung

- **Zuordnung:**
  - Mit `id`: genau diese Sitzung bzw. dieser Ordner, auch wenn in der Datei umbenannt oder verschoben.
  - Ohne `id`: über **Ordnerpfad + Name**. Gibt es dort genau eine Sitzung mit dem Namen, ist sie gemeint; sonst wird neu angelegt.
  - Eine `id`, die es im Tresor nicht gibt, wird wie „ohne id“ behandelt (z. B. Datei aus einem anderen Tresor).
- **Wirkung auf bestehende Sitzungen:** Attribute in der Datei überschreiben die Werte. Fehlende optionale Attribute bedeuten den Standard, nicht „unverändert“ – außer bei den Optionen (10.3) und bei der Anmeldung (unten). **Meine Entscheidung**, damit die Datei das zeigt, was nachher gilt.
- **Anmeldung** (meine Entscheidung; Leitlinie: ein Import löscht ein Geheimnis nur, wenn die Datei es ausdrücklich verlangt):
  - Der Export schreibt immer genau eines: `credential="Name"` bei zentralen Zugangsdaten, sonst `auth="…"` (`none`, `agent`, `password`, `key`).
    - Ausnahme: Verweist eine Sitzung auf einen Zugangsdaten-Eintrag, den es nicht mehr gibt, schreibt der Export keines von beiden, damit ein Re-Import den Verweis nicht löscht.
  - `credential` und `auth` zusammen an einer Sitzung: **Fehler**.
  - `credential="Name"` → zentraler Eintrag dieses Namens. Gibt es ihn nicht oder mehrfach, ist das ein Fehler in der Vorschau.
  - **Weder `auth` noch `credential`:** bei einer bestehenden Sitzung bleibt die Anmeldung **unverändert** (samt gespeichertem Geheimnis bzw. Verweis). Bei einer neuen Sitzung: `none`.
  - `auth="password"` / `auth="key"`: Hat die bestehende Sitzung genau diese Art, bleibt das gespeicherte Geheimnis unverändert. Hat sie eine andere Art (oder ist sie neu), gibt es kein Geheimnis, das RAK setzen könnte: **Fehler in der Vorschau** („Passwort/Schlüssel kann nicht per Datei gesetzt werden; bitte in RAK eintragen“). So legt der Import nie eine Sitzung an, die „Passwort“ sagt, aber keins hat.
  - `auth="agent"` / `auth="none"` setzen diese Art, auch um einen `credential`-Verweis zu lösen. Geht dadurch ein gespeichertes Passwort oder ein Schlüssel verloren, nennt die Vorschau das ausdrücklich pro Sitzung („gespeichertes Passwort wird entfernt“).
- **Ordner:** fehlende Ordner werden angelegt; Ordner mit `id` können per Datei umbenannt oder verschoben werden.
- **Zwei Modi, der Nutzer entscheidet bei jedem Import** (Auftraggeber: „bau einfach beides ein und frage vorher und lass den User entscheiden“):
  - **„Nur hinzufügen und ändern“** (vorausgewählt): Was in der Datei fehlt, bleibt im Tresor.
  - **„Auch löschen, was in der Datei fehlt“** (bewusst anhaken): Sitzungen und leere Ordner im exportierten Bereich, die in der Datei fehlen, werden gelöscht. Beim Import eines Ordner-Exports gilt das nur innerhalb dieses Ordners.
- **Vorschau** vor jeder Änderung: Anzahl neu, geändert, gelöscht (nur im zweiten Modus), unverändert, und Fehler mit Zeilennummer. Die Liste der zu löschenden Sitzungen steht mit Namen da. Bei Fehlern wird nichts importiert (alles oder nichts).
- **Löschen braucht eine zweite, native Bestätigung** des Kerns, mit der Anzahl und den ersten Namen.
- Der Import läuft wie eine normale Änderung durch Speichern, Zusammenführen und Konfliktdialog des Team-Tresors, und erzeugt Protokolleinträge (9.2).

### 10.6 Sicherheitsregel: Import bestätigt keine Ziele

Seit 1.3 geht ein gespeichertes Passwort nur an ein Ziel, das dieser Rechner bestätigt hat. Eigene Änderungen im Editor gelten als bestätigt. **Ein Import gilt ausdrücklich nicht als eigene Bestätigung:** Ändert ein Import bei einer Sitzung mit gespeichertem Geheimnis (oder mit `credential`) Host, Port, Protokoll, Benutzer oder den Zugangsdaten-Eintrag, oder legt er eine neue Sitzung mit `credential` an, fragt RAK beim nächsten Verbinden wie bei einer Änderung eines Kollegen („Senden und merken“ / „Ohne gespeichertes Passwort verbinden“ / „Abbrechen“).

Warum: Eine fremde oder manipulierte XML-Datei könnte sonst eine Sitzung mit gespeichertem Admin-Passwort unbemerkt auf einen fremden Host umleiten.

### 10.7 Robustheit beim Einlesen

- **Keine DTDs, keine Entitäten außer den fünf XML-Standardentitäten, keine externen Verweise.** Eine Datei mit `<!DOCTYPE` wird abgelehnt (Schutz gegen XXE und Entity-Expansion).
- Größe höchstens 10 MiB, höchstens 20.000 Sitzungen und 5.000 Ordner, Verschachtelungstiefe höchstens 32.
- UTF-8, mit oder ohne BOM (Notepad schreibt teils mit BOM).
- **Unbekannte Elemente oder Attribute sind Fehler** mit Zeilennummer, damit Tippfehler (`prot="ssh"`) nicht still ignoriert werden. Ebenso ungültige Werte (Protokoll, Port außerhalb 1–65535, unbekanntes Symbol oder unbekannte Farbe, leerer Name oder Host).
- **Ausnahme für Symbol und Farbe aus einer späteren Version** (meine Entscheidung): Der Export schreibt einen unbekannten Schlüssel unverändert. Der Import akzeptiert einen unbekannten Schlüssel nur, wenn er beim zugeordneten Ordner im Tresor bereits genau so gesetzt ist (unverändert durchgereicht). Sonst ist er ein Fehler. So bleibt die eigene Exportdatei immer wieder importierbar, und Tippfehler fallen trotzdem auf.
- Steuerzeichen in Namen und Hosts werden wie in den bestehenden Dialogen behandelt (Regel aus Plan 10: unsichtbare und zeilenumbrechende Zeichen raus bzw. abgelehnt; der Umsetzer übernimmt die bestehende Normalisierung).

## 11. Was dem Umsetzer bleibt

- Genaue Position des Seitenleisten-Knopfs (5), Symbolgrafiken und Farbwerte der Palette (7).
- Kanonische Form des Protokolleintrags für den Hash, Feldnamen in `VaultData`, Aufbau der Kettenmarke.
- Layout des Protokollfensters und der Import-Vorschau.
- Ob die Protokoll-Speicherung bei 50.000 Einträgen kompaktiert werden muss (9.5).
- XML-Parser: `quick-xml` (schon im Lockfile) mit abgeschalteter DTD-Verarbeitung, oder ein gleichwertiger Weg ohne neue Abhängigkeit. Eine neue Abhängigkeit nur nach Rückfrage.

## 12. Grenzen

- `benutzer@rechner` im Protokoll ist selbst gemeldet. Wer das Master-Passwort hat, kann neue Einträge fälschen. Erkannt wird nur das Löschen oder Umschreiben bereits gesehener Einträge.
- Ein Rechner, der den Tresor zum ersten Mal sieht, hat keine Kettenmarke und kann frühere Kürzungen nicht erkennen.
- Nach dem Wechsel auf Format 4 können Kollegen mit 1.4 den Tresor nicht mehr öffnen, bis sie aktualisieren.
- Die Exportdatei ist unverschlüsselt. Sie enthält zwar keine Geheimnisse, aber Hostnamen, IP-Adressen, Benutzernamen und Notizen, also eine Karte des Netzwerks. Der Exportdialog sagt das in einem Satz.
