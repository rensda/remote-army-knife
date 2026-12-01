# Baum, Favoriten-Ordner, Ordner-Symbole, Änderungsprotokoll – Design (Plan 13, RAK 1.5)

## Absicht und Warum

Plan 13 aus der Reihenfolge, die der Auftraggeber im Updater-Design bestätigt hat (Updater → Baum/Symbole/Protokoll → neue Protokolle). Das Team (fünf Personen, ein geteilter Tresor auf einer Freigabe) soll sich im Sessionbaum schneller zurechtfinden und nachvollziehen können, wer was am Tresor geändert hat. Heute zeigt der Tresor pro Eintrag nur den letzten Schreiber (`modified_by`), nicht was und nicht frühere Änderungen.

Der Auftraggeber hat auf Rückfragen verzichtet („Just dive in“). Alle Entscheidungen unten sind **meine Wahl** und so markiert, wo sie nicht schon festlagen.

## Heutiger Stand

- **Baum** (`src/layout/SessionTree.tsx`): verschachtelte Ordner, Drag & Drop für Sessions und Ordner, Sortierung nach Name, Filter. Welche Ordner zugeklappt sind, steht nur im Speicher und ist nach jedem Start weg.
- **Favoriten:** Stern pro Session über das Kontextmenü, gespeichert **pro PC** in `settings.json` (`personal`), nicht im Tresor. Im Baum hat der Stern keine sichtbare Wirkung.
- **Ordner** (`rm_vault::Folder`): nur `id`, `parent`, `name`, `modified_ms`, `modified_by`.
- **Format:** Version 3 für Team-Tresore. RAK verwirft beim Speichern Felder, die es nicht kennt. Eine ältere Version, die eine neuere Formatversion sieht, meldet „Dieser Tresor wurde mit einer neueren Version von Remote Army Knife erstellt. Bitte aktualisieren.“ und öffnet nicht.

## Ziele

1. **Zuklapp-Zustand bleibt erhalten:** pro PC und Tresor, über Neustarts hinweg.
2. **Favoriten-Ordner:** Ein fester Eintrag „★ Favoriten“ ganz oben im Baum zeigt alle mit Stern markierten Sessions. Er erscheint nur, wenn es mindestens einen Favoriten gibt.
3. **Ordner-Symbole:** Jeder Ordner kann ein Symbol aus einer festen Auswahl bekommen. Das Symbol gilt für das ganze Team (liegt im Tresor).
4. **Änderungsprotokoll:** Der Tresor führt eine Liste der Änderungen: wann, wer, welcher Eintrag, welche Art (angelegt, geändert, verschoben, gelöscht) und welche Felder. Sichtbar unter Extras → „Änderungsprotokoll…“ und pro Session über das Kontextmenü („Verlauf…“).

## Nicht-Ziele

- **Kein Rückgängig aus dem Protokoll.** Für frühere Stände gibt es weiter „Aus Sicherung wiederherstellen“.
- **Keine Werte im Protokoll**, nur Feldnamen (siehe Anti-Ziele).
- **Favoriten bleiben persönlich** (pro PC), wie heute. Kein Team-Favorit.
- **Kein Zuklapp-Zustand im Tresor:** jeder PC hat seinen eigenen.
- **Keine eigenen Symbole** (Bilddateien, Emoji-Eingabe), keine Ordnerfarben.
- **Kein Protokoll persönlicher Werte** (Favorit, bestätigte Ziele, Schriftgröße pro PC).

## Anti-Ziele (Fehlschlag, auch wenn es läuft)

- Ein Passwort, eine Passphrase, ein privater Schlüssel oder ein Host-Schlüssel-Fingerabdruck steht als Wert im Protokoll.
- Das Protokoll wächst ohne Grenze und macht den Tresor langsam.
- Eine ältere RAK-Version öffnet einen 1.5-Tresor und verwirft beim Speichern still Symbole oder Protokoll.
- Zwei PCs speichern gleichzeitig und ein Protokolleintrag geht verloren oder erscheint doppelt.

## Rahmenbedingungen

- Neue Felder im Tresor bedeuten eine neue Formatversion. Ältere Versionen müssen sie ablehnen, nicht still beschädigen (gleiches Muster wie Version 2 und 3).
- Das Zusammenführen gleichzeitiger Änderungen (`rm_vault::merge`) arbeitet Eintrag für Eintrag. Neue Daten müssen sich darin einfügen.
- 2000 Sessions müssen flüssig bleiben (bestehender Test `filterTree handles 2000 sessions under 50ms`).
- Fünf Sprachen (de, en, fr, es, it).

## Ansätze

**Wo das Protokoll liegt:**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Im Tresor, verschlüsselt (gewählt)** | Geht mit dem Tresor mit, auch auf USB und in Sicherungen; niemand ohne Master-Passwort liest es; Zusammenführen wie bei allen anderen Einträgen | Tresor wird etwas größer; Obergrenze nötig |
| B. Eigene Datei neben dem Tresor (`.log`) | Tresor bleibt klein | Zweite Datei, die verloren gehen, veralten oder gefälscht werden kann; eigene Verschlüsselung nötig |
| C. Nur lokal pro PC | Keine Formatänderung | Sieht nur eigene Änderungen, verfehlt den Zweck im Team |

**Wie das Protokoll entsteht:**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Beim Speichern im Kern aus dem Unterschied alter Stand → neuer Stand (gewählt)** | Erfasst jede Änderung, egal woher (Editor, Drag & Drop, Wiederherstellung, Zusammenführen); eine Stelle | Muss Feldvergleiche kennen |
| B. Jeder Befehl schreibt seinen Eintrag selbst | Genaue Beschreibung pro Aktion | Leicht vergessen; neue Befehle ohne Protokoll |

## Entwurf

### Format (Version 4)

- Neue Formatversion 4. Sie wird geschrieben, sobald der Tresor Ordner-Symbole oder Protokolleinträge enthält, also bei jedem Team-Tresor nach dem ersten Speichern mit 1.5. RAK 1.4 lehnt solche Dateien mit der bestehenden Meldung „… neueren Version … Bitte aktualisieren.“ ab; sein Updater bietet dann 1.5 an.
- `Folder` bekommt `icon: Option<String>` (`#[serde(default)]`).
- `VaultData` bekommt `changes: Vec<Change>` (`#[serde(default)]`).
- Ein Tresor, der auf Version 4 umgestellt wird, zeigt beim ersten Speichern denselben Hinweis wie die Team-Umstellung heute: „Ältere RAK-Versionen können diesen Tresor danach nicht mehr öffnen.“ (meine Wahl: nur ein Hinweis in der Statusleiste, keine Rückfrage, weil das Team per Updater auf 1.5 kommt).

### Ordner-Symbole

- Feste Auswahl von 16 Symbolen (meine Wahl), als eingebaute SVGs: Ordner (Standard), Server, Netzwerk, Datenbank, Cloud, Gebäude, Haus, Labor, Schild, Stern, Kunde, Drucker, Kamera, Telefon, WLAN, Werkzeug.
- Gespeichert wird ein stabiler Schlüssel (`"server"`, `"network"` …). Ein unbekannter Schlüssel (aus einer späteren Version) zeigt das Standard-Symbol und bleibt beim Speichern erhalten.
- Auswahl im Ordner-Dialog (Anlegen und Umbenennen) als Raster.

### Favoriten-Ordner

- „★ Favoriten“ steht ganz oben, vor allen Ordnern. Er ist kein echter Ordner: Sessions erscheinen dort **zusätzlich** zu ihrem Ordner, sortiert nach Name.
- Man kann nichts hineinziehen oder herausziehen. Stern setzen und entfernen bleibt im Kontextmenü (meine Wahl; Ziehen auf „Favoriten“ wäre doppeldeutig: verschieben oder markieren).
- Er lässt sich zuklappen wie ein Ordner; sein Zustand wird mitgespeichert.
- Beim Filtern gilt der Filter auch für ihn.

### Zuklapp-Zustand

- Pro PC in `settings.json` unter `personal[<vault_id>]`, als Liste zugeklappter Ordner-IDs (plus fester ID für „Favoriten“). Gelöschte Ordner fallen beim nächsten Speichern der Einstellungen heraus.
- Vaults ohne `vault_id` (keine Team-Tresore) bekommen keinen gespeicherten Zustand (meine Wahl; sie sind die Ausnahme).

### Änderungsprotokoll

Eintrag (`Change`):

| Feld | Inhalt |
|---|---|
| `id` | UUID des Eintrags (für das Zusammenführen) |
| `at_ms` | Zeitpunkt |
| `who` | `Benutzer@Rechner` (wie `modified_by`) |
| `record` | `session`, `folder`, `credential`, `known_host` |
| `record_id` | ID des betroffenen Eintrags |
| `name` | Name zum Zeitpunkt der Änderung (bei Host-Schlüsseln `host:port`) |
| `action` | `created`, `changed`, `moved`, `deleted` |
| `fields` | geänderte Felder als stabile Schlüssel (`host`, `port`, `username`, `auth`, `password`, `notes`, `folder`, `name`, `icon`, `options` …) |

- **Entstehung:** beim Speichern im Kern aus dem Unterschied zwischen zuletzt gelesenem Stand (`base`) und dem neuen Stand, für die eigenen Änderungen. Zusammengeführte Änderungen anderer stehen schon in deren Protokoll und werden nicht noch einmal erfasst.
- **Geheimnisse:** Ein geändertes Passwort erscheint nur als Feld `password` („Passwort geändert“). Nie ein Wert, auch nicht gekürzt oder als Hash.
- **Zusammenführen:** Protokolleinträge werden nur angehängt. Beim Zusammenführen gilt die Vereinigung nach `id`; es gibt keine Konflikte.
- **Obergrenze:** 2000 Einträge (meine Wahl). Darüber fallen die ältesten heraus. Wiederherstellen aus einer Sicherung schreibt einen eigenen Eintrag („Inhalt aus Sicherung wiederhergestellt“) und behält das aktuelle Protokoll.
- **Anzeige:** Extras → „Änderungsprotokoll…“: Tabelle mit Zeit (Ortszeit), Wer, Aktion, Eintrag, Felder; neueste oben; Textfilter. Kontextmenü einer Session → „Verlauf…“ öffnet dieselbe Ansicht, gefiltert auf diese Session. Gelöschte Einträge bleiben im Protokoll sichtbar.

## Tests (Mindestumfang)

- `rm-vault`: Formatversion 4 bei Symbol oder Protokoll; RAK-1.4-Leser (`parse_with_max(3)`) lehnt ab; unbekannter Symbol-Schlüssel bleibt erhalten; Protokoll aus Unterschied für jede Aktion; Passwortwechsel erzeugt `password` ohne Wert (Test durchsucht die serialisierten Bytes nach dem Klartext); Zusammenführen zweier gleichzeitiger Speicherungen ergibt beide Einträge genau einmal; Obergrenze.
- Kern: Zuklapp-Zustand pro Tresor in `settings.json`, verschwundene Ordner fallen heraus.
- Oberfläche: Favoriten-Gruppe erscheint nur mit Favoriten, zeigt Sessions zusätzlich, Filter wirkt; Symbol-Auswahl; Protokoll-Dialog mit Filter und „Verlauf…“; 2000-Sessions-Test bleibt unter 50 ms.

## Was dem Builder bleibt

- Genaue Liste der Feldschlüssel und welche `options`-Felder einzeln oder als `options` zusammengefasst erscheinen.
- Aussehen der 16 Symbole (einfarbig, passend zum bestehenden Stil).
- Ob das Protokoll im Dialog seitenweise oder virtuell scrollt.
- Texte in allen fünf Sprachen.
