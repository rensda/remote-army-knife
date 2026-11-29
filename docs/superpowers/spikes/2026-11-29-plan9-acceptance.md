# Abnahme Plan 9 – Geteilter Tresor auf dem Netzlaufwerk (RAK 1.2.0)

**Branch:** `feat/shared-vault` · **Start:** `npm run dev` (Entwicklungs-Build) oder zwei portable Kopien (siehe unten)

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` | ✔ grün (Clippy, alle Rust-Tests inkl. 353 in der App-Bibliothek, Smoke-Fuzzing, Audits ohne Funde, Vitest 362, tsc) |
| `no_secret_reaches_the_disk` und `team_vault_round_leaves_no_secret_on_the_disk` | ✔ grün; zwei Dienste auf einem Tresor mit Konflikt, Favorit und Schriftgröße: kein Geheimnis in Tresor-Ordner (`.lock`, `.writing`, `.bak`), beiden Datenordnern und `%TEMP%`. Ein in `.writing` eingeschleustes Geheimnis lässt den Test anschlagen (geprüft). |

## Vorbereitung

Vorher eine Kopie des Tresors anlegen (Datei → Sicherungskopie exportieren). Ein umgestellter Tresor lässt sich mit RAK 1.1 nicht mehr öffnen.

**Zwei RAK-Instanzen auf einem PC mit getrennten Datenordnern** (portabler Modus):

1. Zwei Ordner anlegen, z. B. `C:\RAK-Test\A` und `C:\RAK-Test\B`.
2. In beide `RAK.exe` kopieren und je eine leere Datei `portable.flag` danebenlegen. Jede Kopie hält ihre Einstellungen dann in einem eigenen `data`-Ordner.
3. Beide Kopien starten (so verhalten sie sich wie zwei Rechner mit verschiedenen Benutzern/Einstellungen).

**Tresor über einen Freigabepfad erreichen** (damit es wie ein Netzlaufwerk wirkt):

- Den Tresor in einen Ordner legen, der freigegeben ist, und in beiden Instanzen über den UNC-Pfad öffnen, z. B. `\\localhost\C$\RAK-Test\Tresor\team.rmvault` (administrative Freigabe, braucht Administratorrechte), oder
- die Freigabe als Laufwerk verbinden (`net use Z: \\rechner\freigabe`) und `Z:\team.rmvault` öffnen.

Für Schritt 8 zusätzlich eine RAK-1.1-Installation (oder `RAK.exe` aus dem 1.1.0-Release) bereithalten.

## Abnahme durch den Auftraggeber

„Rechner 1“ und „Rechner 2“ sind die beiden Instanzen.

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | Vorhandenen Tresor (Format bis 2) auf der Freigabe in Rechner 1 öffnen, eine Session ändern und speichern | Einmalige Frage „Dieser Tresor wird für den Teambetrieb umgestellt … Umstellen?“. Bei „Ja“ wird gespeichert; bei „Nein“ wird die Änderung wie in 1.1 gespeichert und beim nächsten Öffnen wieder gefragt. | |
| 2 | Rechner 2 öffnet denselben Tresor. Auf Rechner 1 eine neue Session anlegen | Die Session erscheint auf Rechner 2 nach höchstens 3 Sekunden, ohne den Tresor neu zu öffnen. | |
| 3 | Rechner 1 und 2 ändern gleichzeitig verschiedene Sessions und speichern | Beide Änderungen bleiben erhalten; kein Dialog. | |
| 4 | Beide ändern gleichzeitig dieselbe Session (z. B. verschiedene Namen) und speichern | Der zweite Speichernde sieht den Konfliktdialog mit dem Namen des anderen (`Benutzer@Rechner`); pro Eintrag „Meine Version“ / „Version von …“, dazu „Alle meine“ / „Alle von …“. Nach der Wahl ist gespeichert. | |
| 5 | Auf Rechner 2 eine Session im Editor offen lassen, auf Rechner 1 dieselbe Session ändern und speichern, dann in Rechner 2 speichern | Rückfrage (Konflikt) statt stillem Überschreiben; eigene Eingaben im Editor bleiben bis zur Entscheidung stehen. | |
| 6 | Auf Rechner 1 einen Favoriten setzen und die Schrift per Zoom speichern | Auf Rechner 2 bleiben Favorit und Zoom unverändert; sie gelten nur auf Rechner 1. | |
| 7 | Rechner 1 ändert das Master-Passwort | Rechner 2 zeigt „Das Master-Passwort dieses Tresors wurde geändert“ und fragt nach dem neuen Passwort; bis dahin wird nicht gespeichert, Änderungen bleiben im Speicher. | |
| 8 | Den umgestellten Tresor mit RAK 1.1 öffnen | RAK 1.1 öffnet ihn nicht, sondern zeigt die Meldung zur neueren Formatversion. Der Tresor bleibt unverändert. | |

## Ergebnis

_ausstehend_
