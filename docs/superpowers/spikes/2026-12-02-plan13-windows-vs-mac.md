# Plan 13: Windows (feat/plan13) vs. Mac (origin/main 3fb8865)

Stand 2026-12-02. Windows-Seite aus dem Code geprüft; die Mac-Seite stammt aus der Liste der Mac-Sitzung und ist hier nicht im Code nachgelesen.

## Nur Windows

| Funktion | Details |
|---|---|
| Hash-Kette im Protokoll | SHA-256 über eine kanonische Kodierung, `seq`/`prev`/`hash` je Eintrag; Kettenmarke pro PC erkennt gelöschte oder umgeschriebene alte Einträge; Warnung und „Prüfung bestätigt“ (`CheckAcknowledged`) |
| Aufbewahrungsregel | Standard 730 Tage / 50.000 Einträge, einstellbar (min. 90 / 1000); Kürzen erzeugt einen `Pruned`-Anker, ist im Team geteilt und wird selbst protokolliert (`PolicyChanged`) |
| Protokoll-Export | CSV und JSON, mit dem aktuellen Filter |
| Mehr Ereignisarten | Created, Changed, Moved, Deleted, PasswordChanged, Restored, WrittenBack, FormatUpgraded, Imported, Pruned, PolicyChanged, CheckAcknowledged; Zugangsdaten und Host-Schlüssel werden auch protokolliert; Geheimnisse nur als „geändert“ |
| Änderungsnotiz | eine Notiz gilt für die Einträge eines Speicherns |
| XML-Import/-Export | lesbare Datei ohne Geheimnisse; strenger Parser (kein DOCTYPE, Grenzen, Zeilennummern bei Fehlern); Vorschau, Modus Zusammenführen/Abgleichen, Löschen nur nach Rückfrage |
| Ordnerfarben | 8 Farben plus „keine“, in beiden Designs |
| Seitenleisten-Knopf | eigener Knopf in der oberen Leiste, Strg+Umschalt+B |
| Format-4-Rückfrage | Dialog vor dem ersten Speichern eines Team-Tresors in Format 4 |

## Nur Mac

| Funktion | Details |
|---|---|
| Zugeklappte Ordner merken | pro Tresor, gespeichert nach 300 ms (Windows: nur im Speicher, nach Neustart wieder offen) |
| „Verlauf…“ im Kontextmenü einer Sitzung | Verlauf dieser einen Sitzung (Windows: nur das ganze Protokoll, Filter Benutzer + Zeitraum) |
| Textfilter im Protokoll-Dialog | Windows hat keinen Freitextfilter |
| Statusleisten-Hinweis | beim ersten Speichern in Format 4 (Windows: Dialog vorher statt Hinweis danach) |

## Gleiche Funktion, anders gelöst

| Thema | Windows | Mac |
|---|---|---|
| Ordner-Symbole | 10 Symbole + 8 Farben | 16 feste Symbole, keine Farben |
| Favoriten | virtueller Ordner „Favoriten“ oben im Baum | Favoriten-Gruppe (Kopien nicht ziehbar) |
| Protokoll gilt für | alle Tresore | nur Team-Tresore |
| Größe | 50.000 Einträge / 730 Tage, einstellbar | 2000 Einträge fest |
| Zusammenführen | kein Zusammenführen von Logs: unter der Schreibsperre wird das Log aus der Datei übernommen und die eigenen Einträge werden hinten angehängt | Zusammenführen nach Eintrags-ID |
| „Theirs“ im Konflikt | kein eigener Eintrag für Datensätze, bei denen „Theirs“ gewann | eigene Einträge für solche Datensätze werden verworfen |
| Wiederherstellung | Eintrag `Restored` mit Nummer der Sicherung; die neuere Kette bleibt | Eintrag „aus Sicherung wiederhergestellt“ |

## Zwei PCs speichern gleichzeitig (Frage der Mac-Sitzung)

`rm_vault::merge` führt nur die Datensätze zusammen; das Protokoll wird **nicht** pro Eintrag gemischt. Ablauf beim Speichern, unter der Schreibsperre auf der Freigabe:

1. Die Datei neu lesen. Das zusammengeführte Ergebnis übernimmt `audit` unverändert aus der Datei (`merge.rs`: `audit: theirs.audit.clone()`).
2. `own_changes(base, written, mine)` erzeugt nur Einträge für das, was **dieser** PC geändert hat **und** was so in der Datei landet. Änderungen von Kollegen werden nicht nochmal protokolliert, und ein Datensatz mit „Theirs“ bekommt keinen Eintrag.
3. `chain()` hängt diese Einträge an das Ende des Datei-Logs an (`seq` = letztes + 1, `prev` = letzter Hash), dann wird gekürzt und geschrieben.

Weil Schreiben serialisiert ist, verlängert jeder Schreiber die Kette, die er gerade gelesen hat. Es entsteht nie eine Gabelung. Der Test `concurrent_saves_keep_one_linear_chain` (`crates/rm-vault/tests/store.rs`) lässt zwei PCs dreimal abwechselnd speichern und prüft:
- die Kette ist linear;
- jeder Eintrag trägt den richtigen Autor;
- der Speicher stimmt mit der Datei überein.

`restore_keeps_the_newer_audit_chain` prüft die Wiederherstellung: Die neuere Kette bleibt, und `Restored` kommt hinzu.
