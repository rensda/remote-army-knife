# Updates vom Entsperr-Bildschirm (RAK 1.5.1)

**Status:** vom Auftraggeber freigegeben am 2.12.2026 („guter Vorschlag. umsetzen“).

## Warum

Ein Mac mit RAK 1.4 öffnete einen Tresor, den 1.5 schon auf Format 4 gehoben hatte. Er zeigte nur „Dieser Tresor wurde mit einer neueren Version … erstellt. Bitte aktualisieren.“, aber keinen Weg zum Update. Der Updater (Plan 12) ist nur im Hauptfenster erreichbar, also erst nach dem Entsperren: über den Menüpunkt Hilfe → „Nach Updates suchen…“ und den Hinweis in der Statusleiste. Wer vor einem zu neuen Tresor steht, müsste sich einen Dummy-Tresor anlegen. Mit 1.6 (Plan 14, Format 5) träfe das alle 1.5-Nutzer. Darum erscheint die Korrektur als **1.5.1 vor 1.6**.

## Was gebaut wird

1. **Bei „Tresor zu neu“** (Fehler `vault.unsupported_version`) steht direkt unter der Meldung auf dem Entsperr-Bildschirm ein Knopf **„Jetzt aktualisieren…“**. Er öffnet den vorhandenen `UpdateDialog`, der sofort prüft.
2. **Hat der Start-Check eine neuere Version gefunden** (`useUpdate().available`), zeigt der Entsperr-Bildschirm auch ohne Fehler eine Zeile **„Version … verfügbar“** mit dem Knopf **„Ansehen“**. Dieser öffnet den `UpdateDialog` mit dem gefundenen Ergebnis.
3. **Immer erreichbar:** Ein dritter, schlichter Knopf **„Nach Updates suchen…“** steht neben „Anderen Tresor öffnen…“ und „Neuen Tresor anlegen…“.

Die Texte gibt es in allen 5 Sprachen. Die Portable-Version verhält sich wie im Hauptfenster: Der Dialog öffnet nur die Download-Seite.

## Was gleich bleibt

Es gibt keinen neuen Befehl und keine neue Berechtigung. Prüfung, signiertes Manifest, „kein Downgrade“, die Rückfrage in einem Fenster von RAK, der Download mit Prüfsumme und der Start des Installers laufen genau wie heute über `update_check` und `update_install`. Gibt es keinen entsperrten Tresor, muss die Installation nichts sperren und nichts sichern; das muss ohne Fehler gehen.

## Ansätze

- **(gewählt)** Den vorhandenen `UpdateDialog` und den `useUpdate`-Store im Entsperr-Bildschirm einbinden. Das ist am wenigsten Code, und es gibt eine einzige Update-Oberfläche.
- Verworfen: ein Menüpunkt in einem nativen Menü. Unter Windows gibt es kein natives Menü, und unter macOS wäre das zweiter Code für dieselbe Sache.
- Verworfen: ein automatischer Dialog beim Fehler. Er würde ungefragt aufspringen; ein Knopf genügt.
