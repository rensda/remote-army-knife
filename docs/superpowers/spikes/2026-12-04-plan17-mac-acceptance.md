# Plan 17 Mac acceptance (RAK 1.7.0)

Abnahme auf dem MacBook Air des Auftraggebers (Mac14,2, Apple M2, macOS 27.2.1) mit dem
veröffentlichten Release 1.7.0 (Tag `v1.7.0` = `b16721b`, Release-Lauf 47197604623). Das Manifest
von 1.7.0 ist mit dem **Reserveschlüssel** signiert (Entscheid René, 4.12.; der Release-Schlüssel
lag nicht auf dem Mac).

Der Bildschirm des Mac war zwischen etwa 06:42 UTC und Renés Rückkehr gesperrt; M1, M2 und M4 bis M6
liefen in dieser Zeit ohne Oberfläche. Die Oberfläche wurde danach mit AppleScript (System Events)
bedient und nur das RAK-Fenster aufgenommen (`screencapture -R`).

| Nr | Schritt | Erwartet | Ergebnis |
|----|---------|----------|----------|
| M1 | `scripts/verify-release-macos.sh dist-release/1.7.0-macos` auf die von `release:finish` geladenen Dateien. | Exit 0: Prüfsummen passen, App ad-hoc signiert, nur arm64, Hardened Runtime, keine aufweichende Berechtigung. | ok (4.12.): „release dist-release/1.7.0-macos verified“, Exit 0. |
| M2 | Installiertes RAK 1.5.1 starten (Start-Check fällig, letzte Prüfung 2.12.). | Entsperr-Bildschirm zeigt „Version 1.7.0 available · View“. Ein ungültiges Manifest würde der Start-Check still als „aktuell“ melden; die Anzeige beweist also, dass 1.5.1 das Format-2-Manifest liest und die Signatur (Reserveschlüssel) annimmt. | ok (4.12., 06:28 UTC): „Version 1.7.0 available · View“, Prüfzeit gespeichert. |
| M3 | In 1.5.1 auf „View“ klicken. | Nur ein Link auf die Release-Seite mit den Notizen, kein „Install“: die alte `assets`-Liste hat keine DMG, `select_asset` liefert nichts, die Aktion ist `Link` (`v1.5.1:src-tauri/src/update/mod.rs`, Zeile 172). | Nur im Code bestätigt (4.12.). Live nicht geklickt: Während der Bildschirm gesperrt war, ging es nicht; danach schloss sich das Fenster von 1.5.1 (aus dem Papierkorb gestartet) immer wieder, während René am Mac arbeitete. Abgebrochen; `settings.json` blieb unverändert. |
| M4 | DMG von Hand installieren: DMG öffnen, App nach `/Applications` (1.5.1 ersetzt, alte App im Papierkorb als „Remote Army Knife 1.5.1.app“). | App 1.7.0, Mach-O nur arm64, ad-hoc signiert mit Hardened Runtime, keine Entitlements, `LSMinimumSystemVersion` 11.0, `codesign --verify --deep --strict` ok. | ok (4.12.): alles wie erwartet. `spctl -a` meldet „rejected“, wie für eine nicht notarisierte App erwartet. Die DMG kam per `gh` ohne Quarantäne, der Erststart über „Trotzdem öffnen“ wurde daher **nicht** geprüft. |
| M5 | 1.7.0 starten. | Prozess läuft, legt `rak.lock` an, `settings.json` von 1.5.1 bleibt lesbar und unverändert, kein `settings.broken.json`. | ok (4.12.): wie erwartet, `settings.json` byteweise gleich. |
| M6 | Zweiten Start auslösen: `open -n -a "Remote Army Knife"` und die Binärdatei direkt. | Genau ein RAK-Prozess bleibt (Einzelinstanz je Datenordner, Plan 16). | ok (4.12.): beide Zweitstarts beenden sich, ein Prozess bleibt. |
| M7 | Oberfläche 1.7.0: Mac-Look (Overlay-Titelleiste, Ziehstreifen auf dem Entsperr-Bildschirm), echte Menüleiste (Datei, Sitzung, Ansicht …), Einstellung „Darstellung“ (System, Hell, Dunkel). | Wie im CHANGELOG 1.7.0 unter „Appearance“ beschrieben. | ok (4.12., UI-Sprache Englisch): Mac-Look, Overlay-Titelleiste mit den Ampeln, 52-px-Werkzeugleiste mit Seitenleiste, Neue Sitzung, Verbinden und Sperren. Echte Menüleiste: App-Menü (About, Check for updates…, Settings… ⌘,), File (… Lock ⌘L), Session, View (Show sidebar ⇧⌘B), Tools, Window; vor dem Entsperren nur App-Menü, File, Edit, Window. Settings zeigt „Appearance“ als Segmentwahl System/Light/Dark und Schalter statt Häkchen. |
| M8 | „Über Remote Army Knife“ öffnen. | Kein „TEST-BUILD“, Version 1.7.0. | ok (4.12.): über das App-Menü geöffnet, „RAK – Remote Army Knife“, „Version 1.7.0“, kein TEST-BUILD. |
| M9 | „Nach Updates suchen…“ in 1.7.0. | „RAK ist aktuell (Version 1.7.0).“; keine Meldung zur Signatur. | ok (4.12.): über das App-Menü, Dialog „RAK is up to date (version 1.7.0).“ Dabei schrieb 1.7.0 `settings.json` neu und ergänzte die neuen Felder `appearance` und `kerberosKdc` mit Standardwerten; alle anderen Werte blieben gleich. |
| M10 | Tresor `connections` (iCloud) mit 1.7.0 entsperren. | Öffnet normal; das Format ändert sich nur, wenn eine Serial- oder Hyper-V-Session gespeichert wird. | ok (4.12.): René entsperrte `connections` in 1.7.0, Baum und Sitzungen wie gewohnt. Dabei erschien der Hinweis „This vault is also open on ROG666 (process 45552)“, obwohl ROG666 ausgeschaltet war: eine liegengebliebene Lock-Datei (siehe unten). |

## Befund: veralteter Lock-Hinweis (M10)

- `connections.rmvault.lock` im iCloud-Ordner nannte vor dem Entsperren `ROG666` / `45552`. ROG666 war
  ausgeschaltet. Beim Entsperren hat der Mac die Datei mit `MacBook Air René` / `10271` überschrieben.
- Der Lock ist bewusst nur ein Hinweis (`crates/rm-vault/src/lockfile.rs`, Spec 2026-11-28 Abschnitt
  Tresor): Er trägt Rechner und PID, aber keine Zeit, und RAK zeigt jede vorhandene Lock-Datei als
  „also open on …“ an, ohne ihr Alter zu prüfen (`service.rs` `vault_open`, `LockHolderNotice`).
- RAK entfernt den Lock beim Sperren und bei `RunEvent::Exit`. Auch beim Herunterfahren von Windows
  läuft das: tao ruft bei `WM_ENDSESSION` `loop_destroyed()` auf, Tauri macht daraus `RunEvent::Exit`.
- Warum der Lock von ROG666 liegen blieb, lässt sich ohne den PC nicht klären. Möglich sind: iCloud
  für Windows hat das Löschen vor dem Herunterfahren nicht mehr hochgeladen; RAK wurde hart beendet
  (Absturz, Task-Manager, Dev-Build, Stromausfall); oder ROG666 schläft mit entsperrtem Tresor.
- Kein Fehler von 1.7.0: `lockfile.rs` ist seit dem Tresor-Plan unverändert.
