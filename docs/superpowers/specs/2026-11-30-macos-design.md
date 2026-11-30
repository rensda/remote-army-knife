# RAK für macOS – Design

**Stand:** 2026-11-30 · **Auftraggeber:** Projektinhaber · **Ansatz:** A (lokal gebaut, unsigniert), vom Auftraggeber gewählt

## Absicht

RAK soll als **öffentliches Release für macOS** erscheinen, neben der Windows-Version, auf derselben GitHub-Release-Seite. Mac-Nutzer bekommen dieselben Funktionen (SSH, Telnet, SFTP/SCP, RDP, VNC, Tresor, Anmeldedaten, Tab-Menü, Mitschnitt) und können denselben `.rmvault`-Tresor wie unter Windows öffnen.

Das ursprüngliche Design (2026-11-28) hat die Architektur ausdrücklich für macOS offen gehalten: Tauri, Rust-Kern, Betriebssystem-Spezifisches nur unter `src-tauri/src/platform/`. Dieser Schritt löst das ein.

## Wie es heute ist (1.1)

- `platform/mod.rs` hat für Nicht-Windows nur Platzhalter:
  - `local_time()` liefert fest 1970-01-01 00:00 → Mitschnitt-Dateinamen und Zeitstempel falsch.
  - `spawn_session_watcher` tut nichts → der Tresor sperrt **nicht** bei Bildschirmsperre oder Ruhezustand.
  - `keyboard_layout()` liefert 0 → der RDP-Server nimmt sein eigenes Standard-Layout.
  - `documents_dir()` = `$HOME/Documents` (passt für macOS).
- `clipboard.rs`: „Passwort kopieren“ schließt den Eintrag nur unter Windows vom Verlauf aus.
- `ssh/auth.rs`: SSH-Agent unter Unix über `SSH_AUTH_SOCK` – funktioniert auf dem Mac schon.
- `settings.rs`: ohne `APPDATA` landen die Einstellungen in `~/.config/RAK` (Linux-Stil).
- Oberfläche: Tastenkürzel prüfen fast überall nur `ctrlKey` (Ctrl+L sperren, Ctrl+T suchen, Ctrl+W Tab schließen, Ctrl+Tab, Ctrl+Shift+C/V/F im Terminal, Ctrl+Mausrad/Ctrl +/−/0 Zoom, Ctrl+Klick auf Links).
- RDP-Eingabe (`useDesktopInput.ts`) ist auf Windows-Eigenheiten zugeschnitten (AltGr = Ctrl+AltRight, Ctrl+Alt+Ende statt Ctrl+Alt+Entf).
- `tauri.conf.json`: Bundle-Ziel nur `msi`; `icon.icns` ist schon vorhanden.
- Release: `scripts/release.ps1` (PowerShell, Windows).
- Texte in Oberfläche und README sprechen von Explorer, Win+L, `%APPDATA%`.

## Ziele

1. **Gleicher Funktionsumfang** wie unter Windows; derselbe Tresor ist auf beiden Systemen lesbar und schreibbar (Format unverändert).
2. **Fühlt sich wie eine Mac-App an:**
   - App-Kürzel mit ⌘ statt Ctrl: ⌘L sperren, ⌘T Suche, ⌘W Tab schließen, ⌃Tab / ⌃⇧Tab Tabs wechseln (wie Safari/Terminal), ⌘ +/−/0 und ⌘+Mausrad Zoom im Terminal, ⌘-Klick auf Links.
   - Im Terminal: ⌘C kopiert (bei Auswahl), ⌘V fügt ein, ⌘F sucht. **Ctrl+C geht weiter an den Server** – auf dem Mac kollidiert das nicht, weil ⌘ und Ctrl getrennte Tasten sind.
   - Standard-Menüleiste (RAK / Bearbeiten / Fenster) mit „Über RAK“, „RAK beenden“ (⌘Q), Ausschneiden/Kopieren/Einfügen/Alles auswählen, damit ⌘C/⌘V in Eingabefeldern funktionieren.
   - Einstellungen in `~/Library/Application Support/RAK`, Mitschnitte in `~/Documents/RAK/Logs`.
3. **Sicherheit wie unter Windows:**
   - Tresor sperrt bei Bildschirmsperre (⌃⌘Q, Bildschirmschoner mit Passwort, Benutzerwechsel) und vor dem Ruhezustand.
   - „Passwort kopieren“ markiert den Eintrag als vertraulich (`org.nspasteboard.ConcealedType`), damit Zwischenablage-Manager ihn nicht speichern; Löschen nach 30 s bleibt.
4. **RDP-Tastatur passt:** das aktuelle macOS-Eingabe-Layout wird auf die Windows-KLID abgebildet (mindestens DE, DE-CH, AT, US, UK, FR, CH-FR, ES, IT; sonst 0 = Server-Standard). ⌥-Zeichen (z. B. ⌥L = @ auf deutscher Tastatur) kommen im Zeichen-Modus als Zeichen an. Ctrl+Alt+Entf (⌃⌥⌦) geht direkt an den Server, Ctrl+Alt+Ende bleibt als Alternative.
   **⌘ in RDP/VNC – „Mac-gewohnt“ (vom Auftraggeber gewählt):** ⌘C/⌘V/⌘X/⌘A/⌘Z/⌘F werden auf dem Server zu Ctrl+C/V/X/A/Z/F; ⌘ allein (drücken und loslassen ohne weitere Taste) sendet die Windows-Taste (Startmenü). Andere ⌘-Kombinationen gehen nicht an den Server. ⌘Tab, ⌘Q, ⌘H bleiben beim Mac (nicht abfangbar bzw. App-Menü). Die Kürzel des nativen Bearbeiten-Menüs dürfen die Eingabe im Desktop-Tab nicht verschlucken: ⌘C/⌘V müssen dort im WebView als Tastenereignis ankommen (Umsetzung: Bearbeiten-Menü-Kürzel greifen nur in Textfeldern bzw. werden im Desktop-Tab an den Server umgelenkt; im Plan konkret festlegen und in der Abnahme testen).
5. **Release-Paket:**
   - `RAK_<version>_universal.dmg` (Apple Silicon + Intel in einer App), mindestens macOS 11.
   - Ad-hoc signiert, nicht notarisiert. README erklärt den ersten Start („Systemeinstellungen → Datenschutz & Sicherheit → Dennoch öffnen“) und die Prüfung mit `shasum -a 256`.
   - `scripts/release-macos.sh` baut aus sauberem Checkout nach `dist-release/<version>/`: DMG, `sbom-rust-macos.cdx.json`, und ergänzt `SHA256SUMS.txt` um die DMG-Zeile, falls die Windows-Dateien schon dort liegen.
   - `npm run check` läuft auf dem Mac komplett grün (Tests, Fuzz-Smoke, Lizenzen, Audits, Clippy, Typprüfung).
6. **Windows bleibt unverändert** im Verhalten; jede Änderung an gemeinsamem Code ist per `cfg`/Plattform-Abfrage getrennt und mit bestehenden Tests abgesichert.

## Nicht-Ziele

- Signatur mit Developer-ID, Notarisierung, Mac App Store (später möglich, ändert nur das Skript).
- CI auf GitHub Actions.
- Portable Variante für macOS (Tresore sind ohnehin frei wählbare Dateien, also auch auf USB nutzbar). `portable.flag` wird auf dem Mac nicht gesucht.
- Linux-Paket.
- Auto-Update.
- Touch Bar, Menüleisten-Symbol, Dock-Menü.

## Anti-Ziele (wäre ein Fehlschlag, selbst wenn es läuft)

- Ein Passwort landet im Klartext auf der Platte oder bleibt im Zwischenablage-Verlauf.
- Der Tresor bleibt nach Bildschirmsperre entsperrt.
- Windows-Build oder -Verhalten verändert sich ungewollt.
- Zwei getrennte Codebasen.

**Schließen und Beenden (Entscheidung des Umsetzers):** wie unter Windows heute, ohne neuen Bestätigungsdialog. ⌘Q und der rote Knopf am Hauptfenster beenden RAK (wie das Schließen des Hauptfensters unter Windows), ⌘W schließt den aktiven Tab (wie Ctrl+W). Windows bleibt unverändert.

## Randbedingungen

- Entwicklung auf dem Mac des Auftraggebers (Apple Silicon, macOS 27). Vorhanden: Xcode Command Line Tools. Zu installieren: Rust (rustup, beide Targets `aarch64-apple-darwin` und `x86_64-apple-darwin`), Node.js ≥ 22, `tauri-cli`, `cargo-deny`, `cargo-audit`, `cargo-cyclonedx`.
- Kein Apple-Developer-Account.
- Bestehende gepatchte Crates unter `third_party/patched` (picky, sspi, winscard) müssen auf macOS bauen.
- WebView ist auf dem Mac WKWebView (Safari-Engine): Verhalten von Tastatur-Events, Drag & Drop und Zwischenablage kann sich von WebView2 unterscheiden.

## Ansätze

| | Ansatz | Abwägung | Entscheidung |
|---|---|---|---|
| A | Gleiche Tauri-Codebasis, Mac-Teile in `platform/macos.rs` und Oberfläche plattformbewusst; lokales Skript baut unsignierte Universal-DMG | Kostenlos, sofort; Gatekeeper-Warnung beim ersten Start | **gewählt** |
| B | Wie A, aber signiert + notarisiert über GitHub Actions | Kein Warnhinweis; braucht Developer-Account (99 $/Jahr) und Secrets | später als Erweiterung |
| C | Native Neuentwicklung in Swift | Doppelte Pflege, widerspricht dem Ursprungsdesign | verworfen |

## Wie es gebaut wird (vom Auftraggeber festgelegt bzw. bestätigt)

- Eine Codebasis, Ansatz A, öffentliches Release, unsigniert.

## Entscheidungen nach der Prüfung (Calls des Umsetzers, vom Auftraggeber korrigierbar)

- **Release-Dateien getrennt pro Rechner:** `release.ps1` bleibt unverändert. `release-macos.sh` schreibt nach `dist-release/<version>-macos/`: `RAK_<v>_universal.dmg`, `sbom-rust-macos.cdx.json`, `SHA256SUMS-macos.txt`. Beide Ordner werden einzeln ins selbe GitHub-Release hochgeladen; es wird nichts zwischen den Rechnern zusammengeführt. Die npm-SBOM ist identisch und kommt nur aus dem Windows-Lauf. Ein `scripts/verify-release-macos.sh` prüft den Mac-Ordner (analog zu `verify-release.ps1`), mit einem kleinen bash-Test.
- **`npm run check` plattformabhängig:** `test:scripts` ruft über ein kleines Node-Skript auf Windows die PowerShell-Tests und auf macOS die bash-Tests auf. Kein PowerShell auf dem Mac nötig.
- **Menüs:** Die HTML-Menüleiste im Fenster (Datei/Session/…) bleibt auf allen Plattformen gleich. Die native Mac-Menüleiste enthält nur RAK (Über RAK, Ausblenden, Beenden), Bearbeiten (Rückgängig, Ausschneiden, Kopieren, Einfügen, Alles auswählen) und Fenster (Minimieren, Zoomen).
- **⌥ im Terminal** tippt Zeichen (⌥L = @ auf deutscher Tastatur), wie im Mac-Terminal standardmäßig. Kein Meta-Modus, keine neue Einstellung.

## Dem Umsetzer überlassen

- **Plattform-Schicht** `src-tauri/src/platform/macos.rs`:
  - `local_time` über `libc::localtime_r`.
  - Sitzungswächter: `NSDistributedNotificationCenter` `com.apple.screenIsLocked` → `SessionLocked`; `NSWorkspace` `willSleepNotification` → `Suspending`; `sessionDidResignActive` (Benutzerwechsel) → `SessionLocked`. Umsetzung mit `objc2`/`objc2-foundation`/`objc2-app-kit` (Versionen passend zu Tauri/wry wählen).
  - Tastaturlayout über `TISCopyCurrentKeyboardLayoutInputSource` → Eingabequellen-ID (z. B. `com.apple.keylayout.German`) → Zuordnungstabelle zur KLID; Zuordnung als reine Funktion mit Unit-Tests.
- **Zwischenablage:** wenn `arboard` die vertrauliche Markierung auf macOS anbietet, diese nutzen; sonst direkt über `NSPasteboard` mit zusätzlichem Typ `org.nspasteboard.ConcealedType`.
- **Pfade:** `AppPaths::from_environment` nutzt auf macOS `~/Library/Application Support`; Test dazu.
- **Oberfläche:** eine kleine Hilfsfunktion `isMac()` und `primaryMod(e)` (⌘ auf Mac, Ctrl sonst); alle Kürzel-Funktionen (`keys.ts`, `zoom.ts`, `links.ts`, `MainWindow.tsx`, `TerminalTab.tsx`, `FileTab.tsx`) nutzen sie; bestehende Tests um Mac-Fälle ergänzen. Tooltips/Hilfetexte zeigen ⌘ statt Ctrl auf dem Mac (alle 5 Sprachen).
- **RDP-Eingabe:** Mac-Zweig in `useDesktopInput.ts` (kein Fake-Ctrl bei AltGr; ⌥-Zeichen als Zeichen; ⌃⌥⌦ → Ctrl+Alt+Del; Meta → Windows-Taste).
- **Menü:** Tauri-Standardmenü für macOS mit lokalisierten Einträgen, „Über RAK“ öffnet den vorhandenen About-Dialog.
- **Texte:** „Explorer“ → „Finder“, „Win+L“ → „Bildschirmsperre“ etc. plattformabhängig, in allen 5 Sprachen.
- **Paket:** `tauri.conf.json` bekommt `bundle.macOS` (minimumSystemVersion 11.0, signingIdentity `-`) und `targets` je Plattform über eine Mac-Konfigurationsdatei (`tauri.macos.conf.json`), damit das Windows-Ziel `msi` unverändert bleibt.
- **Release-Skript** `scripts/release-macos.sh` analog zu `release.ps1`; `npm run release:mac`.
- **Doku:** README-Abschnitte Install/Building für macOS, CHANGELOG-Eintrag 1.2.0 (oder 1.1.1 – Versionsnummer im Plan festlegen).
- **Abnahme:** manuelle Abnahme-Checkliste unter `docs/superpowers/spikes/` (SSH gegen localhost, SFTP-Drag-&-Drop aus dem Finder, RDP/VNC gegen erreichbare Testserver, Sperre bei ⌃⌘Q, Ruhezustand, Passwort kopieren).
