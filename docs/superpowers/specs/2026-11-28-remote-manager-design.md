# RemoteManager – Design

Stand: 2026-11-28 · Status: Entwurf zur Freigabe
Arbeitsname „RemoteManager“ ist ein Platzhalter.

## 1. Worum es geht

Ein eigener Verbindungsmanager ähnlich SecureCRT für SSH, Telnet, SCP/SFTP, RDP und VNC, mit mehreren gleichzeitigen Sitzungen in Tabs. Alle Verbindungen inklusive Zugangsdaten liegen in **einer verschlüsselten Datei** (Tresor) mit Master-Passwort, die man überallhin mitnehmen kann (USB-Stick, Cloud-Ordner).

**Warum:** Der Auftraggeber will ein Werkzeug, das
- **einfach zu bedienen** ist,
- **nichts kostet**,
- **sicherheitstechnisch wasserdicht** ist (oberste Priorität bei jeder Abwägung),
- sowohl **installierbar (MSI)** als auch **portabel** läuft,
- **später auf allen Plattformen** (Windows, macOS, Linux) laufen kann. Erst Windows, aber die Architektur darf das nicht verbauen.

## 2. Ziele, Nicht-Ziele, Anti-Ziele

### Ziele (Version 1)
- Protokolle: SSH, Telnet, SCP/SFTP (Dateitransfer), RDP, VNC.
- Mehrere Sitzungen gleichzeitig in Tabs.
- Verschlüsselter, portabler Tresor mit Master-Passwort.
- Oberflächensprachen: **EN, DE, FR, ES, IT** (Systemsprache automatisch, umschaltbar).
- Windows: MSI-Installer **und** portable Version.

### Nicht-Ziele (später, nicht in V1)
- Portweiterleitungen (UI), Jump-Hosts/ProxyJump, Skripte/Makros
- Import aus PuTTY / SecureCRT / mRemoteNG / .rdp
- Geteilte Ansicht (Split-Terminals), X11-Forwarding, serielle Verbindungen
- Team-/Mehrbenutzer-Sync, Cloud-Konto
- Pakete für macOS/Linux (Code bleibt plattformneutral, nur nicht ausgeliefert)
- Weitere Sprachen

### Anti-Ziele (wäre ein Fehlschlag, auch wenn es „funktioniert“)
- Irgendein Geheimnis (Passwort, Key, Passphrase) landet unverschlüsselt auf der Platte, in Logs, in Absturzberichten oder in Temp-Dateien.
- Eine Hintertür oder „Passwort vergessen“-Wiederherstellung für den Tresor.
- Telemetrie, Konto-Zwang oder Online-Abhängigkeit.
- Eine überladene Oberfläche, für die man ein Handbuch braucht.
- Stilles Akzeptieren geänderter Server-Schlüssel/Zertifikate.

## 3. Rahmenbedingungen
- **Open Source** (Entscheidung des Auftraggebers), Quellcode öffentlich. Lizenz: **MIT OR Apache-2.0** (Doppellizenz, üblich im Rust-Umfeld) *(meine Wahl)*.
- Erlaubte Lizenzen für Abhängigkeiten (per `cargo deny` erzwungen): MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode, MPL-2.0, BSL-1.0 (Boost, freizügig; nachgetragen in der Umsetzung von Plan 1). **Kein GPL/AGPL/LGPL**, damit die freizügige Lizenz haltbar bleibt.
- Kostenlose Build-Werkzeuge.
- **RDP-Umfang V1** (Entscheidung des Auftraggebers): Standard-Windows-RDP. Gemeint sind einzelne Windows-Server/PCs, TLS + NLA mit Benutzer/Passwort, auch Domänen-Konten (`DOMÄNE\user`, NTLM), Bild, Maus/Tastatur, Text-Zwischenablage und dynamische Auflösung. **Nicht in V1:** RD-Gateway, Smartcard, reines Kerberos, Multimonitor, Laufwerks-, Drucker- und Audio-Umleitung.
- Kein Code-Signing-Zertifikat zum Start → Windows zeigt eine SmartScreen-Warnung. Ausgleich: veröffentlichte SHA-256-Prüfsummen. Zertifikat später nachrüstbar.
- Zielsystem V1: Windows 10 (22H2) und 11, x64. WebView2-Runtime wird vorausgesetzt (auf beiden vorinstalliert).

## 4. Erwogene Ansätze

| Ansatz | Stärken | Schwächen | Entscheidung |
|---|---|---|---|
| **Tauri 2 (Rust-Kern + Web-Oberfläche)** | Ein Code für alle Plattformen; speichersicherer Rust-Kern für Krypto und Protokolle; xterm.js als bestes verfügbares Terminal; MSI direkt aus dem Bundler | RDP über IronRDP ist weniger ausgereift als der Windows-eigene Client; Bilddaten müssen vom Kern zur Oberfläche | **Gewählt** |
| .NET + Avalonia | Unter Windows bestes RDP (eingebettetes Windows-RDP-Control) | Auf Mac/Linux zweite RDP-Implementierung nötig; kein gutes Terminal-Control | verworfen |
| C++ / Qt (wie SecureCRT) | Volle Kontrolle, FreeRDP überall | Größter Aufwand, höchstes Risiko für Speicherfehler, widerspricht „wasserdicht“ | verworfen |
| .NET WPF (nur Windows) | Am schnellsten für Windows | Später Neuschreiben für andere Plattformen | verworfen, nachdem plattformübergreifend gewünscht wurde |

Der Auftraggeber hat **Tauri + Rust** gewählt.

## 5. Architektur

```
┌──────────────────────── Oberfläche (WebView) ────────────────────────┐
│  TypeScript-UI: Baum, Tabs, Dialoge, xterm.js, Canvas für RDP/VNC    │
│  sieht NIEMALS Passwörter/Keys – nur Sitzungs-IDs und Metadaten      │
└──────────────── Tauri-IPC (nur freigegebene Befehle) ────────────────┘
┌──────────────────────────── Rust-Kern ───────────────────────────────┐
│ vault      Tresor laden/speichern/sperren, Krypto, Geheimnisse        │
│ sessions   Sitzungsverwaltung, je Tab ein async Task                   │
│ proto/ssh  russh  · proto/sftp russh-sftp (+ SCP-Fallback)             │
│ proto/telnet  · proto/rdp IronRDP · proto/vnc RFB-Client               │
│ hostkeys   bekannte Server-Schlüssel/Zertifikate (im Tresor)           │
│ settings   nicht-geheime App-Einstellungen                             │
└──────────────────────────────────────────────────────────────────────┘
```

Grundsatz: **Alles Sicherheitsrelevante passiert im Rust-Kern.** Die Oberfläche fordert „verbinde Sitzung X“ an. Der Kern holt die Zugangsdaten aus dem entsperrten Tresor und baut die Verbindung auf. Geheimnisse gehen nur dann an die Oberfläche, wenn der Benutzer im Bearbeiten-Dialog ausdrücklich „Passwort anzeigen“ klickt.

Datenfluss pro Tab:
- **Terminal (SSH/Telnet):** Bytes vom Server → Kern → Tauri-Channel → xterm.js. Tastatureingaben umgekehrt.
- **RDP/VNC:** Der Kern dekodiert das Bild und schickt geänderte Rechtecke als Binärdaten → Canvas. Maus/Tastatur → Kern.
- **SFTP/SCP:** Verzeichnislisten als JSON. Dateiübertragung läuft vollständig im Kern direkt zwischen Platte und Server, mit Fortschrittsmeldungen an die UI.

Frontend-Framework: **React + TypeScript + Vite**, mit react-i18next für die Sprachen *(meine Wahl: größtes Ökosystem, xterm.js-Integration gut dokumentiert)*.

## 6. Tresor (Session-Datei) – Sicherheitsdesign

### 6.1 Bedrohungsmodell
**Schützt gegen:**
- Diebstahl/Verlust der Tresor-Datei (USB-Stick, Cloud-Ordner, Backup)
- Manipulation der Datei (wird erkannt, nicht geöffnet)
- Netzwerkangreifer zwischen Client und Server (Host-Key-/Zertifikatsprüfung)
- Bösartige Serverausgaben im Terminal (Escape-Sequenzen)
- Neugierige Blicke, wenn der Benutzer kurz weg ist (Auto-Sperre)

**Schützt ausdrücklich nicht gegen:**
- Schadsoftware/Keylogger auf dem Rechner, während der Tresor entsperrt ist
- Ein schwaches Master-Passwort (wird beim Anlegen klar bewertet)

### 6.2 Dateiformat (`*.rmvault`)
```
[Header, Klartext, aber authentifiziert]
  magic "RMVAULT\0" | format_version u16
  kdf: Argon2id | m_cost KiB | t_cost | parallelism | salt 32 Byte
  wrapped_dek: XChaCha20-Poly1305(KEK, nonce 24 B, DEK 32 B)
[Nutzdaten]
  nonce 24 B | XChaCha20-Poly1305(DEK, Payload, AAD = kompletter Header)
```
- **Schlüssel:** Master-Passwort → Argon2id → KEK. Ein zufälliger Daten-Schlüssel (DEK, 256 Bit) verschlüsselt die Nutzdaten. Die KEK verschlüsselt nur den DEK.
- **Argon2id-Standard:** m = 256 MiB, t = 3, p = 4. Beim Anlegen wird kalibriert, damit das Entsperren auf dem Rechner ca. 0,5–1 s dauert. Untergrenze m = 64 MiB, t = 3. Die Parameter stehen im Header, damit langsame Rechner die Datei weiter öffnen können.
- **Payload:** serialisiert (MessagePack) und vor dem Verschlüsseln auf ein Vielfaches von 4 KiB aufgefüllt, damit die Dateigröße die Anzahl der Einträge nicht verrät.
- **Jedes Speichern** bekommt eine neue Zufalls-Nonce. Geschrieben wird atomar: verschlüsselte Temp-Datei im selben Ordner → fsync → umbenennen. Die vorige Version bleibt als `*.rmvault.bak` (ebenfalls verschlüsselt).
- **Master-Passwort ändern:** neuer Salt, neue KEK, DEK neu verpackt *und* Payload neu verschlüsselt. Die `.bak`-Datei wird dabei ebenfalls mit dem neuen Passwort neu geschrieben, damit das alte Passwort nichts mehr öffnet *(meine Wahl)*.
- **Gleichzeitige Bearbeitung** (USB-Stick an zwei PCs, Cloud-Ordner) *(meine Wahl)*:
  - Der Header enthält einen Revisionszähler und einen Hash der zuletzt gelesenen Version.
  - Vor dem Speichern prüft die App, ob die Datei inzwischen von jemand anderem geändert wurde. Wenn ja, wird nicht überschrieben. Der Benutzer bekommt „Neu laden (eigene Änderungen verwerfen)“ oder „Als Kopie speichern“.
  - Zusätzlich gibt es eine Sperrdatei `*.rmvault.lock` mit Rechnername und Prozess-ID. Ein zweites Öffnen zeigt einen Hinweis, wird aber nicht verhindert (Sperrdateien bleiben bei Abstürzen und Cloud-Sync liegen).
  - Jeder Eintrag trägt eine UUID und einen Änderungszeitstempel, damit ein echtes Zusammenführen später ohne Formatwechsel nachgerüstet werden kann.
- **Formatversion:** Neuere App-Versionen öffnen ältere Dateien und migrieren sie beim Speichern. Ältere Apps lehnen neuere Formate mit klarer Meldung ab.
- **Kein Wiederherstellungsweg.** Beim Anlegen wird das ausdrücklich gewarnt und bestätigt.
- Krypto-Bibliotheken: RustCrypto (`argon2`, `chacha20poly1305`), `zeroize`, `secrecy`. Keine selbstgebaute Krypto.

### 6.3 Inhalt des Tresors
- Ordner (verschachtelt) und Sitzungen (alle Felder inkl. Passwörter, privater Keys samt Passphrase)
- Bekannte Host-Keys (SSH) und Zertifikat-Fingerabdrücke (RDP), damit diese Prüfungen mit dem Tresor mitwandern
- Favoriten-Markierung, Sitzungsnotizen
- **Nicht** im Tresor: App-Einstellungen wie Sprache, Fenstergröße und zuletzt geöffnete Tresor-Pfade (enthalten keine Geheimnisse)

### 6.4 Umgang mit Geheimnissen zur Laufzeit
- Geheimnisse liegen im Kern als `SecretString`/`Zeroizing` und werden beim Sperren und Beenden überschrieben.
- Keine Geheimnisse in Logs, Fehlermeldungen oder Panics. Logging prüft das per Typ (Secret-Typen haben kein `Debug`/`Display`).
- Passwort in die Zwischenablage kopieren: Sie wird nach 30 s geleert, wenn der Inhalt noch unverändert ist. Wo das System es erlaubt, wird der Eintrag vom Zwischenablage-Verlauf ausgeschlossen.
- **Auto-Sperre:** nach 15 min Inaktivität (einstellbar, auch „nie“), bei Windows-Sperre oder Ruhezustand und manuell (Strg+L). Beim Sperren wird der DEK verworfen und die UI zeigt den Entsperr-Bildschirm. **Offene Verbindungen bleiben bestehen, sind aber hinter dem Sperrbildschirm verborgen** *(meine Wahl: laufende Arbeit wie Kopiervorgänge nicht abbrechen)*.
- **Wem gehören die Zugangsdaten einer laufenden Sitzung** *(meine Wahl)*:
  - Jede offene Sitzung hält ihre eigenen Zugangsdaten als `Zeroizing`-Kopie, solange der Tab offen ist. Gebraucht werden sie für Keyboard-Interactive-Abfragen, RDP-Reconnect und den Wiederaufbau eines VNC-SSH-Tunnels.
  - Wird der Tab geschlossen, wird die Kopie überschrieben.
  - Laufende Dateiübertragungen laufen während der Sperre weiter.
  - Bricht eine Verbindung während der Sperre ab, wird **nicht** automatisch neu verbunden. Der Tab zeigt „Getrennt“, Neuverbinden geht erst nach dem Entsperren.
- Falsches Master-Passwort: Es gibt keine Sperre (offline ohnehin wirkungslos), die Sicherheit kommt aus Argon2id. In der UI kommt eine kleine wachsende Wartezeit gegen Schulterblick-Raten dazu.
- Passwortstärke beim Anlegen mit zxcvbn. Schwache Passwörter werden deutlich gewarnt, aber nicht verboten.

## 7. Verbindungs-Sicherheit

- **SSH:**
  - Host-Keys nach dem Prinzip „beim ersten Mal vertrauen“: Fingerabdruck anzeigen, Benutzer bestätigt.
  - **Geänderter Host-Key = Verbindung wird blockiert**, mit großer Warnung. Weiter geht es nur, wenn man den alten Schlüssel ausdrücklich entfernt.
  - Standardmäßig nur moderne Verfahren (curve25519/ECDH, ed25519/ecdsa/rsa-sha2, chacha20-poly1305/aes-gcm/aes-ctr+etm).
  - Für alte Geräte gibt es pro Sitzung einen Schalter „Veraltete Algorithmen erlauben“, im Tab sichtbar markiert.
  - Unterstützt Passwort, Keyboard-Interactive (inkl. 2FA-Abfragen), private Keys (OpenSSH- und PuTTY-.ppk-Format) und den System-SSH-Agenten (Windows OpenSSH-Agent, Pageant).
- **Telnet:** Tab und Statusleiste zeigen dauerhaft „Unverschlüsselt“. Beim ersten Verbinden kommt ein Hinweis, gespeicherte Passwörter werden nicht automatisch gesendet.
- **RDP:** TLS und NLA (CredSSP). Zertifikate *(meine Wahl)*:
  - Ist ein Zertifikat von einer vertrauenswürdigen Zertifizierungsstelle des Systems ausgestellt und passt der Hostname, wird es akzeptiert.
  - Selbstsignierte Zertifikate werden beim ersten Mal per Fingerabdruck bestätigt und gemerkt.
  - Ändert sich ein selbstsigniertes Zertifikat, erscheint eine Warnung mit altem und neuem Fingerabdruck. Der Benutzer muss bestätigen, es gibt aber keine harte Blockade wie bei SSH, denn Windows erneuert diese Zertifikate regelmäßig von selbst. Eine harte Blockade würde Benutzer nur ans Wegklicken gewöhnen.
- **VNC:** Hinweis, dass VNC-Auth schwach und meist unverschlüsselt ist. Pro Sitzung gibt es die Option **„Über SSH-Tunnel“** (eine SSH-Sitzung aus dem Tresor als Tunnel-Host wählen).
- **Terminal-Härtung:**
  - Server dürfen nicht über OSC 52 in die Zwischenablage schreiben (Standard aus).
  - Links im Terminal öffnen sich nur nach Klick mit Strg und nur für http/https.
  - Keine Escape-Sequenzen, die Dateien oder Befehle auslösen.

## 8. Anwendungs-Härtung
- Tauri-Capabilities: Die Oberfläche darf nur die freigegebenen Kern-Befehle aufrufen, kein Dateisystem- oder Shell-Zugriff aus dem WebView.
- Strikte Content-Security-Policy, keine Remote-Inhalte, kein `eval`, Devtools im Release aus.
- Keine Telemetrie, keine automatischen Netzwerkzugriffe außer den Verbindungen, die der Benutzer startet.
- Updates in V1 manuell (Download neuer Version). Ein automatischer Updater kommt erst später und dann signiert.
- Lieferkette: `Cargo.lock`/`package-lock.json` eingecheckt, `cargo audit` + `cargo deny` (Lizenzen und Sicherheitsmeldungen) und `npm audit` im Build. Zu jedem Release gibt es eine SBOM und SHA-256-Prüfsummen.
- Fuzzing des Tresor-Parsers und des Telnet-/VNC-Protokoll-Parsers (cargo-fuzz).
- Vor dem ersten Release eine eigene Sicherheitsprüfung des Krypto- und Geheimnis-Codes.

## 9. Oberfläche (Layout A, „klassisch“ – vom Auftraggeber gewählt)

Mockup: `remote-manager/mockups/layout.html`, Variante A (removed from the repository in December 2026; in the git history up to commit 30f8f39).

- **Menüleiste:** Datei · Sitzung · Ansicht · Extras · Hilfe
- **Linke Seitenleiste (Sitzungsbaum), immer sichtbar, Breite verstellbar:**
  - Suchfeld oben filtert den Baum. Gibt man `user@host` oder `rdp host` ein und drückt Enter, ist das Schnellverbinden ohne gespeicherte Sitzung.
  - Ordner verschachtelt, Drag & Drop zum Umsortieren.
  - Jede Sitzung trägt ein farbiges Protokoll-Kürzel (SSH, TEL, SCP, RDP, VNC).
  - Doppelklick verbindet. Rechtsklick: Verbinden, Bearbeiten, Duplizieren, Löschen, Favorit, Neuer Ordner.
- **Tabs oben:**
  - Jeder Tab zeigt Protokoll-Kürzel und Name und lässt sich mit ✕ oder Mittelklick schließen. Tabs sind verschiebbar, ＋ öffnet das Schnellverbinden.
  - Den gleichen Server kann man mehrfach öffnen.
  - Verbindungsabbruch: Der Tab bleibt offen und zeigt „Getrennt – Erneut verbinden“.
- **Statusleiste:** Protokoll und Verschlüsselung, Host-Key-Status ✔/⚠, Terminalgröße, Name des Tresors, Zeit bis zur Auto-Sperre.
- **Tab-Inhalte:**
  - SSH/Telnet: xterm.js mit Kopieren beim Markieren (abschaltbar) und Einfügen per Rechtsklick/Strg+Umschalt+V. Ein Warndialog kommt beim Einfügen mehrzeiliger Texte. Scrollback 10 000 Zeilen, Suche Strg+Umschalt+F, UTF-8.
  - SCP/SFTP: Dateiliste des Servers mit Pfadleiste. Upload per Drag & Drop aus dem Explorer, Download per Drag & Drop/Kontextmenü. Dazu Umbenennen, Löschen, Ordner anlegen, Rechte anzeigen und eine Fortschrittsliste.
  - RDP/VNC: Bild skaliert auf die Tab-Größe (RDP passt beim Vergrößern die Auflösung an, falls der Server das kann), Vollbild F11, Zwischenablage-Text in beide Richtungen (pro Sitzung abschaltbar), „Strg+Alt+Entf senden“-Knopf. VNC hat zusätzlich einen Nur-Ansehen-Modus.
- **Sitzung bearbeiten (Dialog mit Reitern):**
  - Allgemein: Name, Protokoll, Host, Port, Ordner, Notizen
  - Anmeldung: Benutzer, Passwort / Key / Agent
  - Protokollspezifisch: Terminal (Schrift, Farbschema, Zeichensatz, Legacy-Algorithmen), RDP (Auflösung, Farbtiefe, Zwischenablage), VNC (Qualität, Nur-Ansehen, SSH-Tunnel)
- **Start:**
  - Ohne Tresor: Dialog „Neuen Tresor anlegen / Vorhandenen öffnen“.
  - Mit Tresor: Entsperr-Bildschirm mit Passwortfeld, Tresor-Auswahl und zuletzt geöffneten Tresoren.
- **Mehrere Tresore:** Über Datei → Tresor öffnen wird zu einem anderen Tresor gewechselt (der aktuelle wird gesperrt). In V1 ist immer genau **ein** Tresor gleichzeitig entsperrt *(meine Wahl, hält UI und Sicherheit einfach)*.
- **Export:** Datei → Sicherungskopie exportieren schreibt eine Kopie des verschlüsselten Tresors an einen gewählten Ort.
- Helles und dunkles Design, folgt dem System.
- Komplett per Tastatur bedienbar, Barrierefreiheit über Standard-HTML-Semantik.

## 10. Sprachen
- EN (Basis), DE, FR, ES, IT als JSON-Übersetzungsdateien. Der Kern liefert Fehler als Codes, die Oberfläche übersetzt sie.
- Die Systemsprache wird automatisch erkannt, Fallback EN. Umschalten unter Extras → Einstellungen ohne Neustart.
- Der MSI-Installer selbst ist ebenfalls in den 5 Sprachen.
- Die Erstübersetzung darf maschinell sein und muss vor dem Release von Muttersprachlern geprüft werden (offener Punkt für den Auftraggeber).

## 11. Installation und Portabilität
- **MSI** (Tauri-Bundler/WiX): installiert nach `Program Files`, Startmenü-Eintrag, Einstellungen in `%APPDATA%\RemoteManager`. Benötigt keine Adminrechte für den Betrieb.
- **Portable ZIP:** `RemoteManager.exe` plus Datei `portable.flag`. Ist diese Datei vorhanden, liegen die Einstellungen in `.\data\` neben der EXE, und es wird nichts in Registry oder `%APPDATA%` geschrieben.
  - Die WebView2-Runtime muss auf dem Rechner sein (ab Windows 10 22H2 / 11 Standard). Fehlt sie, kommt eine klare Meldung mit Link statt eines Absturzes.
  - WebView2 legt seinen Cache standardmäßig im Benutzerprofil ab. In der portablen Version wird der WebView2-Datenordner nach `.\data\webview\` umgeleitet.
- Die Tresor-Datei ist in beiden Varianten unabhängig und kann überall liegen. Die Datei ist zwischen allen Varianten und später allen Plattformen kompatibel.
- Pro Release gibt es MSI, ZIP und `SHA256SUMS.txt`.

## 12. Plattformübergreifend vorbereitet
- Kein Windows-spezifischer Code außerhalb eines Moduls `platform/`. Dort liegen Agent-Anbindung (Named Pipe vs. Unix-Socket), Sperrerkennung, Zwischenablage-Verlauf und Datenordner.
- IronRDP, russh und der VNC-Client sind reines Rust und damit plattformneutral.
- Der Build läuft in CI zumindest für Windows. Linux/macOS werden kompiliert, um Regressionen früh zu sehen, aber nicht ausgeliefert.

## 13. Reihenfolge der Umsetzung (Vorschlag)
0. **Technischer Prototyp (Wegwerf):** IronRDP- und VNC-Bild in einem Tauri-Fenster flüssig darstellen (Ziel: ≥ 30 fps bei 1080p-Fenster mit normaler Büroarbeit, Eingabelatenz nicht spürbar). Zusätzlich muss IronRDP sich per NLA mit lokalem und Domänen-Konto an Windows 10/11 und Windows Server 2019/2022 anmelden können. Die Übertragungsart (Tauri-Channel vs. eigenes Protokoll vs. Shared Memory) wird hier entschieden. **Wenn das nicht erreichbar ist, kommt der Auftraggeber zurück, bevor weitergebaut wird.**
1. Grundgerüst: Tauri-App, Layout A, Sprachen, Einstellungen, portable/MSI-Erkennung
2. Tresor: Format, Anlegen/Öffnen/Sperren, Sitzungs- und Ordnerverwaltung
3. SSH + Terminal-Tab (inkl. Host-Key-Prüfung, Keys, Agent)
4. SFTP/SCP-Tab
5. Telnet
6. RDP
7. VNC (inkl. SSH-Tunnel)
8. Paketierung MSI/ZIP, Prüfsummen, SBOM
9. Sicherheitsprüfung, Fuzzing-Läufe, Übersetzungskontrolle

## 14. Tests
- Krypto: Known-Answer-Tests, Roundtrip, Manipulationstests (jedes geflippte Bit muss abgelehnt werden), falsches Passwort, abgeschnittene Datei, Migration alter Formatversionen.
- Protokolle: Integrationstests gegen echte Server in Containern (OpenSSH, xrdp, TigerVNC, einfacher Telnet-Server), lokal und in CI.
- UI: Komponententests, End-to-End-Rauchtest (Tresor anlegen → SSH verbinden → Befehl → schließen).
- Prüfung, dass keine Geheimnisse auf die Platte gelangen: Testlauf durchsuchen, ob Datenordner, Logs und Temp-Verzeichnis ein bekanntes Test-Passwort enthalten.

## 15. Dem Umsetzer überlassen
- Konkrete VNC- und Telnet-Bibliotheken bzw. Eigenimplementierung (RFB und Telnet sind überschaubar)
- Übertragungsart der Bilddaten (Ergebnis des Prototyps)
- UI-Komponentenbibliothek, Icons, genaue Farben
- Interne Modulstruktur, Teststruktur, CI-Anbieter
- Genaue Argon2-Kalibrierung innerhalb der genannten Grenzen
