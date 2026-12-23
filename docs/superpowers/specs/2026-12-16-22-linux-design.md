# Plan 22: Linux x86_64 als unterstützte Plattform

**Status:** Umsetzung auf `worktree-agent-adf6c4271f2ee9d7f`, vom Auftraggeber zu prüfen.

Vom Auftraggeber entschieden:
- 16.12.2026: RAK wird auf Linux x86_64 unterstützt. Pakete: `.deb` und AppImage.
- 16.12.2026: Linux installiert Updates **nicht selbst**. RAK zeigt die neue Version, die passende Datei mit ihrer signierten SHA-256 und öffnet die Release-Seite.
- 16.12.2026: Der Tresor sperrt bei Bildschirmsperre und Ruhezustand über systemd-logind (D-Bus).
- 16.12.2026: Biometrisches Entsperren meldet auf Linux „nicht unterstützt“ (eigener Plan, parallel).

Punkte mit **(meine Wahl)** sind Entscheidungen des Umsetzers. Der Auftraggeber prüft sie beim Lesen.

## Warum

- Wer Server und Netzwerkgeräte verwaltet, arbeitet oft selbst auf Linux. Bisher gab es dort kein RAK.
- Der Kern ist Rust, die Oberfläche läuft in WebKitGTK. Fast alles ist plattformneutral. Neu sind die Stellen, an denen RAK das Betriebssystem fragt: Sperre und Ruhezustand, Zwischenablage, Ordner, Tastatur, serielle Ports, ICMP, Pakete und Updates.
- Leitziel bleibt „Security by Design, rocksolid“: Linux darf nicht still weniger schützen. Jeder Unterschied steht unten in „Sicherheit je System“.

## Ziele

1. RAK läuft auf aktuellen Desktop-Distributionen mit WebKitGTK 4.1 (Ubuntu 22.04+, Debian 12+), GNOME und KDE, X11 und Wayland.
2. Der Tresor sperrt bei Bildschirmsperre, Benutzerwechsel und Ruhezustand wie auf Windows und macOS.
3. Ein kopiertes Passwort verschwindet nach 30 s aus der Zwischenablage, beim Sperren und beim Beenden.
4. Seriell, Ping, RDP-Tastatur, Mitschnitte und Links funktionieren. Wo Linux etwas verweigert (Gruppe `dialout`, `ping_group_range`), sagt RAK klar, was zu tun ist.
5. Release: `.deb` und AppImage, attestiert, mit SBOM und `SHA256SUMS-linux.txt`, im signierten Manifest.
6. Installierte RAK 1.4–1.8 lesen das neue Manifest weiter und bieten nie eine Linux-Datei an.

## Nicht-Ziele

- **Kein Linux ARM64, kein 32 bit, kein RPM, Flatpak oder Snap.** Die Namen enthalten `x64`, damit ein späteres `arm64` daneben passt.
- **Keine Selbstinstallation auf Linux.** Paketverwaltung und AppImage-Ort gehören dem Nutzer. Ein Update über `sudo` aus RAK heraus wäre ein neuer, schwer prüfbarer Rechte-Pfad.
- **Kein portabler Modus auf Linux.** Die AppImage ist schon portabel. `portable.flag` wird ignoriert (wie auf macOS), denn AppImage- und `.deb`-Ordner sind schreibgeschützt.
- **Keine Codesignatur der Pakete** (kein GPG-signiertes Repository). Die Herkunft belegen die Attestierung und das signierte Update-Manifest.
- **Kein Biometrie-Entsperren** (kein einheitliches System-API; der Parallel-Plan meldet „nicht unterstützt“).

## Anti-Ziele

Plan 22 wäre trotz laufender Pakete ein Fehlschlag, wenn:

- ein installiertes 1.4–1.8 das neue Manifest ablehnt oder eine `.AppImage`/`.deb` installieren will;
- der Tresor auf Linux beim Sperren des Bildschirms offen bleibt, ohne dass das irgendwo steht;
- RAK auf einem System ohne logind abstürzt oder hängt, statt nur ohne diese Quelle weiterzulaufen;
- Einstellungen, Mitschnitte oder der WebView-Cache für andere Konten lesbar angelegt werden;
- `npm run check` auf Linux rot ist oder ein Test nur „auf Linux übersprungen“ wird, ohne Ersatz.

## Rahmenbedingungen

- Tauri 2 auf Linux nutzt WebKitGTK 4.1 und GTK 3. Der Bundler (tauri-cli 2.13) setzt `libwebkit2gtk-4.1-0` und `libgtk-3-0` selbst in die `.deb`-Abhängigkeiten.
- `zbus` 5 ist schon im Baum (Einzelinstanz-Plugin, Opener). RAK nutzt es mit dem Feature `tokio` direkt; keine neue D-Bus-Bibliothek.
- `serialport` braucht für die USB-Angaben (Hersteller, Seriennummer) `libudev`. Das Feature ist nur für Linux aktiv.
- `arboard` mit `wayland-data-control` für die Zwischenablage. Unter GNOME/Wayland ohne Data-Control-Protokoll fällt arboard auf XWayland zurück.
- `cargo deny check` (Lizenzen, Quellen, Advisories) ist mit allen neuen Linux-Kisten grün. `deny.toml` beschränkt keine Ziele; die Linux-Kisten sind also immer mitgeprüft.

## Entwurf

### 1. Plattformschicht (`src-tauri/src/platform/linux.rs`)

**Sperre, Benutzerwechsel, Ruhezustand über logind.**
- RAK sucht seine Sitzung: `GetSession("auto")`, sonst `XDG_SESSION_ID`, sonst `GetSessionByPID`.
- Quellen, jede sperrt den Tresor:
  - Signal `Lock` der Sitzung (z. B. `loginctl lock-session`);
  - Eigenschaft `LockedHint` wechselt auf `true` (GNOME und KDE setzen sie beim Sperren);
  - Eigenschaft `Active` wechselt auf `false` (anderer Benutzer übernimmt den Bildschirm; entspricht dem schnellen Benutzerwechsel auf Windows/macOS) **(meine Wahl)**;
  - `PrepareForSleep(true)` des Managers.
- **Vorsprung vor dem Ruhezustand (meine Wahl):** RAK hält einen `delay`-Inhibitor für `sleep`. Bei `PrepareForSleep(true)` sperrt RAK, wartet 2 s und gibt den Inhibitor frei. Nach dem Aufwachen holt es einen neuen. logind wartet höchstens `InhibitDelayMaxSec` (Standard 5 s). Verweigert logind den Inhibitor, sperrt RAK trotzdem, nur ohne Vorsprung.
- **Ohne logind** (kein systemd/elogind, kein Systembus, Container): eine Warnung im Log, Wiederholung alle 5 s bis 5 min. Der Tresor sperrt dann nur über den Leerlauf-Timer. Das ist ein Sicherheitsunterschied und steht in „Sicherheit je System“.
- Läuft auf Tauris tokio-Laufzeit, nicht in einem eigenen Thread.

**Einzelinstanz.** Wie auf den anderen Systemen: Sperrdatei `rak.lock` im Datenordner (harte Garantie) plus `tauri-plugin-single-instance` (auf Linux über den D-Bus-Sitzungsbus), das ein offenes Fenster nach vorne holt. Die Meldung „läuft schon“ nennt auf Linux „einer anderen Sitzung“.

**Ordner.**
- Daten (Einstellungen, WebView-Cache, Sperrdatei): `$XDG_CONFIG_HOME/RAK`, nur wenn absolut, sonst `~/.config/RAK`. `APPDATA` wird auf Linux nie gelesen.
- Mitschnitte: XDG-Dokumente-Ordner aus `~/.config/user-dirs.dirs` (lokalisiert, z. B. `~/Dokumente`), sonst `~/Documents`, dann `RAK/Logs`. Ein Eintrag, der auf das Home selbst zeigt oder `..` enthält, gilt nicht.
- **Neue Ordner mit Modus 0700 (meine Wahl).** Daten- und Mitschnittordner legt RAK auf Linux mit `0700` an, nicht mit der umask (meist `0755`). Bestehende Ordner behalten ihren Modus.

**Benutzer, Rechner, Zeit, Sprache.** `USER`, sonst `getpwuid_r`; Rechnername kurz (`gethostname` bis zum ersten Punkt); Ortszeit über `localtime_r`; Sprache aus `LANGUAGE`, `LC_ALL`, `LC_MESSAGES`, `LANG`.

**Tastaturlayout für RDP.** Linux hat ohne Display-Server-API keinen einheitlichen Weg. Reihenfolge **(meine Wahl)**:
1. `XKB_DEFAULT_LAYOUT`/`XKB_DEFAULT_VARIANT` (wlroots-Compositoren wie sway);
2. GNOME (nur wenn `XDG_CURRENT_DESKTOP` GNOME/Unity enthält): `gsettings get org.gnome.desktop.input-sources mru-sources`, sonst `sources`, erster XKB-Eintrag;
3. KDE: `~/.config/kxkbrc`, nur bei `Use=true`;
4. `/etc/vconsole.conf`, `/etc/X11/xorg.conf.d/00-keyboard.conf`, `/etc/default/keyboard`.

Abbildung auf die Windows-KLID: de 0x0407, ch 0x0807 (ch+fr 0x100C), at 0x0C07, us 0x0409, gb 0x0809, fr 0x040C, es 0x040A, it 0x0410. Dvorak, Colemak, Bépo, Neo, Workman und alles Unbekannte ergeben 0: dann nimmt der RDP-Server sein eigenes Layout. Ein falsches Layout wäre schlimmer als keines.

**Zwischenablage.**
- Auf X11/XWayland liefert der Besitzer den Text an jeden, der einfügt. RAK hält deshalb das `arboard::Clipboard`-Objekt, bis das Geheimnis gelöscht ist; sonst übergäbe arboard den Text beim Freigeben an einen Clipboard-Manager.
- Gelöscht wird wie überall nach 30 s, beim Sperren und beim Beenden, und nur wenn noch das kopierte Geheimnis drin ist.
- Der Eintrag trägt `x-kde-passwordManagerHint` (arboard `exclude_from_history`). Klipper (KDE) und einige andere Manager halten sich daran. **Linux hat kein verbindliches „nicht in den Verlauf“** wie Windows; GNOME-Erweiterungen wie GPaste oder Clipboard Indicator können den Text speichern. Siehe „Sicherheit je System“.

**Links und Dateien.** `tauri-plugin-opener` nutzt `xdg-open`/Portal. Keine Linux-Sonderwege.

**Umgebung säubern.** Zusätzlich zu den bestehenden Variablen entfernt RAK vor dem Start des WebViews `WEBKIT_INSPECTOR_SERVER`, `WEBKIT_INSPECTOR_HTTP_SERVER` und `WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS`. Sie würden einen Fernzugriff auf die Oberfläche öffnen oder die Sandbox der Web-Prozesse abschalten.

**WebView2-Prüfungen** bleiben nur Windows.

**Bestandsaufnahme der `cfg`-Zweige** (alle geprüft):
- `platform/*`: Linux-Zweige für alle Funktionen (siehe oben).
- `clipboard.rs`: eigener Linux-Zweig.
- `serial/*`, `ping/*`: siehe Abschnitte 2 und 3.
- `ssh/auth.rs`: der `unix`-Zweig (SSH-Agent über `SSH_AUTH_SOCK`) gilt für Linux unverändert.
- `commands.rs`, `lib.rs`, `app_menu.rs`, `mac_menu.rs`: Titelleiste und Menüleiste nur macOS. Linux bekommt wie Windows die normale Fensterdekoration und kein App-Menü. Tastenkürzel mit Strg wie auf Windows.
- `update/arch.rs`: die Laufzeitprüfung `IsWow64Process2` ist Windows; auf Linux gilt die Architektur des Builds (es gibt nur x64).
- `update/install.rs`, `update/mod.rs`: siehe Abschnitt 5.
- Tests in `service.rs`: der Test „Schreiber heißt Benutzer@Rechner“ ist noch auf Windows/macOS beschränkt; `service.rs` gehört dem Tresor-Plan, freischalten dort.

### 2. Seriell

- `serialport` mit `libudev` nur auf Linux (Abhängigkeit nur im Linux-Ziel).
- Die Auswahl zeigt nur `/dev/ttyUSB<n>`, `/dev/ttyACM<n>` und `/dev/ttyS<n>`. Andere Knoten (`/dev/ttyAMA`, Pseudo-Terminals) bleiben über die Eingabe von Hand erreichbar.
- Fehlt die Berechtigung (`EACCES`), meldet RAK den neuen Fehler `serial.denied` mit dem Hinweis auf die Gruppe `dialout`: `sudo usermod -aG dialout $USER`, danach neu anmelden. Windows meldet weiter „belegt“.

### 3. Ping

- ICMP über Datagramm-Sockets braucht die eigene Gruppe in `net.ipv4.ping_group_range`. Viele Distributionen setzen `0 2147483647`, manche nicht (z. B. Container: `1 0`).
- Verweigert der Kern (`EACCES`), wechselt RAK im selben Takt auf TCP (kein verlorener Ping), meldet das einmal (`icmpDenied`) und zeigt: „Über TCP: ICMP ist auf diesem System nicht erlaubt“ mit dem Befehl `sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`.
- Kein `setcap cap_net_raw` am Programm **(meine Wahl)**: eine Fähigkeit am Binärprogramm wäre mehr Recht als nötig und ginge bei der AppImage ohnehin nicht.

### 4. Pakete

| Datei | Inhalt |
|---|---|
| `RAK_<v>_x64.deb` | `/usr/bin/RAK`, Desktop-Datei, Icons; `Depends: libudev1, libwebkit2gtk-4.1-0, libgtk-3-0`; Section `net` |
| `RAK_<v>_x64.AppImage` | dasselbe als AppImage (Typ 2), ohne GStreamer (`bundleMediaFramework: false`) |

- `src-tauri/tauri.linux.conf.json` mit Zielen `deb`, `appimage`; Desktop-Vorlage `src-tauri/linux/rak.desktop` (Kategorie `Network;RemoteAccess;`, Stichworte SSH, RDP, VNC …, `StartupWMClass=RAK`).
- **Gebaut auf Ubuntu 22.04 (meine Wahl):** Die AppImage läuft nur mit dieser glibc oder einer neueren. 22.04 ist das älteste Ubuntu mit WebKitGTK 4.1.
- Die AppImage braucht FUSE 2 (`libfuse2`, auf Ubuntu 24.04 `libfuse2t64`).
- **Die AppImage bringt ihre Bibliotheken mit** (linuxdeploy): WebKitGTK 4.1, GTK, GStreamer-Grundbibliotheken und `libudev` aus dem Build-System (Ubuntu 22.04, Stand des Builds). Sicherheitsupdates der Distribution für WebKitGTK erreichen die AppImage also **nicht**; sie bleibt auf dem Stand bis zur nächsten RAK-Version. Die `.deb` nutzt die Bibliotheken des Systems und bekommt deren Updates. Empfehlung in README und Release-Notizen: auf Debian/Ubuntu die `.deb` nehmen.
- **Die `.deb` enthält ein vorgebautes GStreamer-Plugin** `usr/lib/Remote Army Knife/gstreamer-1.0/libgsttauriasset.so`. Der Tauri-Bundler (2.11) lädt es beim Bau von GitHub (`tauri-apps/tauri-gstreamer-plugin`, v0.0.2, SHA-256 im Bundler fest) und packt es ohne Schalter in jede `.deb`; die Tauri-Laufzeit setzt `GST_PLUGIN_PATH` darauf. Es dient nur Audio/Video über `asset://`, das RAK nicht nutzt. Es ist eine Binärdatei, die nicht aus RAKs Quellen gebaut wird, steht aber in der Attestierung und in `SHA256SUMS-linux.txt`. **Offene Entscheidung für den Auftraggeber:** so lassen, oder in `release-linux.sh` aus der `.deb` entfernen (neu packen mit `dpkg-deb`). Die AppImage enthält es nicht (`bundleMediaFramework: false`).

### 5. Updater

- Neue Dateiarten im Manifest (Format 2, Liste `files`): `linux-appimage`, `linux-deb`, beide `arch: "x64"`.
- `Platform::LinuxAppImage` (RAK läuft als AppImage, `APPIMAGE` ist gesetzt) und `Platform::LinuxDeb` (sonst).
- Auswahl nur für die eigene CPU, ohne Rückfall auf eine andere.
- `Platform::installs_itself()` ist nur für Windows (installiert) und macOS wahr. Auf Linux ist das Ergebnis immer „Link“: Version, Name und signierte SHA-256 der passenden Datei, Hinweis auf `sha256sum`, Knopf zur Release-Seite. `install.rs` lehnt Linux-Dateien zusätzlich ab, auch bei einem gemerkten „install“-Ergebnis.
- **Alte Clients:**
  - 1.4–1.6 lesen nur `assets`. Diese Liste bleibt genau die 6 x64-Windows-Dateien (`rak-sign` prüft das vor dem Signieren).
  - 1.7–1.8 lesen `files` mit duldsamem `kind` (`#[serde(other)] Unknown`) und wählen nie `Unknown`.
  - Beweis: `tools/rak-sign/src/legacy_v2.rs` ist eine wörtliche Kopie des Lesers aus `v1.8.1` (gleich in 1.7.0–1.8.1). Der Test `format2_reader_of_1_8_ignores_linux_files` signiert ein Manifest mit Linux-Dateien und zeigt: 1.8.1 parst es, sieht die Linux-Einträge als `Unknown` und wählt für keine Plattform, CPU und Sprache eine davon. `legacy_reader_sees_only_x64_files` (1.6.1) gilt weiter.
- `rak-sign` liest `dist-release/<v>-linux/SHA256SUMS-linux.txt`. Pflicht, außer mit `--windows-only`. Unbekannte `.AppImage`/`.deb`-Namen sind ein Fehler. Vor dem Signieren fragt es, ob beide SHA-256 mit den Zeilen „AppImage SHA-256“ und „deb SHA-256“ im Log des Jobs `build-linux` übereinstimmen.

### 6. CI und Release

- `ci.yml`: Job `check-linux` auf `ubuntu-22.04`, Systempakete über `scripts/install-linux-deps.sh`, dann `npm run check`.
- `release.yml`: `build-linux` (Ubuntu 22.04, `scripts/release-linux.sh`, Prüfung der Dateiliste, SHA-256 in die Zusammenfassung), `attest-linux` (eigener Job, nur er bekommt `id-token`/`attestations: write`), der Entwurf enthält 24 Dateien.
- `release-linux.sh`: Schutz gegen `update-test`, sauberer Baum, `npm ci`, `npm run check`, `cargo tauri build --bundles deb,appimage`, Umbenennen, Rust-SBOM, `SHA256SUMS-linux.txt`, `verify-release-linux.sh`.
- `verify-release-linux.sh`: Namen und Version beider Pakete, keine andere Architektur, SUMS vollständig und richtig, AppImage ist ein ausführbares x86-64-ELF mit AppImage-Typ-2-Marke, `.deb` hat `amd64`, die Version aus dem Namen, die drei Abhängigkeiten, `/usr/bin/RAK` und eine Desktop-Datei. Getestet mit `test-verify-release-linux.sh` (auch mit echten, kleinen `.deb`).
- `release-finish.mjs`: 24 Dateien im Entwurf, 26 mit Manifest, Ordner `dist-release/<v>-linux/`, Attestierung und SUMS-Prüfung auch für Linux, Anzeige der Linux-SHA-256 vor `rak-sign`.
- `check-workflows.mjs`: `attest-linux` darf schreiben, `build-linux` nicht (Test).

## Sicherheit je System

| Thema | Windows | macOS | Linux |
|---|---|---|---|
| Sperre bei Bildschirmsperre | Sitzungsmeldungen (verstecktes Fenster) | `com.apple.screenIsLocked` | logind `Lock`/`LockedHint`. **Lücke:** Sperrprogramme, die logind nichts sagen (z. B. `i3lock`, `xscreensaver`, `slock` ohne `xss-lock`), sperren den Tresor nicht; dann nur der Leerlauf-Timer |
| Benutzerwechsel | Sitzungsmeldungen | `NSWorkspaceSessionDidResignActive` | logind `Active=false` |
| Ruhezustand | `WM_POWERBROADCAST` | `NSWorkspaceWillSleep` | logind `PrepareForSleep` mit 2 s Vorsprung über Inhibitor |
| Ohne Systemdienst | – | – | **Ohne logind** (z. B. Alpine, Devuan ohne elogind, Container): nur Leerlauf-Timer, eine Warnung im Log |
| Zwischenablage, Verlauf | aus Verlauf (Win+V) und Cloud-Sync ausgeschlossen | als `org.nspasteboard.ConcealedType` markiert | **nur Hinweis** `x-kde-passwordManagerHint`; GNOME-Manager können speichern. Löschen nach 30 s gilt überall |
| Zwischenablage, Zugriff | jedes Programm der Sitzung | jedes Programm der Sitzung | X11: jedes X-Programm, auch ohne Fokus. Wayland: nur fokussierte Programme oder solche mit Data-Control (Clipboard-Manager) |
| Tastatur abhören | Hooks möglich | Freigabe nötig | X11: jedes X-Programm kann Tasten mitlesen (auch das Master-Passwort). Wayland trennt Programme |
| Datenordner | `%APPDATA%\RAK` (Benutzerprofil, ACL) | `~/Library/Application Support/RAK` | `~/.config/RAK`, neu mit `0700` |
| Tresordateien | ACL des Ordners | Modus nach umask | Modus nach umask (meist `0644`). Inhalt verschlüsselt; der Ordner entscheidet über Lesbarkeit. Nutzer mit `0755`-Home sollten den Tresorordner `0700` setzen |
| Web-Inhalt | WebView2-Sandbox | WKWebView-Sandbox | WebKitGTK-Sandbox (bubblewrap) je nach Distribution; RAK entfernt die Variable, die sie abschaltet, und die Inspector-Variablen |
| Updates | signiertes Manifest, Installation durch RAK | signiertes Manifest, Installation durch RAK | signiertes Manifest, **keine** Installation: der Nutzer lädt und prüft (`sha256sum`) selbst |
| WebView-Updates | WebView2 aktualisiert sich selbst | mit macOS | `.deb`: mit der Distribution. **AppImage: eingefroren** auf dem WebKitGTK des Builds |
| Biometrie | Windows Hello | Touch ID | nicht unterstützt |
| Herkunft der Pakete | Attestierung, SmartScreen-Warnung | Attestierung, ad-hoc signiert | Attestierung, kein signiertes APT-Repository |

## Bekannte Grenzen

- Sperrprogramme ohne logind-Anbindung lösen die Tresorsperre nicht aus (siehe oben).
- WebKitGTK mit manchen NVIDIA-Treibern zeigt ein leeres Fenster (DMA-BUF). Abhilfe von Hand: `WEBKIT_DISABLE_DMABUF_RENDERER=1`. RAK setzt das nicht selbst **(meine Wahl)**, weil es auf allen anderen Systemen die Grafik verlangsamt.
- GNOME/Wayland ohne Data-Control: die Zwischenablage läuft über XWayland. Ohne XWayland kann RAK nicht kopieren; der Kopier-Befehl meldet dann `clipboard.unavailable`.
- Das Tastaturlayout für RDP wird beim Verbinden gelesen, nicht bei jedem Wechsel.
- Die AppImage braucht FUSE 2. `--appimage-extract-and-run` ist kein Ersatz auf Rechnern, die mehrere Personen benutzen (siehe `docs/user/platforms.md`): dort das `.deb` nehmen.

## Abnahme von Hand

Je auf **GNOME (Wayland)**, **GNOME (X11)**, **KDE Plasma (Wayland)** und **KDE Plasma (X11)**, mit `.deb` auf Ubuntu 22.04 oder 24.04, und die AppImage mindestens einmal auf Debian 12 oder Fedora:

1. Installation: `sudo apt install ./RAK_<v>_x64.deb`; RAK erscheint im Startmenü unter „Netzwerk“ mit Icon; das Dock zeigt das richtige Icon (Wayland: `StartupWMClass`). AppImage: `chmod +x`, Doppelklick startet.
2. Sprache: auf einem deutschen System (`LANG=de_DE.UTF-8`, Locale installiert) startet RAK deutsch. Ordner: `~/.config/RAK` hat `drwx------`; Mitschnitte landen in `~/Dokumente/RAK/Logs` (deutsches System) bzw. `~/Documents/RAK/Logs`, Ordner `0700`.
3. Einzelinstanz: zweiter Start holt das Fenster nach vorne; zweite Sitzung desselben Kontos (z. B. `su - user` mit eigenem Display) meldet „läuft schon in einer anderen Sitzung“.
4. Sperre: Tresor entsperren, Bildschirm sperren (Super+L bzw. Strg+Alt+L): nach dem Entsperren des Bildschirms ist der Tresor gesperrt. Ebenso `loginctl lock-session`.
5. Benutzerwechsel: zu einem anderen Konto wechseln und zurück: Tresor gesperrt.
6. Ruhezustand: `systemctl suspend`, aufwecken: Tresor gesperrt. `systemd-inhibit --list` zeigt RAK als `delay`-Inhibitor für `sleep`.
7. Zwischenablage: Passwort kopieren, in einem anderen Programm einfügen (geht), nach 30 s leer. KDE: Klipper zeigt das Passwort nicht im Verlauf. GNOME mit GPaste/Clipboard Indicator: Verhalten notieren. Etwas anderes kopieren, warten: bleibt erhalten. RAK beenden kurz nach dem Kopieren: Zwischenablage leer.
8. RDP: deutsches Layout, Umlaute und `@` in Windows-Gegenstelle richtig; mit Dvorak nimmt der Server sein Layout.
9. Seriell: USB-Seriell-Adapter: erscheint als `/dev/ttyUSB0` mit Hersteller; ohne `dialout`: Meldung mit `usermod`-Befehl; danach neu anmelden, Verbindung geht.
10. Ping: mit `sysctl net.ipv4.ping_group_range="1 0"`: Hinweis „ICMP ist nicht erlaubt“, TCP-Ping läuft ohne Lücke; mit `"0 2147483647"`: ICMP.
11. Links: Link im Terminal mit Strg+Klick öffnet den Standardbrowser.
12. Update (mit Testserver, Feature `update-test`): Dialog zeigt Version, Dateiname `.AppImage` (als AppImage gestartet) bzw. `.deb`, SHA-256 und `sha256sum`-Hinweis; kein Installieren-Knopf; „Release-Seite“ öffnet den Browser.
13. Deinstallation: `sudo apt remove remote-army-knife`; `~/.config/RAK` bleibt (Nutzerdaten).

## Geprüft

- `cargo clippy` (Workspace, alle Ziele, `-D warnings`), `cargo test` der Plattform-, Ping-, Seriell- und Update-Module, `cargo test -p rm-update`, `cargo test -p rak-sign`, `cargo deny check`: grün auf Ubuntu 24.04.
- Test `watcher_reports_lock_switch_and_sleep_from_logind` gegen einen nachgebauten logind auf einem privaten `dbus-daemon`: Signal `Lock`, `LockedHint`, `Active`, Ruhezustand mit Inhibitor. Ohne `dbus-daemon` wird er übersprungen (CI-Runner haben ihn).
- `npm run check` vollständig auf Ubuntu 24.04 (Container): alles grün bis auf `ping::tcp::tests::tcp_unroutable_fails`. Ursache ist das Netz des Containers, nicht Linux: der Container liegt selbst in TEST-NET-1 (`192.0.2.2/24`, Gateway `192.0.2.1`), und das Gateway beantwortet jede nicht erlaubte TCP-Verbindung sofort mit RST (auch `8.8.8.8:22`). Auf GitHub-Runnern ist `192.0.2.1` nicht erreichbar und der Test läuft in den Timeout wie vorgesehen.
- `cargo tauri build --bundles deb,appimage` gebaut, mit `verify-release-linux.sh` geprüft; die Binärdatei startet unter Xvfb bis zum Willkommensdialog, `~/.config/RAK` entsteht mit `0700`.
- Der Linux-Zwischenablage-Test (`--ignored`) läuft unter `xvfb-run` grün.
