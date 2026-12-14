# Ping-Tab (Design)

Design, 14.12.2026, Plan 20. Entscheidungen von René im Gespräch vom 14.12.2026; was als „Vorschlag“
markiert ist, habe ich festgelegt.

## Absicht

Per Rechtsklick auf eine Sitzung soll man sehen können, ob deren Maschine erreichbar ist und wie schnell
sie antwortet, laufend, ohne Konsole und ohne eine Verbindung aufzubauen. Typische Fälle: warten, bis ein
Server nach dem Neustart wieder da ist; Aussetzer im Netz erkennen.

## Was der Nutzer sieht

- **Kontextmenü einer Sitzung:** neuer Punkt **„Ping“** (de) / „Ping“ (en, fr, es, it). Er fehlt bei
  seriellen Sitzungen (kein Host) und bei VNC-Sitzungen über einen SSH-Tunnel (`vnc_tunnel` gesetzt: Host
  und Port gelten dort vom Tunnel-Host aus, ein Ping von diesem PC wäre irreführend; Vorschlag). Position:
  nach „Verbinden in neuem Fenster/hier“ und, bei SSH, nach „Dateien öffnen“, direkt vor „Bearbeiten“
  (Vorschlag).
- Er öffnet einen **neuen Tab „Ping: <Sitzungsname>“** im aktuellen Fenster, auch bei Sitzungen, die
  sich sonst in einem eigenen Fenster öffnen (Vorschlag). Ein zweiter Klick für dieselbe Sitzung öffnet
  keinen zweiten Ping-Tab, sondern aktiviert den vorhandenen (Vorschlag).
- **Tab-Leiste:** Punkt grün (erreichbar), rot (nicht erreichbar), grau (startet/pausiert); hinter dem
  Titel die letzte Antwortzeit („Ping: web01 · 2 ms“).
- **Inhalt = Entwurf B** (verbindlich ist das Layout des Entwurfs; Texte, Spalten und Schwellen gelten
  wie in diesem Dokument, wo der Entwurf abweicht; Farben und Größen über die Theme-Variablen aus
  `src/styles/theme.css`, nicht die Hex-Werte des Entwurfs) der Design-Fläche „RAK Ping-Tab – Entwürfe“
  (https://claude.ai/artifact/DfgVzBfg1kdskQ3Jr2MkQ7, Artboard „B · Dashboard mit Diagramm“):
  1. **Statuskarte** (links oben): Status groß („Erreichbar“ / „Nicht erreichbar“), letzte
     Antwortzeit groß in ms, Ziel (Sitzungsname · aufgelöste IP), „seit <Uhrzeit> erreichbar (<Dauer>)“
     bzw. „seit … nicht erreichbar“, **Methode**: „per ICMP“ oder „über TCP <Port> (ICMP antwortet nicht)“.
     Knöpfe **Pause/Weiter** und **Zurücksetzen** (setzt Zähler, Diagramm und Tabelle zurück).
  2. **Diagramm** „Antwortzeit, letzte 60 Pings“: ein Balken pro Ping. Farben: ICMP-Antwort Akzent,
     TCP-Antwort eigene Farbe, verloren rot über volle Höhe. Legende mit allen drei. Y-Achse skaliert auf
     das Maximum der sichtbaren Werte (mindestens 10 ms).
  3. **Kacheln:** Gesendet, Verloren (Anzahl · Prozent), Min, Ø, Max, jeweils seit Start/Zurücksetzen.
  4. **Tabelle** der letzten Ergebnisse, neueste oben: Zeit, Ergebnis („Antwort“, „Antwort (langsam)“
     ab 100 ms (Vorschlag), „Antwort (Port geschlossen)“, „Keine Antwort“), **Methode** („ICMP“ / „TCP 22“), Antwortzeit. Behält die
     letzten 500 Zeilen (Vorschlag).
- Hell und dunkel wie der Rest von RAK (Theme-Variablen aus `src/styles/theme.css`); bei schmalem Fenster
  stapeln Statuskarte und Diagramm untereinander.
- Schließen des Tabs beendet den Ping.

## Verhalten

- **Ziel:** Host und Port der Sitzung (`Session.host`, `Session.port`; der Port ist in jeder gespeicherten
  Sitzung gesetzt, Default je Protokoll). Der Name wird beim Start aufgelöst, die IP angezeigt. Schlägt die
  Auflösung fehl: Status „Name nicht auflösbar“, neuer Versuch bei jedem Takt.
- **Takt:** ein Ergebnis pro Sekunde. Timeout je Versuch 1 s (Vorschlag).
- **ICMP zuerst** (Entscheid René): Windows über `IcmpSendEcho`/`Icmp6SendEcho2` (iphlpapi, keine
  Admin-Rechte), macOS über einen ICMP-Datagram-Socket (`SOCK_DGRAM`, `IPPROTO_ICMP`/`ICMPV6`, keine
  Rechte nötig). IPv4 und IPv6.
- **TCP-Fallback** (Entscheid René): Bleiben **3 ICMP-Versuche in Folge** ohne Antwort, wechselt der
  Ping in den TCP-Modus: TCP-Verbindungsaufbau zum Port der Sitzung, Zeit bis zum Aufbau = Antwortzeit,
  Verbindung sofort wieder schließen. Auch eine aktive Ablehnung (RST, „connection refused“) zählt als
  „Host antwortet“ (Vorschlag: der Host ist dann erreichbar, nur der Dienst nicht; in der Tabelle
  „Antwort (Port geschlossen)“).
- **Zurück zu ICMP:** im TCP-Modus alle **30 s** zuerst ein ICMP-Versuch; antwortet er, zählt seine
  Antwort und der Ping kehrt in den ICMP-Modus zurück. Antwortet er nicht, zählt er **nicht** (kein
  Verlust, kein roter Balken): in derselben Sekunde folgt der TCP-Versuch, und dessen Ergebnis zählt
  (Vorschlag; sonst zeigte ein Host mit gesperrtem ICMP alle 30 s einen falschen Ausfall).
- **Statistik:** Min, Ø und Max über alle Antworten, ICMP und TCP gemeinsam, „Port geschlossen“
  eingeschlossen (Vorschlag). Verloren = Versuche ohne Antwort im jeweiligen Modus.
- **Nicht erreichbar**, wenn im aktuellen Modus der Versuch scheitert (ICMP-Modus: ab dem ersten
  verlorenen ICMP-Ping bis zum Wechsel; TCP-Modus: TCP scheitert).
- **Pause** hält den Takt an; Zähler bleiben. **Sperren des Tresors** (auch Auto-Lock) lässt den Ping weiterlaufen, wie
  die anderen Verbindungen hinter dem Sperrbildschirm weiterlaufen (Basisdesign §6.4); so kann ein Ping
  einen Server-Neustart auch bei gesperrtem PC verfolgen. Der Ping-Teil im Kern hängt deshalb nicht vom
  entsperrten Tresor ab: Host und Port werden beim Start übergeben bzw. gelesen, danach nicht mehr.
- Läuft auch in einem abgelösten Fenster (DetachedWindow) wie die anderen Tab-Arten.

## Ziele, Nicht-Ziele, Anti-Ziele

- Ziele: Erreichbarkeit und Antwortzeit auf einen Blick, auch aus einem anderen Tab (Punkt und ms in der
  Tab-Leiste); funktioniert ohne Admin-Rechte auf Windows (x64, ARM64) und macOS.
- Nicht-Ziele: Ping durch einen SSH-Tunnel oder Jump-Host (VNC über Tunnel pingt den VNC-Host direkt von
  diesem PC); Traceroute; Benachrichtigungen außerhalb von RAK; Ping auf beliebige Hosts ohne Sitzung;
  Export der Ergebnisse; Einstellungen für Takt oder Timeout.
- Anti-Ziele: kein Start externer Programme (`ping.exe`); kein Konsolenfenster; keine Änderung am Tresor
  (der Ping schreibt nichts in Tresor oder Änderungsprotokoll); kein Dauerlauf nach Schließen des Tabs.

## Ansätze

1. **Ping direkt in RAK, ICMP mit TCP-Fallback** (gewählt). Zahlen kommen strukturiert aus dem Kern,
   gleich auf allen Systemen, kein fremder Prozess. Kosten: je ein kleiner Plattformteil für ICMP.
2. System-`ping` starten und Ausgabe parsen: schneller gebaut, aber sprachabhängige Ausgabe, fremder
   Prozess, auf Windows Konsolenfenster-Gefahr. Verworfen.
3. Nur TCP auf den Port der Sitzung: kommt durch ICMP-Firewalls, ist aber kein Ping. Als alleiniger Weg
   verworfen, **als Fallback übernommen** (Entscheid René).

## Vorgaben für den Bau

- Rust-Kern: ein Modul `src-tauri/src/ping/` mit plattformunabhängiger Logik (Modus-Automat ICMP/TCP,
  Statistik) und je einem ICMP-Teil für Windows (`windows-sys`, Feature `Win32_NetworkManagement_IpHelper`)
  und macOS (`libc`/`socket2`). Die Automat-Logik ist ohne Netz testbar (Ergebnisse einspeisen).
- Ein Befehl startet den Ping für eine Sitzungs-ID und liefert Ergebnisse über einen `Channel` (wie
  SSH/RDP heute), einer stoppt ihn; Pause/Weiter als Befehl oder im Frontend.
- Frontend: neue Tab-Art neben den Protokoll-Tabs (`src/tabs/registry.ts`, `src/stores/tabs.ts`),
  Komponente `PingTab`, Kontextmenü-Eintrag in `src/layout/MainWindow.tsx`. Diagramm ohne neue
  Abhängigkeit (Balken als Elemente oder SVG).
- Texte in allen fünf Sprachen (`src/locales/*.json`); Locale-Vollständigkeitstest bleibt grün.
- CI läuft auf Windows x64, Windows ARM64 und macOS; der ICMP-Teil wird dort mit `127.0.0.1` getestet
  (Loopback antwortet auf allen drei).

## Dem Bauenden überlassen

Struktur der Komponenten, genaue Befehlsnamen, wie der Ping-Zustand beim Ablösen eines Tabs in ein anderes
Fenster mitgeht (wie bei den bestehenden Tabs), Darstellung des Diagramms, Tests im Einzelnen.
