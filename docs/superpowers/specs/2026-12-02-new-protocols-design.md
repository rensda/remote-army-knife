# Serielle Konsole, Apple-Bildschirmfreigabe, Hyper-V-Konsole – Design (Plan 14, RAK 1.6)

## Absicht und Warum

Plan 14 aus der Reihenfolge, die der Auftraggeber im Updater-Design bestätigt hat (Updater → Baum/Symbole/Protokoll → neue Protokolle). Die Liste der drei Protokolle stammt aus dem Updater-Design (Tabelle, Zeile 14) und aus Gesprächen mit dem Auftraggeber am 2026-11-30, die die Windows-Sitzung weitergegeben hat. Am 2026-12-02 hat er bestätigt: alle drei („all please“).

Das Team verwaltet heute Server per SSH/RDP/VNC in RAK, braucht für drei Fälle aber noch andere Programme:

- **Switches und Router** an der seriellen Konsole (USB-Seriell-Adapter, COM-Port), etwa bei der Ersteinrichtung oder wenn das Netz weg ist.
- **Macs** über die Apple-Bildschirmfreigabe. Sie verlangt eine Mac-Anmeldung (Benutzer + Passwort), die RAKs VNC heute nicht kann.
- **Virtuelle Maschinen unter Hyper-V**, deren eigener Bildschirm (wie VMConnect), auch wenn die VM kein Netz hat oder noch installiert wird.

## Heutiger Stand

- **Protokolle** (`rm_vault::Protocol`): `ssh`, `telnet`, `sftp`, `rdp`, `vnc`. Ein unbekannter Wert lässt eine ältere Version beim Lesen scheitern.
- **Terminal:** SSH und Telnet teilen die Terminal-Ansicht, Mitschnitt (`terminal_log.rs`), Zeichensatz, Farbschema und „Passwort senden“ (`telnet_send_password`).
- **VNC** (`src-tauri/src/vnc`): RFB 3.3–3.8, nur Sicherheitstyp 2 (DES-Passwort), SSH-Tunnel über eine gespeicherte SSH-Session.
- **RDP** (`src-tauri/src/rdp`, IronRDP + gepatchtes `sspi` 0.23): nur NLA/CredSSP, nur NTLM. Kerberos ist bewusst abgeschaltet (`NoNetwork` in `connect.rs`, frühere Spec 4). Zertifikate werden per Fingerabdruck bestätigt (`cert.rs`).
- **Persönliche Werte pro PC** liegen in `settings.json` unter `personal[<vault_id>][<session_id>]` (`PersonalSession`: Favorit, Schriftgröße, Ziel-Bindung …).
- **Tresorformat:** Plan 13 (Windows-Umsetzung, Format 4) ist beschlossen, aber noch nicht auf `main`. Plan 14 baut darauf auf.

## Ziele

1. **Serielle Konsole:** neue Session-Art „Seriell“ mit Terminal, Mitschnitt, „Break senden“ und „Passwort senden“.
2. **Apple-Bildschirmfreigabe:** eine VNC-Session meldet sich bei einem Mac mit macOS-Benutzer und -Passwort an.
3. **Hyper-V-Konsole:** neue Session-Art „Hyper-V“, die den Bildschirm einer VM über den Hyper-V-Host zeigt.
4. **Hyper-V-Anmeldung an Domänen- und Arbeitsgruppen-Hosts** (Vorgabe des Auftraggebers): Kerberos und NTLM, lokale und Domänenkonten, die üblichen selbstsignierten Zertifikate auf Port 2179 mit Fingerabdruck-Bestätigung wie bei RDP.
5. Alles auf Windows und macOS gleich.

## Nicht-Ziele

- **BMC-Konsolen** (HPE iLO, Dell iDRAC, Cisco IMC): vom Auftraggeber abgelehnt, nicht wieder anbieten.
- **VM-Liste vom Host** (über WinRM/WMI oder SSH): der Auftraggeber hat Ansatz A gewählt (VM von Hand eintragen).
- **Erweiterte Sitzung von Hyper-V** (Enhanced Session: Zwischenablage, freie Auflösung, Laufwerke): erst die einfache Konsole (meine Wahl; die einfache Konsole ist das, was man bei kaputtem Netz oder Installation braucht).
- **VM steuern** (starten, stoppen, Prüfpunkte).
- **Datei-Übertragung über seriell** (XMODEM/ZMODEM), Modem-Wählverbindungen.
- **Apples neuere Anmeldearten** über die nötige hinaus (siehe Apple-Teil).

## Anti-Ziele (Fehlschlag, auch wenn es läuft)

- Ein Mac- oder Hyper-V-Passwort geht unverschlüsselt über das Netz.
- Kerberos-Unterstützung schwächt bestehende RDP-Verbindungen (etwa ein stilles Herabstufen, bei dem ein gefälschter Server ein Passwort abgreift).
- Ein serieller Port, der auf einem PC stimmt, steht im geteilten Tresor und öffnet auf dem PC eines Kollegen ein fremdes Gerät.
- Eine ältere RAK-Version öffnet einen Tresor mit den neuen Session-Arten und verwirft sie beim Speichern still.

## Rahmenbedingungen

- **Tresorformat:** neue `Protocol`-Werte brechen ältere Leser. Wie bei Format 2 bis 4 gilt: Der Tresor bekommt eine neue Formatversion, sobald er eine Session „Seriell“ oder „Hyper-V“ enthält. Die genaue Nummer steht erst nach dem Merge von Plan 13 fest (vermutlich 5).
- **Kein Umbau des Tresormodells, bevor Plan 13 (Windows) auf `main` ist** (Absprache mit der Windows-Sitzung).
- Fünf Sprachen (de, en, fr, es, it).
- Ziel-Bestätigung (Härtungs-Design) gilt für jede Verbindung mit gespeichertem Geheimnis, also auch für Hyper-V und Apple.
- Keine neue native Abhängigkeit, die das Bauen auf einem der beiden Systeme erschwert (Rust-Crates, kein C-SDK).

## Ansätze

**Hyper-V: Wie wird die VM gewählt?**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Name oder ID von Hand eintragen (vom Auftraggeber gewählt)** | Klein; nichts Zusätzliches auf dem Host | Ein Handgriff pro VM |
| B. Liste vom Host über Windows-Fernverwaltung (WinRM/WMI) | Bequem | Zusätzliches Protokoll mit eigener Anmeldung und Firewall-Port |
| C. Liste über eine SSH-Session zum Host (`Get-VM`) | Nutzt Vorhandenes | Nur, wenn der Host einen SSH-Server hat |

**Hyper-V: Wie kommt Kerberos dazu?**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Kerberos in RAK selbst (über `sspi`, mit eigener Netzanbindung zum Domänencontroller) (meine Wahl; der Auftraggeber hat nur die VM-Wahl ausdrücklich bestätigt)** | Gleich auf Windows und Mac; erfüllt die Vorgabe überall | Mehr Code; DNS-Suche nach dem Domänencontroller nötig |
| B. Windows-eigene Anmeldung (SSPI des Systems) | Wenig Code, Single Sign-on | Auf dem Mac nur NTLM, verfehlt die Vorgabe |

**Apple-Bildschirmfreigabe: neue Session-Art oder VNC-Erweiterung?**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Erweiterung von VNC (meine Wahl)** | Kein neuer `Protocol`-Wert, kein Formatwechsel dafür; Tunnel, Qualität, Nur-Ansehen gelten weiter | Benutzerfeld bei VNC ist neu |
| B. Eigene Session-Art „Apple“ | Eigener Eintrag im Menü | Doppelt so viel Oberfläche für dasselbe Bildprotokoll |

**Seriell: Wo steht der Port?**

| Ansatz | Vorteil | Nachteil |
|---|---|---|
| **A. Pro PC in `settings.json`, Leitungswerte im Tresor (meine Wahl)** | Ein geteilter Tresor passt auf jedem PC; kein fremdes Gerät | Beim ersten Öffnen auf einem PC muss man den Port wählen |
| B. Port im Tresor | Ein Handgriff weniger für den, der die Session anlegt | `COM3` gibt es auf dem Mac nicht; auf einem anderen PC kann `COM3` ein anderes Gerät sein (Anti-Ziel) |

## Entwurf

Reihenfolge des Baus: **Seriell → Apple → Hyper-V** (meine Wahl: die zwei kleinen zuerst, damit Kerberos sie nicht aufhält). Jeder Teil ist für sich auslieferbar.

### Teil 1: Serielle Konsole

- **Neue Session-Art** `Protocol::Serial` („Seriell“). Kein Host, kein Port im Tresor; `host` bleibt leer, `port` 0.
- **Im Tresor (für alle):** Geschwindigkeit (Standard 9600; Auswahl 1200 … 115200 plus freie Eingabe), Datenbits (5–8, Standard 8), Parität (keine/gerade/ungerade, Standard keine), Stoppbits (1/2, Standard 1), Flusssteuerung (keine/RTS-CTS/XON-XOFF, Standard keine), Zeilenende beim Senden (CR / CR+LF, Standard CR). Neue Felder in `SessionOptions`, `#[serde(default)]`.
- **Pro PC (`PersonalSession.serial_port`):** der Gerätename (`COM3`, `/dev/cu.usbserial-1410`). Fehlt er oder ist das Gerät nicht da, fragt RAK beim Verbinden mit einer Liste der vorhandenen Ports (mit USB-Hersteller und Produktname, wo das System sie liefert) und merkt sich die Wahl.
- **Auf dem Mac** zeigt die Liste nur `/dev/cu.*` (nicht `/dev/tty.*`, die beim Öffnen auf ein Trägersignal warten).
- **Terminal:** dieselbe Ansicht wie Telnet, mit Zeichensatz, Farbschema, Schriftgröße, Mitschnitt.
- **Tab-Menü:** „Break senden“ (Break-Signal, 300 ms; meine Wahl), „Passwort senden“ wie bei Telnet, „Verbindung trennen“/„Erneut verbinden“.
- **Gerät abgezogen:** Der Tab zeigt „Verbindung verloren“ und bietet „Erneut verbinden“ an, wie bei SSH.
- **Gespeichertes Geheimnis:** nur für „Passwort senden“. Da es kein Netzziel gibt, entfällt die Ziel-Bestätigung (meine Wahl; das Passwort geht an das Gerät am eigenen Kabel).
- **Leerer Host:** Suche, Sortierung, Ziel-Bindung und Prüfungen dürfen bei `serial` nicht an leerem `host` scheitern. Der Baum zeigt statt `host` die Geschwindigkeit (z. B. „9600 8N1“).
- **Kleinkram (meine Wahl):** Break-Dauer fest 300 ms; das Zeilenende gilt nur beim Senden; lokales Echo als Schalter (Standard aus); XON/XOFF und RTS/CTS erledigt der Treiber des Systems.
- **Bibliothek:** ein Rust-Crate für serielle Ports (z. B. `serialport`). Wahl dem Builder überlassen; Bedingung: Windows und macOS, Port-Liste mit USB-Angaben, Break-Signal.

### Teil 2: Apple-Bildschirmfreigabe

- Kein neuer `Protocol`-Wert. Die VNC-Session bekommt ein **Benutzerfeld** (das vorhandene `username` der Session wird für VNC sichtbar).
- **Anmeldung:** RAK unterstützt zusätzlich den Sicherheitstyp **30 (Apple Remote Desktop, Diffie-Hellman)**. Ablauf: Server schickt Generator, Primzahl und seinen öffentlichen Schlüssel; RAK erzeugt ein eigenes Schlüsselpaar, bildet den gemeinsamen Schlüssel, nimmt dessen MD5 als AES-128-Schlüssel und schickt Benutzer und Passwort (je 64 Byte, mit Zufall aufgefüllt) AES-ECB-verschlüsselt.
- **Wahl des Typs:** Bietet der Server beide an, nimmt RAK Typ 30, wenn die Session einen Benutzer hat, sonst Typ 2 (meine Wahl). Bietet er nur Typ 2 an, gilt Typ 2 auch mit Benutzer. Das Passwort verlässt den PC dabei nicht, es verschlüsselt nur die Prüfzahl des Servers.
- **Anmelde-Eintrag:** Nutzt die Session einen gespeicherten Anmelde-Eintrag, kommen Benutzer und Passwort aus dem Eintrag, wie bei RDP.
- **Grenze von Typ 30:** Der Schlüsseltausch hat keine Server-Prüfung. Er schützt das Passwort gegen Mitlesen, nicht gegen einen Angreifer, der sich dazwischenschaltet. Das Bild ist gar nicht verschlüsselt. Deshalb bleibt der Hinweis „über SSH-Tunnel“ und gilt für Macs ebenso (meine Wahl: Hinweis, keine Sperre; Typ 2 heute ist schwächer).
- **Neuere Apple-Typen** (33, 35, 36 mit RSA): Nicht-Ziel, solange macOS Typ 30 noch anbietet. Der Builder prüft das an einem echten Mac (der Mac des Auftraggebers steht dafür bereit). Bietet ein aktuelles macOS Typ 30 nicht mehr an, ist das ein Stopp-Punkt für eine Rückfrage, keine stille Erweiterung.

### Teil 3: Hyper-V-Konsole

- **Neue Session-Art** `Protocol::HyperV` („Hyper-V“). `host` ist der Hyper-V-Host, Standardport **2179**.
- **Protokoll auf der Leitung:** gewöhnliches RDP zum Host, eingeleitet durch die Vorab-Nachricht mit der VM-ID (so arbeitet auch FreeRDP mit `/vmconnect`). Ob IronRDP 0.12 die Vorab-Nachricht schicken und danach die Konsole zeigen kann, prüft der Builder als **erster Schritt von Teil 3** gegen einen echten Host. Klappt das nicht ohne eigenen Umbau von IronRDP, ist das ein Stopp-Punkt mit Rückfrage; Teil 1 und 2 sind davon unabhängig.
- **Zertifikat gilt pro Host:** Das Zertifikat auf Port 2179 gehört dem Host, nicht der VM. Die Bestätigung wird wie bei RDP unter `host:port` gespeichert und gilt für alle VMs dieses Hosts.
- **VM-Angabe** (neues Feld in `SessionOptions`, Ansatz A): Name oder ID (GUID). Der Editor zeigt die Zeile `Get-VM | Select-Object Name, Id` zum Kopieren.
  - **Verbindung:** nach dem TCP-Aufbau schickt RAK die Vorab-Nachricht (Preconnection PDU, Version 2) mit der VM-ID, dann TLS und CredSSP wie bei RDP.
  - **Wurde ein Name statt einer GUID eingetragen**, sucht der Builder, ob der Host einen Namen annimmt. Wenn nicht, verlangt der Editor die GUID (Fehlertext nennt die PowerShell-Zeile). Kein Nachschlagen über WinRM (Nicht-Ziel).
- **Anmeldung:** wie bei RDP (Benutzer, Passwort, gespeicherter Anmelde-Eintrag), Konto muss auf dem Host Hyper-V-Administrator sein. Fehlertext bei „Zugriff verweigert“ nennt das.
- **Zertifikat:** Port 2179 hat meist ein selbstsigniertes Zertifikat. Bestätigung per Fingerabdruck wie bei RDP, gespeichert wie die RDP-Zertifikate.
- **Bild:** einfache Konsole (Auflösung der VM, Tastatur, Maus). Strg+Alt+Entf über das Tab-Menü.

### Kerberos (für Hyper-V und RDP)

- **Ein Weg für beide:** RDP und Hyper-V teilen den Anmeldecode. Kerberos kommt deshalb für beide (meine Wahl; sonst gäbe es zwei Verhalten im selben Code).
- **Wann Kerberos:** Der Benutzer hat eine Domäne (`DOMÄNE\name` oder `name@domäne.tld`) und ein Domänencontroller ist erreichbar. Sonst NTLM wie heute.
- **Domänencontroller finden:** DNS-SRV-Abfrage `_kerberos._tcp.<domäne>`; optional fester Wert pro PC in den Einstellungen („Kerberos-Server“), für Macs ohne passendes DNS.
- **Ziel-Name (SPN):** RDP `TERMSRV/<host>`, Hyper-V `Microsoft Virtual Console Service/<host>`. Der Builder prüft beide gegen einen echten Host.
- **Herabstufung:** Scheitert Kerberos, weil kein Domänencontroller erreichbar ist, geht RAK auf NTLM. Lehnt der Domänencontroller die Anmeldung ab (falsches Passwort, gesperrtes Konto), bleibt es bei dieser Fehlermeldung, kein zweiter Versuch mit NTLM (meine Wahl; zwei Versuche würden Kontosperren schneller auslösen).
- **Host als IP-Adresse:** Kerberos geht nur mit Namen. Bei einer IP nimmt RAK direkt NTLM.
- **Erzwungenes NTLM durch einen Angreifer:** Wer den Domänencontroller blockiert, bekommt NTLM statt Kerberos. Das Passwort ist dabei weiter geschützt: CredSSP läuft nur in einer TLS-Verbindung, deren Zertifikat per Fingerabdruck bestätigt ist, und bindet sich an deren Schlüssel. Das ist derselbe Schutz wie heute (meine Wahl: hinnehmbar).
- **Prüfung „RDP nicht geschwächt“:** Die bestehenden RDP-Tests bleiben grün; dazu ein Test, dass bei abgelehntem Zertifikat weder Kerberos- noch NTLM-Daten gesendet werden.
- **Das gepatchte `sspi` 0.23** liegt unter `third_party/patched`. Der Builder prüft zuerst, ob dessen Kerberos-Teil mit der eigenen Netzanbindung (`NetworkClient`) läuft, bevor Hyper-V darauf baut.
- **Wenn Kerberos nicht zum Laufen kommt (Entscheidung des Auftraggebers, 2026-12-02: „A“):** Hyper-V erscheint zuerst nur mit NTLM, Kerberos folgt als eigener Schritt. Bis dahin gehen Hosts nicht, die NTLM per Richtlinie abgeschaltet haben; der Fehlertext sagt das.

### Format

- Neue Formatversion (vermutlich 5), sobald der Tresor eine Session enthält, die etwas nur 1.6 Bekanntes nutzt: Session-Art `serial` oder `hyperv`, eine VM-Angabe oder serielle Leitungswerte. Der Benutzer einer VNC-Session löst keinen Wechsel aus: `Session.username` gibt es schon für alle Session-Arten, 1.5 behält ihn. Grund: RAK verwirft unbekannte Felder beim Speichern, eine 1.5 würde sie also still löschen (Anti-Ziel). Die genaue Regel legt der Builder nach dem Merge von Plan 13 fest, nach dem Muster von `for_data`.
- RAK ≤ 1.5 lehnt das neue Format mit der bestehenden Meldung ab; sein Updater bietet 1.6 an.
- Erster Wechsel zeigt den Hinweis aus Plan 13 („Ältere RAK-Versionen …“).

## Tests (Mindestumfang)

- **Seriell:** Leitungswerte gespeichert und gelesen; Port pro PC in `settings.json`, nicht im Tresor (Test durchsucht die Tresor-Bytes nach dem Portnamen); Port fehlt → Auswahl; Break; Mitschnitt. Ende-zu-Ende über ein virtuelles Port-Paar (macOS: `socat` mit zwei PTYs; Windows: von Hand mit com0com oder echtem Adapter, Abnahme-Liste).
- **Apple:** Typ-30-Schlüsseltausch gegen feste Testwerte (bekannte Primzahl, Generator, Schlüssel → erwartete verschlüsselte Bytes); Auswahl Typ 30 vs. 2; Abnahme gegen einen echten Mac.
- **Hyper-V:** Vorab-Nachricht mit VM-GUID Byte für Byte; Standardport 2179; Zertifikat-Bestätigung; Abnahme gegen einen Hyper-V-Host in Domäne und in Arbeitsgruppe.
- **Kerberos:** SRV-Suche; IP → NTLM; nicht erreichbarer Domänencontroller → NTLM; Ablehnung durch den Domänencontroller → kein NTLM-Versuch; bestehende RDP-Tests bleiben grün.
- **Format:** neue Version bei `serial`/`hyperv`; Leser mit alter Höchstversion lehnt ab.

## Abhängigkeit von Plan 13

Der Bauplan wird erst geschrieben, wenn Plan 13 (Windows) auf `main` ist; er baut auf dessen Format 4 auf. Vorher entsteht kein Code (Absprache mit der Windows-Sitzung).

## Was dem Builder bleibt

- Wahl des Crates für serielle Ports (Bedingungen oben).
- Genaue Formatregel und -nummer nach dem Merge von Plan 13.
- Ob Hyper-V einen VM-Namen statt der GUID annimmt.
- SPN-Schreibweisen gegen echte Hosts bestätigen.
- Aussehen des Port-Auswahldialogs und der Editor-Felder.
- Texte in allen fünf Sprachen.
