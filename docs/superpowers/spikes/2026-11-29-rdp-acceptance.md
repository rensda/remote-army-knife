# Plan 6 – RDP: Abnahme

Stand: 2026-11-29 · Branch `feat/rdp`

## Automatisch geprüft

| Bereich | Tests |
|---|---|
| Tresor: RDP-Optionen, Zertifikat merken/ersetzen | `rm-vault`, `service::tests::rdp_*`, `hostkeys::tests::cert_*` |
| Benutzername, Größen, Skalierung, NLA-Konfiguration | `rdp::config::tests` |
| Zertifikat-Entscheidung, Bindung an den gezeigten Fingerabdruck | `rdp::cert::tests`, `rdp::connect::tests`, `tests/rdp.rs` (Test-Server mit TLS und erzeugten Zertifikaten) |
| Keine Zugangsdaten vor akzeptiertem Zertifikat / ohne Passwort | `tests/rdp.rs::no_credentials_are_sent_before_a_password_exists`, `declined_cert_is_not_stored_and_fails_cert_rejected` |
| Server ohne NLA, nicht erreichbar | `tests/rdp.rs::server_without_nla_is_nla_required`, `unreachable_port_reports_unreachable` |
| 3 Anmeldeversuche, Passwort speichern | `rdp::connect::tests::wrong_password_*`, `missing_password_*` |
| Bild-Flusskontrolle | `rdp::frames::tests` |
| Eingabe, Strg+Alt+Entf, Tasten loslassen | `rdp::input::tests`, `RdpTab.test.tsx` |
| Zwischenablage (UTF-16, Größe, kein Echo) | `rdp::clipboard::tests` |
| Zugangsdaten pro Tab, Sperren, Tab schließen | `rdp::tauri_ui::tests`, `rdp::creds::tests` |
| Oberfläche: Tab, Dialog, Editor, Statusleiste | Vitest |

Nicht automatisch prüfbar (kein RDP-Testserver mit NLA in Rust verfügbar, siehe Ledger): echte NTLM-Anmeldung, erstes Bild, Auflösungswechsel (Deaktivierung/Reaktivierung), Zwischenablage mit Windows.

## Opt-in-Test gegen echten Server

Die Zugangsdaten setzt der Auftraggeber selbst in seinem Terminal:

```powershell
$env:REAL_RDP_HOST="<IP>"; $env:REAL_RDP_USER="<Benutzer>"; $env:REAL_RDP_PASSWORD="<Passwort>"
cargo test --manifest-path src-tauri/Cargo.toml --test rdp real_host -- --ignored
```

Ergebnis gegen die VM `192.168.1.90` (Windows Server 2022, Desktop Experience, en-US):

- `real_host_tls_without_credentials` (braucht nur die IP): **bestanden**.
  - Der Server bietet NLA an, TLS steht.
  - Das selbstsignierte Zertifikat wird als unbekannt erkannt (Fingerabdruck `SHA256:E1:66:CC:…:5C:28:87`) und erst nach erfolgreichem TLS gemerkt.
  - Danach kommt die Passwortabfrage, ohne dass vorher Zugangsdaten gesendet wurden.
- `real_host_login`, `real_host_first_frame_and_close`: offen. Der Auftraggeber hat sich stattdessen direkt in der App angemeldet (siehe Checkliste).

## Manueller Test (Checkliste)

| # | Prüfpunkt | Ergebnis |
|---|---|---|
| 1 | Erstverbindung zeigt die Zertifikatsfrage; danach keine Frage mehr | **ok** |
| 2 | Eintrag in „Bekannte Hosts“ löschen → wieder Frage | **ok** |
| 3 | Falsches Passwort → erneute Abfrage, nach 3 Versuchen Fehler | **ok** |
| 4 | Tastatur inkl. Umlaute, `<>`, AltGr (`@`, `€`, `\`), Strg+C/V | **ok** nach Korrektur (s. u.) |
| 5 | Strg+Alt+Entf an den Server | **ok** über Knopf und Strg+Alt+Ende (s. u.) |
| 6 | Tab-Größe ändern → Auflösung folgt; F11 Vollbild | F11 **ok**; Auflösung folgt **ok** |
| 7 | Text kopieren in beide Richtungen; abgeschaltet nicht | Text **ok** in beide Richtungen (Diagnose-Log bestätigt) |
| 8 | Tab schließen während der Zertifikatsfrage | **ok** |
| 9 | VM neu starten → „Erneut verbinden“ ohne erneute Passwortabfrage | **ok** |

### Befunde aus dem manuellen Test und Korrekturen

- **Umlaute/AltGr funktionierten nicht.** Die App sendet physische Tasten (Scancodes); der englisch installierte Server hat sie mit seinem US-Layout gedeutet.
  - Erster Versuch: das lokale Tastaturlayout (KLID, z. B. `00000407`) beim Verbinden mitsenden. Der Server hat es für die Sitzung nicht übernommen.
  - Lösung: Druckbare Zeichen gehen als Unicode-Zeichen, unabhängig vom Serverlayout. AltGr-Zeichen ebenso; das von Windows erzeugte „falsche“ Strg wird am Server losgelassen. Tottasten warten auf das zusammengesetzte Zeichen.
  - Tastenkürzel mit Strg/Alt/Win und Sondertasten bleiben Scancodes. Vom Auftraggeber bestätigt.
- **Strg+Alt+Entf wirkte auf den lokalen PC.** Windows behält diese Kombination immer für sich. Wie bei mstsc sendet jetzt **Strg+Alt+Ende** Strg+Alt+Entf an den Server; der Knopf zeigt das als Tooltip. Bestätigt.
- **Zwischenablage zunächst ohne Funktion.** Mit dem neuen Diagnose-Log (`RM_RDP_LOG=<Datei>`, nur Ablauf, nie Inhalt) bestätigt: Text funktioniert in beide Richtungen.
- **Dateien über die Zwischenablage:** nicht Teil von V1 (Spec: „Zwischenablage-Text“; Laufwerksumleitung ausgeschlossen). Mögliche spätere Erweiterung: Datei-Zwischenablage oder ein Dateibereich im RDP-Tab.

## fps-Abnahme (aus Plan 0)

Ziel ≥ 30 fps bei 1080p beim Scrollen in Explorer/Browser, gemessen mit dem Overlay (Strg+Umschalt+F9) im Release-Build.

Ergebnis: **47 fps**, Ziel erfüllt. Gemessen vom Auftraggeber mit dem Release-Build gegen die VM (Desktop Experience, 1080p), Overlay Strg+Umschalt+F9. Übertragung weiter als Roh-RGBA über den Tauri-Channel; Komprimierung oder eigenes URI-Schema sind nicht nötig.
