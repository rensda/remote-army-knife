# Plan 0 – RDP/VNC-Prototyp: Ergebnis

Stand: 2026-11-29 · Prototyp: `spikes/rdp-vnc/` (Wegwerf, nie Teil des Produkt-Builds) (removed from the repository in December 2026; in the git history up to commit 30f8f39)

## Aufbau

- Mini-Tauri-App (Tauri 2, statische Seite ohne Framework).
- **RDP:** IronRDP, einzelne Crates:
  - `ironrdp-connector` 0.12, `ironrdp-session` 0.13, `ironrdp-graphics` 0.11, `ironrdp-input` 0.9, `ironrdp-pdu` 0.11, `ironrdp-tokio` 0.12
  - `ironrdp-tls` 0.3 mit `rustls-ring`
  - Alle MIT OR Apache-2.0.
  - Das Meta-Crate `ironrdp` 0.17 ist **nicht** verwendbar: Es hängt an einem älteren `ironrdp-connector` 0.10 und an einer anderen `picky`-Version.
- **VNC:** eigener minimaler RFB-3.8-Client (Sicherheit „None“, Raw + CopyRect).
- **Übertragung zur Oberfläche:** pro geänderte Fläche ein Binärpaket über `tauri::ipc::Channel` (`InvokeResponseBody::Raw`). Format: `[x][y][w][h]` (u16 LE) + RGBA. Gezeichnet wird mit `putImageData` auf ein `<canvas>`, wahlweise sofort oder gesammelt einmal pro `requestAnimationFrame`.

## Testziel

- VM `RDP-Test-WS2022` auf dem Unraid-Server des Auftraggebers.
- Windows Server 2022 Evaluation, **Server Core**, 4 vCPU, 8 GB RAM.
- RDP mit **NLA erzwungen** („more secure clients only“).

## Ergebnisse

| Prüfpunkt | Ergebnis |
|---|---|
| Anmeldung TLS + NLA (CredSSP/NTLM), lokales Konto | **erfolgreich** |
| Anmeldung `DOMÄNE\user` | **nicht geprüft**, kein Domänencontroller vorhanden |
| Bild im Tauri-Fenster, 1920×1080 | korrekt dargestellt |
| Durchsatz Kern → Oberfläche (Verbindungsaufbau, volle Bildfläche) | 31 Updates/s bei 44 MB/s über den Channel, ohne sichtbare Verzögerung |
| Flüssigkeit / Eingabelatenz | Vom Auftraggeber im Test als **„sehr gut“** beurteilt; quantitative fps-Messung beim Scrollen bewusst übersprungen |
| VNC | Client gebaut, **nicht live geprüft**. Ziel vorhanden: Unraid-VM-Konsole `192.168.1.17:5900` |

Einschränkung: Server Core zeigt nur ein Textfenster. Die geforderte Messung (≥ 30 fps beim Scrollen in Explorer/Browser) braucht ein Ziel mit Desktop.

## Entscheidung

- **IronRDP bleibt** die RDP-Basis (Spec 4/5), mit den einzelnen Crates in den oben genannten Versionen.
- **Übertragungsart: Tauri-Channel mit Roh-RGBA-Rechtecken.**
  - Das ist einfach und hat in der Praxis gereicht.
  - Eigenes URI-Schema oder Shared Memory sind vorerst nicht nötig.
  - Gesammeltes Zeichnen pro Bildschirm-Frame bleibt die Voreinstellung.
- **Abnahmekriterium wandert in Plan 6:** Plan 6 misst ≥ 30 fps bei 1080p gegen ein Ziel mit Desktop (zweite VM mit „Desktop Experience“). Liegt das Ergebnis darunter, werden zuerst gemessen:
  - (a) Komprimierung (QOI/PNG),
  - (b) ein eigenes URI-Schema.

  Erst wenn auch das nicht reicht, kommt der Auftraggeber zurück.
- **VNC (Plan 5):**
  - Der eigene RFB-Client ist realistisch, das Protokoll ist überschaubar.
  - Für den Produktivbetrieb kommen dazu: ZRLE (zlib über `flate2`), VNC-Authentifizierung (DES; Crate-Lizenz prüfen) und der SSH-Tunnel.
  - Der Live-Test gegen die Unraid-Konsole steht am Anfang von Plan 5.

## Bekannte Lücken für Plan 6 (RDP)

- **Zertifikat:** Der Prototyp prüft das Serverzertifikat **nicht** (`ironrdp_tls::upgrade`). Das Produkt muss Spec 7 umsetzen: System-CA plus Hostname, sonst Fingerabdruck merken und bei Änderung warnen. In Frage kommen `upgrade_with_certificate_validation_callback` oder ein eigener rustls-Verifier.
- **Codecs:** Nur Bitmap-Updates, kein RemoteFX/EGFX (`support_dyn_vc_gfx_protocol: false`). Das reicht für LAN; WAN-Leistung später prüfen.
- **Dynamische Auflösung** (`ironrdp-displaycontrol`), **Zwischenablage** (CLIPRDR) und **Strg+Alt+Entf**: alles noch offen.
- **Kerberos:** nicht vorgesehen (Spec: NTLM reicht in V1). Der `NetworkClient` lehnt deshalb ab.
- **Tastatur:** Scancodes über `KeyboardEvent.code` funktionieren; das Tastaturlayout bestimmt der Server. Für Zeichen ohne Scancode gibt es Unicode-Events als Rückfall.
