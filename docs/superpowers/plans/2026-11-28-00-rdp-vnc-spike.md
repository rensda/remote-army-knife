# Plan 0 – RDP/VNC-Prototyp (Wegwerf) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Klären, ob IronRDP und ein Rust-VNC-Client ihr Bild flüssig genug in einem Tauri-Fenster darstellen und ob IronRDP sich an Standard-Windows-RDP anmelden kann. Bevor Plan 3+ (Protokolle) darauf aufbauen.

**Architecture:** Eigenständige Mini-Tauri-App unter `spikes/rdp-vnc/` (nicht Teil des Produkts, wird nie ausgeliefert) (removed from the repository in December 2026; in the git history up to commit 30f8f39). Der Rust-Kern verbindet sich, dekodiert und schickt geänderte Rechtecke als Binärdaten über `tauri::ipc::Channel` an ein `<canvas>`. Eine FPS-/Latenzanzeige misst das Ergebnis.

**Tech Stack:** Tauri 2, Rust stable, IronRDP (`ironrdp` Crates), `vnc-rs` (oder eigener minimaler RFB-Client), TypeScript ohne Framework.

**Spec:** `docs/superpowers/specs/2026-11-28-remote-manager-design.md` (Abschnitt 13, Schritt 0)

## Global Constraints

- Abhängigkeiten nur unter MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode, MPL-2.0. Kein GPL/AGPL/LGPL.
- Prototyp-Code ist Wegwerf: keine Tests, keine Wiederverwendung im Produkt ohne erneute Prüfung.
- Zugangsdaten für Testserver nur per Umgebungsvariable oder Eingabefeld, nie im Repo.

## Review Focus

Entfällt (Wegwerf-Prototyp). Das Ergebnis ist ein Bericht, kein Produktcode.

## Voraussetzungen (vom Auftraggeber)

- Plan 1, Task 0 (Werkzeuge) ist erledigt.
- **Ein RDP-Ziel:** Windows 11 Home kann selbst kein RDP-Server sein. Benötigt wird ein Windows Pro/Server-Rechner oder eine VM mit aktiviertem Remotedesktop und NLA, möglichst einmal mit lokalem Konto und einmal mit Domänenkonto. Ziele: Windows 10/11 Pro, Windows Server 2019/2022.
- **Ein VNC-Ziel:** z. B. TigerVNC-Server (GPL, nur als Testserver, nicht eingebunden) auf einem Rechner oder Raspberry Pi.

---

### Task 1: RDP-Bild im Tauri-Fenster

**Files:**
- Create: `spikes/rdp-vnc/` (Tauri-2-App, `npm create tauri-app`, Vorlage „vanilla-ts“)
- Create: `spikes/rdp-vnc/src-tauri/src/rdp.rs`
- Create: `spikes/rdp-vnc/src/main.ts`

- [x] **Step 1:** Tauri-App anlegen, IronRDP-Abhängigkeiten in der aktuellsten veröffentlichten Version eintragen (`ironrdp` mit Features für connector, session, graphics, input, pdu; TLS über `ironrdp-tls` mit rustls).
- [x] **Step 2:** Befehl `rdp_connect(host: String, port: u16, user: String, password: String, domain: Option<String>, width: u16, height: u16, frames: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>)` implementieren: Verbindung mit TLS + NLA (CredSSP) aufbauen. Pro Grafik-Update die geänderten Rechtecke als Binärpaket `[x u16][y u16][w u16][h u16][RGBA-Bytes]` über den Channel senden (`InvokeResponseBody::Raw`).
- [x] **Step 3:** In `main.ts` die Pakete per `putImageData` auf ein Canvas zeichnen. Maus- und Tastaturereignisse per `invoke('rdp_input', …)` zurückschicken. FPS-Zähler und gemessene Zeit von Mausklick bis Bildänderung oben einblenden.
- [x] **Step 4:** Gegen das RDP-Ziel testen: Anmeldung lokales Konto, Anmeldung `DOMÄNE\user`, Fenster 1920×1080, normale Büroarbeit (Explorer, Browser scrollen).
  Erwartet: Anmeldung beide Male erfolgreich, ≥ 30 fps beim Scrollen, Eingabe ohne spürbare Verzögerung.
- [x] **Step 5:** Falls < 30 fps: Alternativen messen, und zwar (a) Pakete zu einem Frame pro `requestAnimationFrame` zusammenfassen, (b) eigenes URI-Schema `rdpframe://` statt Channel, (c) Bild als komprimiertes Format (z. B. QOI/PNG schnell) übertragen. Jede Messung notieren.

### Task 2: VNC-Bild im gleichen Fenster

**Files:**
- Create: `spikes/rdp-vnc/src-tauri/src/vnc.rs`

- [x] **Step 1:** Prüfen, ob `vnc-rs` (crates.io) eine erlaubte Lizenz hat und Raw/CopyRect/Tight/ZRLE unterstützt. Falls nicht: minimalen RFB-3.8-Client mit Raw + CopyRect + ZRLE selbst schreiben.
- [x] **Step 2:** `vnc_connect(host, port, password: Option<String>, frames: Channel<InvokeResponseBody>)` mit gleichem Paketformat wie RDP. Input über `vnc_input`.
- [x] **Step 3:** Gegen das VNC-Ziel testen. Erwartet: ≥ 30 fps bei 1080p und flüssige Eingabe.

### Task 3: Bericht

**Files:**
- Create: `docs/superpowers/spikes/2026-11-28-rdp-vnc-result.md`

- [x] **Step 1:** Ergebnis aufschreiben: gemessene FPS/Latenz je Variante, gewählte Übertragungsart, ob NLA mit lokalem und Domänenkonto ging, Lizenz und Eignung der VNC-Bibliothek, bekannte Lücken.
- [x] **Step 2:** **Entscheidung:** Ziele erreicht → Plan 6 (RDP) und Plan 5 (VNC) verwenden die gewählte Übertragungsart. Ziele nicht erreicht → **dem Auftraggeber vorlegen, bevor weitergebaut wird** (Spec Abschnitt 13).
- [x] **Step 3:** Commit des Berichts (der Prototyp-Ordner `spikes/` wird mit committet, aber nie in den Produkt-Build aufgenommen).

```bash
git add spikes/rdp-vnc docs/superpowers/spikes/2026-11-28-rdp-vnc-result.md
git commit -m "spike: RDP/VNC rendering in Tauri – results"
```
