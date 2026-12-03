# Plan 17: Windows 11 ARM64 nativ, macOS nur Apple Silicon, Updater nach Architektur

**Status:** Entwurf vom 3.12.2026, wartet auf die Freigabe durch den Auftraggeber.

Vom Auftraggeber entschieden:
- 2.12.2026: RAK läuft nativ auf Windows 11 ARM64. macOS wird nur noch für Apple Silicon gebaut, Intel-Macs fallen weg.
- 3.12.2026, Release-Reihenfolge: **ein Release** („B: one release“). Der neue Updater, Windows ARM64 und die DMG nur für arm64 kommen gemeinsam.
- 3.12.2026, Abnahme: **nur in CI** („No, use CI only“). Es gibt kein ARM-Gerät für eine Abnahme von Hand.
- 3.12.2026, Werkzeuge: ARM64-Werkzeuge auf dem Windows-PC des Auftraggebers installieren („Yes, install them“). Erledigt: das Rust-Target `aarch64-pc-windows-msvc`, die VS-Build-Tools-Komponenten „MSVC ARM64“ und „C++ Clang“.
- 3.12.2026, Manifest: **Ansatz A**, eine neue Dateiliste im selben Manifest („A: new list“).
- 3.12.2026: Vier Punkte der Update-Oberfläche aus Plan 12 wandern von Plan 16 hierher („Cut is fine“, über die Plan-16-Sitzung).
- 3.12.2026, nach der Prüfung durch einen Umsetzer: Läuft WiX nicht auf dem ARM-Runner, dürfen die ARM64-MSIs und die ZIP **als Rückfall auf dem x64-Runner quer gebaut** werden („Yes, as fallback“).

Punkte mit **(meine Wahl)** sind Vorschläge dieses Entwurfs. Der Auftraggeber prüft sie beim Lesen.

## Warum

- **Windows auf ARM.** Ein x64-RAK läuft dort nur emuliert: langsamer, mit mehr Akkuverbrauch, und abhängig von der x64-Emulation von Windows. RAK soll dort nativ laufen.
- **Kein Intel-Mac mehr.** Die universelle DMG enthält doppelten Code. Jedes Release muss zusätzlich für eine Plattform bauen und prüfen, die keiner mehr testet. Apple Silicon allein ist einfacher und ehrlicher.
- **Der Updater wählt heute nach Dateiart (MSI, DMG, portabel), nicht nach CPU.** Mit zwei Windows-Architekturen und einer DMG nur für arm64 würde er falsche Dateien anbieten. Ein Updater, der etwas Unlauffähiges installiert, widerspricht dem Leitziel „Security by Design, rocksolid“.

## Ziele

1. **Windows 11 ARM64 nativ:** 5 MSIs (en-US, de-DE, fr-FR, es-ES, it-IT) und eine portable ZIP für `aarch64-pc-windows-msvc`. Gebaut, getestet und attestiert auf GitHubs `windows-11-arm`-Runnern.
2. **macOS nur Apple Silicon:** Release-Build für `aarch64-apple-darwin` statt `universal-apple-darwin`. `x86_64-apple-darwin` fällt aus `rust-toolchain.toml`. README und Release-Notizen sagen klar: Intel-Macs bleiben auf 1.6.1.
3. **Updater nach Architektur:**
   - Der neue Updater wählt die Datei nach der echten CPU des Rechners.
   - Ein x64-RAK auf einem ARM-PC wechselt beim nächsten Update auf ARM64.
   - Ein Mac bekommt nie eine DMG für eine andere Architektur angeboten.
4. **Verträglich mit installierten Versionen:**
   - 1.4 bis 1.6 lesen das neue Manifest weiter.
   - Sie bekommen nur Dateien, die auf ihrem Rechner laufen, oder den Link zur Release-Seite.
   - Sie bekommen nie eine Fehlermeldung wegen des neuen Formats.
5. **Aufgeschobene Punkte aus Plan 12/15/16** in den Dateien, die dieser Plan ohnehin umbaut (Abschnitte 4, 5, 6 und 8).

## Nicht-Ziele

- **Kein Linux, kein Windows on ARM 32-bit, kein ARM64EC.**
- **Keine Codesignatur** (Authenticode, Apple Developer ID). Das bleibt wie bisher.
- **Kein Intel-Mac-Build mehr**, auch nicht als Notfall-Option.
- **Kein Wechsel der Architektur bei gleicher Version über den Updater.** Der Updater bietet weiter nur neuere Versionen an. Wer sofort nativ will, installiert das ARM64-MSI von Hand (Abschnitt 1).
- **Keine Abnahme auf echter ARM-Hardware** in diesem Plan (Entscheidung des Auftraggebers).

## Anti-Ziele

Plan 17 wäre trotz funktionierender Builds ein Fehlschlag, wenn:

- **ein installiertes 1.4–1.6 das neue Manifest ablehnt.** Dann bekäme auch auf Windows niemand mehr ein Update.
- **ein Intel-Mac auf 1.6 eine DMG nur für arm64 automatisch installiert** und damit eine laufende RAK durch eine nicht startbare ersetzt.
- **der Updater auf einem x64-PC ein ARM64-MSI installiert.**
- **ein späteres, harmlos erweitertes Manifest (z. B. eine neue Plattform) 1.7 so blockiert,** wie eine neue Dateiart heute 1.6 blockieren würde.
- **zwei RAK-Installationen nebeneinander entstehen** (x64 und ARM64 gleichzeitig in „Apps“).
- **die Sicherheitsregeln des Updaters gelockert werden:** Signatur, nur neuere Versionen, Host-Liste, Größe und SHA-256.

## Rahmenbedingungen

**Was heute gilt (aus dem Code, Stand `1486134`):**
- `crates/rm-update`: `Manifest { format, product, version, released, notes, assets }`. `AssetKind` ist ein strenges Enum (`windows-msi`, `windows-portable`, `macos-dmg`) ohne Auffangwert:
  - Eine unbekannte Dateiart lässt 1.4–1.6 das ganze Manifest als „ungültig“ verwerfen.
  - Unbekannte Felder ignoriert 1.6. `format` prüft 1.6 nicht.
- `select_asset` in 1.6 nimmt:
  - auf dem Mac die **erste** `macos-dmg`;
  - auf Windows (installiert) das **erste** MSI mit der passenden Sprache, sonst en-US;
  - portabel nichts, also nur den Link.
- **Fehlt die passende Datei, bietet 1.6 nur den Link zur Release-Seite an** (Test `mac_without_dmg_in_the_release_is_link_only`).

**Was die Recherche ergab:**
- **Native Abhängigkeiten für Windows ARM64:**
  - `aws-lc-sys` wird gar nicht gebaut (das `rustls`-Feature von `sspi` ist nicht aktiv).
  - `ring` 0.17 braucht für `aarch64-pc-windows-msvc` **clang**.
  - `libz-sys` baut mit MSVC.
  - `cryptoki-sys` hat keine Windows-ARM64-Bindings und nimmt `generic.rs`. Das ist nur für Smartcards (`sspi`/`winscard`), die RAK nicht nutzt; zur Laufzeit wird PKCS#11 nie geladen.
  - `webview2-com-sys` bringt arm64 mit. IronRDP und die gepatchten `sspi`/`winscard`/`picky` sind reines Rust.
- **Probe-Build:** Am 3.12.2026 baute `cargo build --target aarch64-pc-windows-msvc -p remote-manager` (Debug, clang aus VS im PATH) fehlerfrei in 3 Minuten. Die Exe trägt Maschinentyp `0xAA64`.
- **Tauri-Bundler (2.11):**
  - Er baut ARM64-MSIs (WiX 3.14, `-arch arm64`) unter dem Namen `*_arm64_<lang>.msi`.
  - Der Upgrade-Code ist für alle Architekturen gleich (`<Produkt>.exe.app.x64`).
  - Die Vorlage hat `MajorUpgrade … AllowSameVersionUpgrades="yes"` und installiert nach `ProgramFiles64Folder`.
  - Ein ARM64-MSI ersetzt also ein installiertes x64-RAK, auch bei gleicher Version. Das muss die CI-Abnahme beweisen.
  - Offenes Risiko: Die Vorlage setzt `InstallerVersion="450"`; ob WiX 3.14 das für arm64 anhebt oder ablehnt, zeigt der erste Build.
- **Runner `windows-11-arm`** (Runner-Images-Readme, Stand Oktober 2026):
  - Die Kennung läuft inzwischen auf dem Image mit Visual Studio 2026.
  - Vorhanden: Rust 1.99 mit rustup (zieht 1.100.1 aus `rust-toolchain.toml`), LLVM 22, die VS-Komponenten `VC.Tools.ARM64` und `VC.Llvm.Clang`, Git Bash, PowerShell 7 und gh.
  - WiX ist nicht vorinstalliert; Tauri lädt WiX 3.14 selbst.
  - .NET Framework 3.5 und VBScript sind nicht aufgeführt. Ob WiX 3.14 dort läuft, zeigt der erste Lauf.
- **Andere Sitzungen:** Plan 16 läuft parallel auf `feat/plan16-hardening`. Beide Zweige werden später gemeinsam gemergt, nicht von Claude allein.

**Bestehende Muster, die gelten:**
- Native Bestätigung des Kerns.
- Allow-List der Befehle an drei Stellen: `build.rs`, `capabilities/default.json`, `generate_handler!`.
- Texte in 5 Sprachen, Anrede „Sie“. Nicht-ASCII-Text in `src/locales/*.json` nur über ein Node-Skript ändern, danach `npm run translations`.
- `npm run check` als Tor.
- Regeln für die Workflows: Actions auf SHA gepinnt, nur `actions/*`, `permissions` minimal, kein `pull_request_target`.

## Ansätze für das Manifest

- **A, gewählt: eine neue Liste im selben Manifest.**
  - `update-manifest.json` behält Namen und Signatur.
  - `assets` bleibt eingefroren in der Form von 1.6: nur die x64-MSIs und die x64-ZIP.
  - Das neue Feld `files` listet alle Dateien mit Architektur.
  - `format` wird 2. Der neue Updater liest nur `files`.
  - Vorteile: eine Signatur, zwei Manifest-Dateien wie heute. Ein späteres Abschalten der Altliste (leeres `assets`) lässt alte Kopien sanft auf „Release-Seite öffnen“ zurückfallen.
- **C: ein zweites Manifest** (`update-manifest-2.json` + `.sig`). Jede Datei für sich wäre einfacher. Dafür gäbe es zwei Signaturen, vier Manifest-Dateien im Release und zwei signierte Dokumente, die nie auseinanderlaufen dürfen. `release-finish.ps1` würde komplizierter. Verworfen.
- **B: eine Liste mit `arch` je Eintrag.** Verworfen:
  - 1.6 nimmt den ersten Treffer, das Ergebnis hinge also an der Reihenfolge.
  - Eine DMG nur für arm64 lässt sich darin nicht so aufführen, dass 1.6 sie überspringt.

## Entwurf

### 1. Release-Dateien

| Ordner (lokal / im Entwurf) | Dateien | Anzahl |
|---|---|---|
| `dist-release/<v>/` (Windows x64) | `RAK_<v>_x64_<lang>.msi` ×5, `RAK_<v>_x64_portable.zip`, `SHA256SUMS.txt`, `sbom-rust.cdx.json`, `sbom-npm.cdx.json` | 9 (wie heute) |
| `dist-release/<v>-arm64/` (Windows ARM64, neu) | `RAK_<v>_arm64_<lang>.msi` ×5, `RAK_<v>_arm64_portable.zip`, `SHA256SUMS-arm64.txt`, `sbom-rust-arm64.cdx.json` | 8 |
| `dist-release/<v>-macos/` | `RAK_<v>_arm64.dmg`, `SHA256SUMS-macos.txt`, `sbom-rust-macos.cdx.json` | 3 |
| Signatur | `update-manifest.json`, `update-manifest.json.sig` | 2 |

**Insgesamt 20 Dateien im Entwurf, 22 nach dem Signieren.**

- **x64-Namen bleiben unverändert (meine Wahl).** Die Altliste, die README-Links und die Gewohnheiten der Nutzer bleiben gleich.
- **Neue Dateien heißen `arm64` (meine Wahl).** Apple und Windows nennen die Architektur beide so. Die DMG heißt `RAK_<v>_arm64.dmg`, nicht `_aarch64` (Tauris eigener Name) und nicht mehr `_universal`.
- **Keine npm-SBOM im ARM64-Ordner (meine Wahl).** Die Oberfläche ist für beide Architekturen dieselbe; `sbom-npm.cdx.json` steht einmal im x64-Ordner.

### 2. Manifest Format 2

```json
{
  "format": 2,
  "product": "app.rak.remote-army-knife",
  "version": "1.7.0",
  "released": "2026-12-..",
  "notes": "…aus CHANGELOG.md…",
  "assets": [
    { "name": "RAK_1.7.0_x64_de-DE.msi", "kind": "windows-msi", "lang": "de-DE", "size": 1, "sha256": "…" },
    "… die 5 x64-MSIs und RAK_1.7.0_x64_portable.zip, genau wie in Format 1 …"
  ],
  "files": [
    { "name": "RAK_1.7.0_x64_de-DE.msi",   "kind": "windows-msi",      "arch": "x64",   "lang": "de-DE", "size": 1, "sha256": "…" },
    { "name": "RAK_1.7.0_arm64_de-DE.msi", "kind": "windows-msi",      "arch": "arm64", "lang": "de-DE", "size": 1, "sha256": "…" },
    { "name": "RAK_1.7.0_arm64_portable.zip", "kind": "windows-portable", "arch": "arm64", "size": 1, "sha256": "…" },
    { "name": "RAK_1.7.0_arm64.dmg",       "kind": "macos-dmg",        "arch": "arm64", "size": 1, "sha256": "…" },
    "… insgesamt 13 Einträge: 10 MSIs, 2 ZIPs, 1 DMG …"
  ]
}
```

**Altliste `assets`:**
- Sie enthält immer genau die 6 x64-Windows-Dateien in Format-1-Form: keine DMG, nichts mit arm64.
- `rak-sign` prüft das vor dem Signieren als Invariante.

**Neue Liste `files`:**
- `kind` und `arch` sind im neuen Leser **tolerant**. Unbekannte Werte werden zu `Unknown` (`#[serde(other)]`), solche Einträge überspringt die Auswahl.
- Ein künftiges Manifest mit neuer Plattform (z. B. `linux-appimage`) blockiert 1.7 also nicht.
- `rak-sign` schreibt nur bekannte Werte.

**Format-Regel des neuen Updaters (meine Wahl):**

| `format` | Wirkung |
|---|---|
| < 2 | „ungültig“; kommt nie vor, weil 1.7 nur neuere Releases prüft |
| = 2 | normale Auswahl aus `files` |
| > 2 | Signatur, Produkt und Version gelten weiter. RAK meldet „Update verfügbar“, aber nur mit dem Link zur Release-Seite. |

So bleibt ein späterer Formatwechsel ohne Fehlermeldung bei 1.7-Kopien.

**Strengere Prüfung:**
- `.sig` muss genau 88 Base64-Zeichen sein, wahlweise gefolgt von genau einem `\n`. Kein `.trim()` mehr.
- `files` hat höchstens 64 Einträge (`MAX_ASSETS`).
- Die Gesamtgröße bleibt bei 64 KiB.

**Verträglichkeit als Test:**
- Ein Testmodul enthält den Lese- und Auswahlcode von 1.6.1 (wörtlich kopiert: `Asset`, `AssetKind`, `select_asset`). Es liegt in `tools/rak-sign`, weil dort `build_manifest` verfügbar ist; `rm-update` kann nicht von `rak-sign` abhängen.
- Ein Test baut mit `build_manifest` aus einem Testordner ein Format-2-Manifest und prüft mit dem 1.6.1-Code:
  - es lässt sich lesen;
  - Windows (installiert) bekommt ein x64-MSI;
  - der Mac bekommt nichts, also nur den Link;
  - es kommt nie ein arm64-Name heraus.

### 3. Updater: Auswahl nach Architektur

**Echte CPU des Rechners** (neu, `src-tauri/src/update/arch.rs`):
- **Windows:** `IsWow64Process2(GetCurrentProcess())` liefert die native Maschine:
  - `IMAGE_FILE_MACHINE_ARM64` → `Arm64`;
  - `IMAGE_FILE_MACHINE_AMD64` → `X64`.
  - Ein emuliertes x64-RAK auf ARM sieht so trotzdem „ARM64“. Schlägt der Aufruf fehl, gilt die Architektur des eigenen Builds.
  - Dafür kommt das Feature `Win32_System_Threading` zu `windows-sys` hinzu.
- **macOS:** die Architektur des eigenen Builds. Ab 1.7 gibt es nur noch arm64-Builds, also nie `X64`.

**Auswahl** (`rm_update::select_file(manifest, target, ui_lang)`, `target` = Betriebsart + native Architektur):

| Betriebsart | Gewählt | Rückfall |
|---|---|---|
| Windows installiert | MSI mit `arch` = native Architektur, Sprache wie die Oberfläche, sonst en-US | nur auf ARM64: x64-MSI (läuft emuliert). **Auf x64 nie arm64.** |
| Windows portabel | ZIP mit `arch` = native Architektur | nur auf ARM64: x64-ZIP. Aktion bleibt „Link“. |
| macOS | DMG mit `arch` = native Architektur | keiner, dann nur der Link |
| `format` ≠ 2 | nichts, also Link | – |

**Ergebnis:**
- `Checked` merkt sich die gewählte Datei (`File`) und ihre URL aus dem Release.
- `UpdateCheck` an die Oberfläche bekommt das neue optionale Feld `file: { name, sha256 }`, gefüllt bei Aktion „Link“ mit gewählter Datei, also der portablen ZIP.
- Wie heute gilt: Installiert wird nur, wenn das Release die Datei unter genau diesem Namen hat und die URL auf der Host-Liste steht.

**Natives Install-Fragefenster:**
- Ist die Architektur des MSIs eine andere als die des laufenden Builds (x64 → arm64), kommt ein Satz dazu, deutsch und englisch: „RAK wechselt dabei auf die native ARM64-Version.“
- Sonst bleibt der Text wörtlich wie heute (meine Wahl).

**Was welche installierte Version beim Release 1.7.0 sieht:**

| Installiert | Rechner | Sieht | Bekommt |
|---|---|---|---|
| 1.4–1.6 MSI x64 | x64 | Update | x64-MSI, automatisch |
| 1.4–1.6 MSI x64 | ARM64 | Update | x64-MSI (emuliert); ARM64 erst mit dem Release nach 1.7.0 |
| 1.4–1.6 portabel | beliebig | Update | Link |
| 1.4–1.6 Mac | Apple Silicon | Update, nur Link | DMG einmal von Hand |
| 1.4–1.6 Mac | Intel | Update, nur Link, bei jedem Start-Check | nichts. Die signierten Notizen sagen: bleibt auf 1.6.1. |
| ab 1.7 MSI x64 | ARM64 | nächstes Release | ARM64-MSI, automatisch, mit Hinweissatz |
| ab 1.7 MSI arm64 / Mac | – | nächstes Release | passende Datei |
| ab 1.7 portabel | ARM64 | nächstes Release | Link und SHA-256 der ARM64-ZIP |

Wer auf einem ARM-PC sofort nativ will, installiert `RAK_1.7.0_arm64_<lang>.msi` von Hand. Gleicher Upgrade-Code und `AllowSameVersionUpgrades` ersetzen die x64-Installation.

### 4. Updater: aufgeschobene Korrekturen

- **Zeit der letzten Prüfung:**
  - Die Startprüfung schreibt die Zeit der letzten Prüfung nur noch, wenn GitHub geantwortet hat (Status nicht `Error`).
  - Ein Start ohne Netz verschiebt die nächste Prüfung also nicht um 12 Stunden.
  - Geändert wird nur die Aufrufstelle in `update/mod.rs`; `service.rs` bleibt unverändert.
- **Installationsdatei in TEMP:**
  - Beim Start löscht RAK alte Download-Ordner, im Hintergrund und vor der Startprüfung, auch wenn die Startprüfung abgeschaltet ist.
  - Gelöscht werden nur Ordner `%TEMP%\rak-update-<16 Hex>` bzw. `$TMPDIR/rak-update-…`.
  - Der Name muss genau passen. Es muss ein echter Ordner sein, kein Link und keine Junction (`symlink_metadata`). Er muss älter als 1 Stunde sein (meine Wahl).
  - Fehler werden ignoriert; ein noch geöffnetes MSI bleibt dann bis zum nächsten Start liegen.
- **Formatprüfung und `.sig`-Strenge:** siehe Abschnitt 2.

### 5. Oberfläche

**Aus Plan 12, über Plan 16 hierher verschoben:**
1. **Hinweis in der Statusleiste:**
   - Er spiegelt, was der Kern sich merkt. Jedes Prüfergebnis ersetzt ihn: bei „verfügbar“ wird er gezeigt oder aktualisiert, bei jedem anderen Status verschwindet er.
   - Dazu meldet die Startprüfung ihr Ergebnis immer (`update-available` mit beliebigem Status). Der Store setzt `available = null`, wenn der Status nicht `available` ist.
   - „Später“ im Dialog blendet den Hinweis bis zur nächsten erfolgreichen Prüfung aus (meine Wahl).
2. **Dialog aus dem Hinweis:**
   - Der Dialog, den der Hinweis öffnet, bekommt „Erneut prüfen“.
   - Meldet die Installation `update.not_checked` (der Kern hat das Ergebnis inzwischen verworfen), prüft der Dialog von selbst neu, statt einen Fehler zu zeigen.
3. **Fortschritt:**
   - Bis zum ersten Fortschrittsereignis (das kommt erst nach 256 KiB) und solange `total` 0 ist, zeigt der Dialog einen unbestimmten Balken (`<progress>` ohne `value`) und „Wird heruntergeladen …“.
   - Danach zeigt er Prozent und „12,3 von 45,6 MB“.
4. **Kennzeichen „TEST-BUILD“ im Info-Dialog:**
   - Es kommt vom neuen Befehl `build_info` → `{ testBuild: bool }` (`cfg!(feature = "update-test")`), nicht mehr aus dem Fenstertitel.
   - Der Befehl wird in `build.rs`, `capabilities/default.json` und `generate_handler!` eingetragen.

**Neu:**

5. **Portabel:** Der Dialog zeigt bei „Link“ Name und SHA-256 der passenden ZIP aus dem signierten Manifest, mit dem Hinweis, nach dem Download `Get-FileHash` zu vergleichen. Das ist der aufgeschobene Punkt „portable ZIP nicht geprüft“.

Neue Texte in 5 Sprachen über das Node-Skript.

### 6. `tools/rak-sign`

- **`build_manifest`:**
  - Es liest drei Ordner (Tabelle in Abschnitt 1) mit ihren SUMS-Dateien und prüft jede Datei gegen ihre Zeile.
  - Es verlangt je Windows-Architektur alle 5 Sprachen und die ZIP, dazu die DMG (außer bei `--windows-only`).
  - Ein unbekannter `.msi`/`.zip`/`.dmg`-Name, auch `_universal.dmg`, ist ein Fehler.
- **Schreiben:**
  - `assets` (Altliste, nur x64) und `files` (alle 13 Einträge), `format: 2`.
  - Selbstprüfung wie heute: eigener Schlüssel und eingebettete Schlüssel. Dazu die Invariante „`assets` enthält nur x64-Windows-Dateien“.
- **Frage zur DMG-Prüfsumme:**
  - Neuer Text: „Stimmt dieser Wert mit der Zeile ‚DMG SHA-256‘ im Log des Jobs build-macos des Release-Laufs überein? (ja/nein)“.
  - `release-macos.sh` gibt diese Zeile mit dem neuen Namen aus.
- **Atomar schreiben:**
  - Manifest und `.sig` gehen zuerst in neue `*.tmp`-Dateien im selben Ordner (`create_new`, `sync_all`) und werden dann umbenannt.
  - Scheitert das zweite Umbenennen, wird das Manifest wieder entfernt.
- **Schlüsseldatei:**
  - Unix: mit Rechten 0600 angelegt, der Ordner mit 0700.
  - Windows: beim Anlegen mit einer geschützten ACL, die nur dem angemeldeten Benutzer Vollzugriff gibt (keine Vererbung). Kein Zeitfenster mit Standardrechten.
- **Zeroize:**
  - Keine ungeschützte Kopie von Passwort, abgeleitetem Schlüssel oder Seed.
  - Die Kopie `(*key).into()` für die Chiffre entfällt bzw. wird gelöscht.
  - Ob `SigningKey` beim Drop löscht, prüft der Umsetzer und sichert es ab.
- **Lesefehler am Terminal:** `Prompt::password` gibt ein `Result` zurück. Ein Lesefehler bricht ab, statt als leeres Passwort weiterzulaufen.

### 7. Build und CI

- **`rust-toolchain.toml`:** `targets = ["aarch64-apple-darwin"]`; `x86_64-apple-darwin` entfällt. `aarch64-pc-windows-msvc` kommt nicht hinein (meine Wahl): Auf dem ARM-Runner ist es die Host-Architektur, lokal ist es installiert.
- **`scripts/release.ps1 -Arch x64|arm64`:**
  - Ohne Angabe gilt x64, damit der heutige Aufruf gleich bleibt.
  - Es baut immer mit ausdrücklichem `--target` und schreibt in den Ordner aus Abschnitt 1, mit den Namen von dort.
  - Für arm64 sucht es clang. Fehlt clang im PATH, nimmt es VS-LLVM über `vswhere` und hängt es nur für diesen Lauf an den PATH; fehlt es ganz, bricht es mit klarer Meldung ab.
  - Es erzeugt die SBOM für die gebaute Architektur.
  - So lässt sich ARM64 auf dem x64-PC des Auftraggebers auch quer bauen: Notfallweg und lokale Probe.
- **`scripts/verify-release.ps1 -Arch`:** passende Namen und SUMS-Datei. Zusätzlich prüft es den Maschinentyp im PE-Kopf von `RAK.exe` in der ZIP: `0x8664` bzw. `0xAA64`.
- **`scripts/release-macos.sh`:** `--target aarch64-apple-darwin`, Ausgabe `RAK_<v>_arm64.dmg`, Zeile „DMG SHA-256“ mit dem neuen Namen.
- **`scripts/verify-release-macos.sh`:** `RAK_*_arm64.dmg`. `lipo -archs` muss genau `arm64` ergeben.
- **`release.yml`:**
  - Der Guard gibt drei Dateilisten aus.
  - Neue Jobs `build-windows-arm64` (`runs-on: windows-11-arm`) und `attest-windows-arm64`, dazu die Abnahme (Abschnitt 9).
  - Der Entwurfs-Job prüft 20 Dateien aus drei Artefakten.
  - Der Probelauf über `workflow_dispatch` baut alle drei Plattformen und führt die Abnahme aus.
- **`ci.yml`:**
  - Neuer Job `check-windows-arm64` auf `windows-11-arm` mit `npm ci`, den Werkzeugen und `npm run check`.
  - Neuer Job `msi-windows-arm64` auf `windows-11-arm`: baut die ARM64-MSIs und führt die Abnahme aus (Abschnitt 9).
  - Der Cache-Schlüssel bekommt `runner.arch`, damit sich x64- und ARM64-Caches nicht mischen.
- **`scripts/check-workflows.mjs`:** Falls nötig erlaubt es `windows-11-arm`. Seine Tests werden ergänzt.

### 8. `scripts/release-finish.ps1`

- **Dateien:** Die Mengen und Ordner werden auf 20 Dateien in drei Ordnern umgestellt: Herunterladen, Attestationen und Prüfsummen gegen drei SUMS-Dateien. Die Anzeige der DMG-Prüfsumme nutzt `RAK_<v>_arm64.dmg`.
- **Halbes Manifest im Entwurf:**
  - Hat der Entwurf die 20 Dateien und dazu eine oder beide Manifest-Dateien, in beliebigem Upload-Zustand, fragt das Skript und löscht sie.
  - Für die Manifest-Dateien darf deshalb ein unvollständiger Upload kein sofortiger Abbruch sein.
  - Scheitert `gh release upload`, nennt die Meldung den Weg: „Skript erneut starten; es bietet an, das halbe Manifest zu löschen. Nie von Hand veröffentlichen.“
- **Tests:** `scripts/test-release-finish.ps1` bekommt Fälle für 20 Dateien, für ein halbes Manifest und für eine `_universal.dmg`, die ein Fehler ist.

### 9. Abnahme ohne ARM-Gerät (CI)

Die Schritte stehen in einem Skript `scripts/accept-windows-msi.ps1`. Zwei Workflows nutzen es:

- **`ci.yml`, Job `msi-windows-arm64`** (`windows-11-arm`, parallel zur Prüfung, meine Wahl):
  - Er baut die ARM64-MSIs, aber ohne `npm run check`; das erledigt der Prüf-Job.
  - Er führt die Schritte 1–3, 5 und 6 aus.
  - Er läuft bei jedem PR und jedem Push auf main. Weil `release.yml` einen grünen `ci.yml`-Lauf für den Tag-Commit verlangt, ist die Abnahme damit auch Bedingung für jedes Release.
  - Dafür muss die Sperre in `release.yml` nicht gelockert werden: Probelauf nur auf main, „Commit liegt auf main“, „ci.yml grün“. Die drei Risiken aus „Reihenfolge“ zeigen sich schon beim ersten CI-Lauf des Zweigs.
- **`release.yml`, Job `accept-windows-arm64`:**
  - Er läuft im Probelauf und im echten Lauf, und der Entwurf hängt von ihm ab.
  - Er prüft die echten Release-Dateien mit allen Schritten, auch Schritt 4, für den es das x64-MSI derselben Version braucht.

Die Schritte:

1. **Alte Version installieren:** Er lädt `RAK_1.6.1_x64_en-US.msi` aus dem öffentlichen Release v1.6.1, prüft die im Workflow fest eingetragene SHA-256 (aus `SHA256SUMS.txt` von 1.6.1) und installiert still (`msiexec /i … /qn /l*v`).
2. **Auf ARM64 wechseln:** Er installiert das neue ARM64-MSI (en-US) still darüber.
3. **Ergebnis prüfen:**
   - Zum Upgrade-Code ist genau **ein** Produkt registriert (`WindowsInstaller.Installer`-COM, `RelatedProducts`), mit der neuen Version.
   - Das installierte `RAK.exe` hat den Maschinentyp `0xAA64`.
4. **Gleiche Version:** Er installiert das neue x64-MSI und danach das neue ARM64-MSI derselben Version. Auch dann ist genau ein Produkt registriert (Wechsel von Hand bei gleicher Version).
5. **Starttest:** `RAK.exe` startet und läuft nach 20 Sekunden noch, ohne Absturz; danach wird es beendet.
6. **Deinstallation:** Danach ist kein Produkt mehr registriert.

Die Protokolle hängen als Artefakt am Lauf.

**Was CI nicht abdeckt** (steht im PR und im README): eine echte RDP-, SSH-, serielle oder Hyper-V-Sitzung auf ARM64 und die Bedienung der Oberfläche dort. Die Komponententests aus `npm run check` laufen aber nativ auf ARM64.

Die **Mac-Abnahme** (DMG auf dem MacBook Air des Auftraggebers öffnen, Start, Architektur) erledigt die Sitzung „RAK - MacOS“ über den Auftraggeber. Davor bricht `verify-release-macos.sh` schon im Lauf ab, wenn die App nicht reines arm64 ist.

### 10. README, Release-Notizen, CHANGELOG

- **README:**
  - Systemanforderungen: Windows 10/11 x64, Windows 11 ARM64, macOS 11 oder neuer auf Apple Silicon. Intel-Macs: Link auf das Release 1.6.1.
  - Die Dateitabelle bekommt die ARM64-Dateien.
  - „Download prüfen“ mit ARM64-Beispiel.
  - Abschnitt „Updates“: Wechsel x64 → ARM64; 1.6-Macs laden einmal von Hand.
  - „Building“: ARM64-Voraussetzungen (VS ARM64, Clang, Rust-Target).
  - Abschnitt für Maintainer: 20 Dateien, drei Ordner.
- **`scripts/release-notes-header.md`:**
  - Drei Tabellen: Windows x64, Windows ARM64, macOS (Apple Silicon).
  - Ein fester Satz: „Intel-Macs: 1.6.1 ist die letzte Version.“
  - Kein Wort mehr von „universal“.
- **CHANGELOG** (im Versions-Commit, nicht in diesem Zweig):
  - Der Abschnitt der Version muss sagen: Intel-Macs bleiben auf 1.6.1, und 1.6-Macs laden die DMG einmal von Hand.
  - Diese Notizen stehen im signierten Manifest. Genau dort lesen 1.6-Macs sie im Update-Dialog.

## Abgrenzung zu Plan 16

**Plan 17 ändert nur:**
- `src-tauri/src/update/`, `crates/rm-update`, `tools/rak-sign`;
- `release.yml` und die Runner-Matrix in `ci.yml`, `scripts/release*` und `scripts/verify-release*`, `rust-toolchain.toml`;
- im README die Abschnitte zu Installation, Prüfung, Updates und Build;
- den Update-Dialog, `stores/update.ts` und den Update-Hinweis in `StatusBar.tsx`.

**Kleine, nötige Berührungen fremder Dateien (im PR genannt):**
- `src-tauri/Cargo.toml`: das Feature `Win32_System_Threading`;
- `src-tauri/tauri.conf.json`: der festgeschriebene `upgradeCode`;
- `lib.rs`: Eintrag `build_info` in `generate_handler!`;
- `build.rs` und `capabilities/default.json`: je ein Eintrag;
- `commands.rs`: nur der Abschnitt „Updates“;
- `SimpleDialogs.tsx`: nur der Info-Dialog;
- `src/locales/*.json`: neue Schlüssel.

Plan 16 ergänzt `tauri-plugin-single-instance`. Beim gemeinsamen Merge gibt es daher kleine Überschneidungen in `Cargo.toml`, `Cargo.lock` und `lib.rs`.

## Risiken und Reihenfolge der Umsetzung (meine Wahl)

1. **Zuerst die Build-Probe, in zwei Stufen:**
   - **Lokal, ohne Push:** `release.ps1 -Arch arm64` quer bauen. Das klärt, ob WiX 3.14 die arm64-MSIs mit Tauris Vorlage (`InstallerVersion="450"`) baut.
   - **Danach in CI:** Der erste Push des Zweigs (nur nach OK des Auftraggebers) und ein CI-Lauf darauf (PR oder `workflow_dispatch` von `ci.yml` mit `--ref`) klären, ob WiX auf `windows-11-arm` läuft und ob ein ARM64-MSI ein x64-RAK sauber ersetzt.
   - **Rückfall (i), lehnt WiX `InstallerVersion="450"` für arm64 ab (meine Wahl):**
     - `release.ps1 -Arch arm64` übergibt nur für arm64 per `--config` eine eigene WiX-Vorlage.
     - Sie ist eine Kopie von Tauris `main.wxs` (tauri-bundler 2.11), in der nur `InstallerVersion` auf 500 steht.
     - x64 bleibt bei Tauris Vorlage.
     - Ein Test vergleicht die Kopie mit der Vorlage des installierten Bundlers bis auf diese Zeile, damit ein Tauri-Update Abweichungen sofort zeigt.
   - **Rückfall (ii), WiX läuft nicht auf dem ARM-Runner** (vom Auftraggeber erlaubt):
     - `build-windows-arm64` läuft dann auf `windows-latest` und baut quer mit `release.ps1 -Arch arm64`.
     - `npm run check` (Job `check-windows-arm64`) und die Abnahme (Abschnitt 9) laufen weiter nativ auf `windows-11-arm`.
     - Die Attestation nennt weiter `release.yml` und den Tag-Commit auf einem GitHub-Runner.
     - README und PR sagen, wo gebaut wird.
   - **Scheitert das MSI für arm64 grundsätzlich**, kommt der Entwurf mit einer Alternative zurück zum Auftraggeber. Nichts wird stillschweigend weggelassen.
2. **Upgrade-Code festschreiben (meine Wahl):**
   - `bundle.windows.wix.upgradeCode` in `tauri.conf.json` bekommt den heute abgeleiteten Wert (`cargo tauri inspect wix-upgrade-code`). Das ändert nichts am heutigen Verhalten.
   - Leitet eine spätere Tauri-Version den Code je Architektur ab, entstünden sonst unbemerkt zwei Installationen nebeneinander.
   - Damit gehört `tauri.conf.json` zu den kleinen Berührungen; Plan 16 ändert dort nichts.
3. **`rm-update`** (Format 2, Auswahl, Verträglichkeitstest gegen den Code von 1.6.1).
4. **`rak-sign`.**
5. **Updater im Kern, dann die Oberfläche.**
6. **Skripte und Workflows, README.**
7. **`npm run check` lokal; Push, PR und CI nach OK.**

## Dem Umsetzer überlassen

- Die genauen Rust-Typen und -Namen (`File`, `Arch`, `Target`, `select_file`), solange das Verhalten oben gilt.
- Wie clang gefunden wird (vswhere-Aufruf, Pfad).
- Die Zeitlimits der ARM-Jobs.
- Wie die ACL unter Windows gebaut wird (SDDL oder API).
- Die Form der Texte in der Oberfläche, solange sie in allen 5 Sprachen stehen.
- Die Aufteilung in Commits.
