# Plan 15: Lieferkette – Releases bei GitHub bauen, frühe Warnungen

> **Nachtrag 23.12.2026:** Für den Normalfall ersetzt durch [Release ohne PC](2026-12-23-release-without-pc-design.md): Signiert wird in GitHub Actions nach Freigabe durch den Auftraggeber. Das betrifft die Abschnitte 4 und 5, das Ziel „Der Signierschlüssel bleibt beim Auftraggeber“, das Nicht-Ziel „Signieren in CI“, die beiden Anti-Ziele zum Schlüssel in GitHub und zur lokalen Signatur, die Verwerfung von Ansatz B und in der Tag-Schutzregel das Verbot, `v*`-Tags anzulegen. Ändern und Löschen der Tags bleibt gesperrt, und ohne OK des Auftraggebers wird weiterhin nichts veröffentlicht.

**Status:** vom Auftraggeber freigegeben am 2.12.2026 („approved“). Ansatz A und die Tag-Schutzregel vom Auftraggeber gewählt (2.12.2026). Plan 16 (aufgeschobene Härtungen) folgt nach dem Merge von Plan 14.

## Warum

Der Auftraggeber will zweierlei (2.12.2026, „beides, Vertrauen in Downloads und frühe Warnungen“):

1. **Vertrauen in Downloads.** Wer eine RAK-Datei herunterlädt, soll prüfen können, dass sie aus genau diesem öffentlichen Repository und genau diesem Commit gebaut wurde. Heute baut der Auftraggeber die Releases auf seinem Windows-PC und seinem MacBook. Das Vertrauen ruht dabei allein auf seiner Ed25519-Signatur des Update-Manifests und auf Prüfsummen.
2. **Frühe Warnungen.** Schwachstellen in Abhängigkeiten (Rust-Crates, npm-Pakete, GitHub Actions) sollen auffallen, ohne dass jemand von Hand `npm run check` startet.

RAK soll „Security by Design, rocksolid“ sein, für ein Team von 5 mit einem gemeinsamen Tresor. Das Repository ist öffentlich (`rensda/remote-army-knife`). Workflows und `SECURITY.md` gibt es bisher keine; in `.github/` liegt nur `FUNDING.yml`.

## Ziele

- Releases für Windows (5 MSIs, Portable-ZIP, SBOMs, `SHA256SUMS.txt`) und macOS (Universal-DMG, SBOM, `SHA256SUMS-macos.txt`) werden in GitHub Actions gebaut. Jede Datei bekommt eine **Build-Provenance-Attestation** (`actions/attest-build-provenance`), die man mit `gh attestation verify <datei> --repo rensda/remote-army-knife` prüfen kann.
- Der **Signierschlüssel bleibt beim Auftraggeber.** Signiert wird weiter lokal mit `rak-sign`; der Schlüssel kommt nie zu GitHub.
- `npm run check` läuft bei jedem Push auf `main` und bei jedem Pull Request auf Windows und macOS.
- Ein wöchentlicher Audit-Lauf (`cargo audit`, `cargo deny`, `npm audit`) meldet neue Funde, auch ohne Codeänderung.
- Dependabot schlägt Updates für Cargo, npm und GitHub Actions vor.
- Eine `SECURITY.md` beschreibt, wie man Schwachstellen privat meldet.
- Das README erklärt, wie man einen Download prüft (Attestation, Prüfsumme).

## Nicht-Ziele

- Code-Signing mit Zertifikat (SignPath/Certum ist zurückgestellt) und Apple-Notarisierung.
- Linux-Builds.
- Bitgenau reproduzierbare Builds.
- Das Signieren in CI (Ansatz B, verworfen).

## Anti-Ziele (wäre ein Fehlschlag, selbst wenn es technisch läuft)

- Der Release-Schlüssel oder sein Passwort landen in GitHub (Secret, Log, Artefakt).
- Ein Release wird **ohne** die lokale Signatur und **ohne** ausdrückliches OK des Auftraggebers öffentlich. Die CI erzeugt nur einen **Entwurf**.
- Ein Workflow hat mehr Rechte als nötig, oder eine fremde Action läuft ungepinnt. Das wäre selbst ein Lieferketten-Risiko.
- Ein Test-Build (`update-test`) wird zum Release. Die vorhandenen Sperren in `release.ps1` und `release-macos.sh` bleiben wirksam.
- Ein Release wird veröffentlicht, dessen Dateien nicht zu ihren Attestations passen.

## Ansätze

- **A (gewählt):** Build und Attestation in GitHub Actions, Signatur lokal. Der Schlüssel bleibt beim Auftraggeber, jeder kann die Herkunft prüfen, und das MacBook ist für Releases nicht mehr nötig. Der Aufbau ist aufwändiger.
- **B (verworfen):** Signieren auch in Actions, mit dem Schlüssel als Secret. Wer das GitHub-Konto oder eine bösartige Build-Abhängigkeit kontrolliert, könnte Updates signieren, die jede RAK-Installation annimmt.
- **C (verworfen):** Lokal bauen, Actions nur für Warnungen. Das bringt keine Attestations und damit keine prüfbare Herkunft.

## Entwurf

### 1. `ci.yml`: Prüfung bei Push und Pull Request

- Auslöser: `push` auf `main`, `pull_request` auf `main`, manuell (`workflow_dispatch`).
- Zwei Jobs, `windows-latest` und `macos-latest`. Beide führen `npm ci` und `npm run check` aus.
- Rechte: `contents: read`, sonst nichts.
- Werkzeuge (`cargo-audit`, `cargo-deny`) werden mit `cargo install --locked` in fest gepinnten Versionen installiert. Bei macOS kommt das Rust-Target `x86_64-apple-darwin` dazu, falls `check` es braucht.
- Ein Cache für `~/.cargo` und `target` mit `actions/cache` ist erlaubt. Release-Builds (Abschnitt 4) nutzen **keinen** Cache, damit nichts aus einem PR-Lauf in ein Release gelangt.

### 2. `audit.yml`: wöchentliche Prüfung der Abhängigkeiten

- Auslöser: Zeitplan einmal pro Woche (montags früh UTC) und manuell.
- Ein Job auf `ubuntu-latest`: `cargo audit --deny warnings`, `cargo deny check`, `npm audit --omit=dev --audit-level=moderate`. Das sind dieselben Schwellen wie in `npm run check`.
- Gibt es einen Fund, öffnet oder aktualisiert der Job **ein** Issue mit dem Label `security-audit` und dem Ausgabeauszug, per `gh` mit dem `GITHUB_TOKEN`. Rechte nur `contents: read` und `issues: write`. Ist alles wieder grün, bleibt das Issue offen, bis ein Mensch es schließt.

### 3. Dependabot

- `.github/dependabot.yml` für `cargo` (Workspace-Wurzel), `npm` (Wurzel) und `github-actions`, wöchentlich.
- Kleinere Updates (minor und patch) werden pro Ökosystem zu einem Pull Request gebündelt; Major-Updates kommen einzeln.
- Die vendorten Crates unter `third_party/patched/` werden nicht automatisch aktualisiert, weil sie gepatcht sind.
- Dependabot-PRs durchlaufen `ci.yml`. Gemergt wird nur von Hand.

### 4. `release.yml`: Release-Build mit Attestation

- Auslöser: Push eines Tags `v*`. Den Tag setzt der Auftraggeber bzw. Claude erst nach dessen OK.
- **Prüfung vorab:** Die Tag-Version muss der Version in `src-tauri/tauri.conf.json` und `Cargo.toml` entsprechen, sonst bricht der Lauf ab.
- **Job Windows** (`windows-latest`): `scripts/release.ps1`, das intern selbst `npm run check` aufruft. Das Ergebnis ist `dist-release/<v>/` ohne Manifest.
- **Job macOS** (`macos-latest`): `scripts/release-macos.sh`, Ergebnis `dist-release/<v>-macos/`.
- Für jede erzeugte Datei läuft `actions/attest-build-provenance`. Rechte dafür: `id-token: write`, `attestations: write`, `contents: read`.
- **Job Entwurf** (nach beiden): Er lädt die Artefakte und legt einen **Entwurfs-Release** (draft) zum Tag an, mit allen 12 Dateien. Die Release-Notizen kommen aus dem passenden Abschnitt von `CHANGELOG.md`, nach dem Muster der bisherigen Releases. Nur dieser Job hat `contents: write`.
- Die Prüfsummen jeder Datei erscheinen in der Zusammenfassung des Laufs.

### 5. Lokaler Abschluss: `scripts/release-finish.ps1` (Windows)

Der Auftraggeber startet es nach dem CI-Lauf: `npm.cmd run release:finish -- <v>`.

1. Es lädt den Entwurf mit `gh release download` nach `dist-release/<v>/` und `dist-release/<v>-macos/`.
2. Es prüft **jede** Datei mit `gh attestation verify --repo rensda/remote-army-knife`. Signer-Workflow muss `release.yml` sein, die Quelle der Tag-Commit. Schlägt eine Prüfung fehl, bricht es ab und signiert nichts.
3. Es ruft `rak-sign sign <v>` auf. Das Passwort tippt nur der Auftraggeber im Terminal. `rak-sign` zeigt wie bisher die DMG-Prüfsumme und verlangt „ja“. Verglichen wird jetzt mit der Prüfsumme aus der Attestation bzw. der Lauf-Zusammenfassung; das Skript zeigt sie daneben an.
4. Es lädt `update-manifest.json` und `.sig` in den Entwurf hoch (`gh release upload`).
5. **Veröffentlicht wird erst nach einer weiteren Rückfrage** im Terminal (`gh release edit --draft=false --latest`).

Der alte Weg (`npm run release`, `release:mac`, Übertragung im LAN) bleibt als Notfallweg erhalten und dokumentiert.

### 6. `SECURITY.md` und private Meldungen

- `SECURITY.md` mit unterstützten Versionen („die neueste Version“), dem Meldeweg über GitHubs „Report a vulnerability“, ohne E-Mail-Adresse, einer Reaktionszeit nach bestem Bemühen und Verweisen auf das Sicherheitsmodell im README und die ehrlichen Grenzen.
- Die private Schwachstellen-Meldung wird im Repository eingeschaltet (Repository-Einstellung). Das ist eine Einstellungsänderung auf GitHub: Claude fragt vorher, und der Auftraggeber bestätigt.

### 7. README

- Ein Abschnitt „Download prüfen“: Attestation mit `gh attestation verify` (Windows- und Mac-Beispiel), dazu wie bisher die Prüfsumme.
- Die Release-Anleitung für Maintainer wird auf den neuen Ablauf umgestellt; der alte bleibt als Notfallweg.

## Regeln für alle Workflows

- Jede Action wird auf einen **vollständigen Commit-SHA** gepinnt, mit Versionskommentar. Nur Actions von GitHub (`actions/*`) und `actions/attest-build-provenance`; sonst keine fremden Actions. Werkzeuge kommen über `cargo install --locked` mit fester Version.
- `permissions:` wird auf Workflow-Ebene auf `contents: read` gesetzt und nur pro Job erweitert.
- Kein `pull_request_target`. Keine Geheimnisse in PR-Läufen.
- `persist-credentials: false` bei `actions/checkout`, außer wo das Hochladen es braucht.

## Dem Umsetzer überlassen

- Die genauen Action-Versionen und Pins.
- Wie die Werkzeuge gecacht werden (nur in `ci.yml`).
- Die Form der Issue-Texte.
- Wie die Release-Notizen aus `CHANGELOG.md` herausgeschnitten werden (Skript in `scripts/`, mit Test in `test-scripts.mjs`).
- Wie `release-finish.ps1` den Fortschritt anzeigt.

## Entscheidungen nach der Prüfung durch einen Umsetzer (Claudes Entscheidungen, vom Auftraggeber prüfbar)

- **Erstes Testen:** `release.yml` bekommt einen Probelauf über `workflow_dispatch` (Eingabe `dry_run`). Er baut beide Plattformen vollständig, erzeugt aber **keine** Attestation und **keinen** Entwurf. So landen keine Probe-Einträge im öffentlichen Sigstore-Log, und im echten Repository entsteht kein Entwurf. Der erste echte Lauf ist das nächste echte Release. Einen Wegwerf-Tag oder eine Vorabversion gibt es nicht.
- **Woher der Tag kommt:** `release.yml` bricht ab, wenn der Tag-Commit nicht auf `main` liegt (Vorfahre von `origin/main`) oder `ci.yml` für diesen Commit nicht grün ist. Schreibrechte am Repository hat heute nur der Auftraggeber (`rensda`).
- **Werkzeug-Versionen:** Eine neue `rust-toolchain.toml` pinnt Rust **1.100.1** (heute lokal im Einsatz), samt den Targets `x86_64-apple-darwin` und `aarch64-apple-darwin` für macOS. Die Werkzeuge sind mit `--locked` auf die heute lokal installierten Versionen gepinnt: `tauri-cli 2.13.0`, `cargo-audit 0.23.0`, `cargo-deny 0.22.2`, `cargo-cyclonedx 0.5.10`. Der lokale Notfallweg nutzt dieselben Versionen; das README nennt sie. Dependabot aktualisiert die Toolchain-Datei nicht, das bleibt ein bewusster Schritt.
- **Prüfsummen-Vergleich:** Die eigentliche Sicherung ist `gh attestation verify`. Die Attestation bindet die SHA-256 jeder Datei, mit Sigstore signiert, an den Workflow `release.yml` und den Tag-Commit. `rak-sign` bleibt **unverändert**, einschließlich Anzeige der DMG-Prüfsumme und der Frage „ja“. `release-finish.ps1` nennt dazu den Link zur Lauf-Zusammenfassung, in der die Prüfsummen stehen. Der Auftraggeber kann sie im Browser unabhängig vergleichen.
- **Welche Dateien eine Attestation bekommen:** alle 12, auch `SHA256SUMS*.txt` und die SBOMs. `release-finish.ps1` rechnet nach dem Herunterladen zusätzlich jede Datei gegen `SHA256SUMS*.txt` nach. Erst danach kommt `rak-sign`.
- **Wiederholter Lauf:** Gibt es zum Tag schon einen Release oder Entwurf, bricht der Entwurfs-Job ab. Er ersetzt nichts. Nach einem Fehlschlag löscht der Auftraggeber den Entwurf bewusst (oder Claude nach seinem OK) und startet den Lauf neu.

## Entscheidung des Auftraggebers: Tag-Schutzregel

Der Auftraggeber hat am 2.12.2026 entschieden: „ja, mit Regel“. Ein Repository-Ruleset auf GitHub für Tags `refs/tags/v*` legt fest:
- Anlegen, Ändern und Löschen solcher Tags ist gesperrt.
- Nur die Rolle **Repository-Admin** (heute nur `rensda`) ist davon ausgenommen und darf neue `v*`-Tags anlegen.
- Bestehende Release-Tags lassen sich nicht löschen oder umsetzen.

Claude richtet die Regel per `gh api` ein (diese Zustimmung gilt dafür), prüft sie danach und dokumentiert sie im README-Abschnitt für Maintainer.
