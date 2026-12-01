# Abnahme Plan 12 – Updater (RAK 1.4.0)

**Branch:** `feat/updater` · **Test-Build:** `cargo tauri build --debug --no-bundle --features update-test` · **Testserver:** `node scripts/update-test-server.mjs --dir <Ordner> --port 8787`

## Automatische Prüfungen

| Prüfung | Ergebnis |
|---------|----------|
| `npm run check` (mit frischem, leerem `TEMP`/`TMP`) | ✔ grün (Task 6, 2026-12-01): Clippy, Rust-Tests einschließlich Smoke-Fuzzing 732 bestanden, 0 fehlgeschlagen, 11 ignoriert; cargo deny, cargo audit und npm audit ohne Funde, Vitest 485 in 58 Dateien, tsc, Skript-Tests (verify-release, Schutz der Release-Skripte, Testserver). Danach lag im leeren `TEMP` wie bei Plan 10 ein leerer Ordner `rak-secrets-<Nummer>`. |
| `npm run check` am Mac (frischer, leerer `TMPDIR`) | ✔ grün (Task 8, 2026-12-01, Stand `65afa7e`): Rust 731 bestanden, 0 fehlgeschlagen, 12 ignoriert (gesamt 743 wie unter Windows; zusätzlich ignoriert der nur unter macOS laufende `clipboard::macos_tests::copied_password_is_marked_concealed_and_pasteable`), Vitest 485 in 58 Dateien, Skript-Tests einschließlich Testserver. Danach wieder ein leerer `rak-secrets-<Nummer>` im `TMPDIR`. |
| `cargo clippy --workspace --all-targets -- -D warnings` und dasselbe mit `--features remote-manager/update-test` | ✔ beide ohne Warnung (Task 6) |
| `cargo test -p remote-manager --features update-test --lib title` | ✔ `test_build_title_has_marker`: Fenstertitel „RAK – Remote Army Knife – TEST-BUILD (Updates)“. Ohne das Feature prüft `release_title_has_no_marker` den Titel ohne Zusatz. |
| Über-Dialog (Vitest `AboutDialog.test.tsx`) | ✔ `test_build_shows_its_marker`: Der Dialog zeigt den Fenstertitel des Kerns, also im Test-Build mit „TEST-BUILD (Updates)“; `release_build_shows_the_plain_name` ohne. |
| `npm run test:scripts`: Schutz der Release-Skripte | ✔ `release.ps1` (Windows) und `release-macos.sh` (macOS, unter Windows mit Git Bash) brechen sofort ab mit „refusing to build a release with update-test“, wenn `RAK_UPDATE_TEST_URL` gesetzt ist, `CARGO_FEATURES` oder eine `TAURI_*`-Variable `update-test` enthält oder ein Argument `update-test` nennt. Ein Lauf ohne diese Angaben wird nicht vom Schutz gestoppt. Jeder Fall läuft als Kopie des Skripts in einem leeren Temp-Ordner (ohne Repo), damit auch ein fehlender Schutz nichts baut. |
| `npm run test:scripts`: Testserver (`scripts/test-update-test-server.mjs`) | ✔ Release-JSON mit Tag aus `update-manifest.json`, `html_url` auf github.com, alle Dateien als Assets mit `http://127.0.0.1:<port>/download/<name>`; `/download/<name>` liefert die Bytes; unbekannter Name, `..%2F…` und fremde Pfade geben 404. |
| `cargo test -p rak-sign` | ✔ `committed_test_keys_match_the_update_test_seeds`: Die beiden Testschlüssel-Dateien öffnen sich mit `test-only-not-secret` und enthalten die Seeds `[0x11; 32]` und `[0x22; 32]`, deren öffentliche Schlüssel der Test-Build einbaut. |
| `placeholder_keys_fail_outside_test_builds` | ✔ seit Task 7 aktiv (kein `#[ignore]` mehr): Er lässt `npm run check` und damit jedes Release-Skript scheitern, sobald Platzhalter-Schlüssel (alles 0) eingebaut wären. Dazu prüft `release_build_embeds_the_real_keys` in `rm-update` die beiden echten Schlüssel gegen die von `keygen` ausgegebenen Base64-Werte. |

## Testschlüssel (wertlos)

`tools/rak-sign/testdata/test-release.key.json` und `test-reserve.key.json` sind **absichtlich öffentliche, wertlose Testschlüssel**. Passwort: `test-only-not-secret`. Sie enthalten die Seeds `[0x11; 32]` (release) und `[0x22; 32]` (reserve). Nur ein Build mit `--features update-test` vertraut ihnen. RAK selbst baut mit `update-test` nur als Debug-Build (`--debug`); ein Release-Build mit dem Feature bricht per `compile_error!` in `src-tauri/src/lib.rs` ab. `rak-sign` darf mit `--release` und `rm-update/update-test` gebaut werden, der Schutz sitzt nur in `src-tauri`. Ein normaler Build kennt sie nicht, und ein Release-Skript baut kein `update-test`. Die KDF-Kosten sind absichtlich klein (1 MiB, 1 Durchlauf), damit die Tests schnell sind; echte Schlüssel erzeugt `rak-sign keygen` immer mit 64 MiB und 3 Durchläufen.

Neu erzeugen (nur falls nötig; vorhandene Dateien werden nicht überschrieben):

```powershell
Remove-Item tools\rak-sign\testdata\test-*.key.json
cargo test -p rak-sign -- --ignored write_test_key_files
```

Eine Kommandozeilen-Option für einen festen Seed gibt es nicht.

## Vorbereitung Windows

Am besten auf einem Test-PC oder mit einem Test-Tresor arbeiten. Der Test-Build benutzt dieselben Einstellungen (`%APPDATA%\RAK`) wie ein installiertes RAK. Das Test-MSI 1.4.99 ersetzt ein installiertes RAK. Danach 1.4.99 über „Apps“ deinstallieren und die richtige Version neu installieren; ein MSI mit kleinerer Version installiert nicht darüber.

1. **Test-Build** (im normalen Checkout, Version 1.4.0):

   ```powershell
   cargo tauri build --debug --no-bundle --features update-test
   ```

   Ergebnis: `target\debug\RAK.exe`. Keine `portable.flag` daneben legen, sonst bietet RAK nur den Link an.

2. **Test-Release 1.4.99** in einer Kopie des Checkouts. Die Version wird nur dort erhöht; es ist derselbe Code, als normaler Build ohne `update-test`:

   ```powershell
   git worktree add ..\rak-update-test HEAD
   cd ..\rak-update-test
   $v = "1.4.99"
   npm version $v --no-git-tag-version
   function Edit-Utf8($file, $pattern, $with) {   # UTF-8 ohne BOM, wie im Repo
       $p = Join-Path $PWD $file
       [IO.File]::WriteAllText($p, ([IO.File]::ReadAllText($p) -replace $pattern, $with))
   }
   Edit-Utf8 Cargo.toml '(?m)^version = "1\.4\.0"' "version = `"$v`""
   Edit-Utf8 src-tauri\tauri.conf.json '"version": "1\.4\.0"' "`"version`": `"$v`""
   Edit-Utf8 CHANGELOG.md '^# Changelog' "# Changelog`n`n## $v $([char]0x2013) 2026-12-01`n`nTest release for the updater acceptance."
   npm ci
   cargo tauri build
   $out = "dist-release\$v"; New-Item -ItemType Directory $out -Force | Out-Null
   foreach ($l in "en-US", "de-DE", "fr-FR", "es-ES", "it-IT") {
       $msi = Get-ChildItem target\release\bundle\msi -Filter "*_${v}_x64_$l.msi" | Select-Object -First 1
       Copy-Item $msi.FullName "$out\RAK_${v}_x64_$l.msi"
   }
   Compress-Archive target\release\RAK.exe "$out\RAK_${v}_x64_portable.zip"
   $lines = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object {
       "$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())  $($_.Name)" }
   [IO.File]::WriteAllText("$PWD\$out\SHA256SUMS.txt", (($lines -join "`n") + "`n"))
   ```

   `npm run release` geht hier nicht: Sein `npm run check` prüft die Version 1.4.0 in `tauri.conf.json`.

3. **Mit dem Testschlüssel signieren** (in `..\rak-update-test`, Passwort `test-only-not-secret`):

   ```powershell
   cargo run --release -p rak-sign --features rm-update/update-test -- sign 1.4.99 --key tools\rak-sign\testdata\test-release.key.json --windows-only
   ```

   Mit `--features rm-update/update-test` sind die Testschlüssel in rak-sign eingebaut, die Selbstprüfung gelingt ohne Warnung. Alternativ ohne das Feature mit `--allow-unembedded` (dann warnt rak-sign, dass der Schlüssel nicht eingebaut ist). Danach liegen `update-manifest.json` und `update-manifest.json.sig` in `dist-release\1.4.99\`. Prüfen: `cargo run --release -p rak-sign --features rm-update/update-test -- verify dist-release\1.4.99 --tag v1.4.99`.

4. **Testserver** (zweites Fenster, im normalen Checkout):

   ```powershell
   node scripts/update-test-server.mjs --dir ..\rak-update-test\dist-release\1.4.99 --port 8787
   ```

   Der Test-Build fragt ohne weitere Angabe `http://127.0.0.1:8787/repos/rensda/remote-army-knife`. Ein anderer Port: vor dem Start `$env:RAK_UPDATE_TEST_URL = "http://127.0.0.1:<port>/repos/rensda/remote-army-knife"`.

5. **Hinweis beim Start erzwingen:** Die Startprüfung läuft höchstens alle 12 Stunden. Für Schritt 2 unten in `%APPDATA%\RAK\settings.json` den Eintrag `update_last_check_ms` entfernen, solange RAK nicht läuft.

## Abnahme durch den Auftraggeber (Windows)

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| 1 | `target\debug\RAK.exe` starten, Hilfe → Über | Fenstertitel und Über-Dialog: „RAK – Remote Army Knife – TEST-BUILD (Updates)“, Version 1.4.0 | offen |
| 2 | Etwa 10 s warten (Einstellung „Beim Start nach Updates suchen“ an) | Statusleiste: „Version 1.4.99 verfügbar“ mit „Ansehen“; kein Fenster. Der Testserver protokolliert `GET /repos/…/releases/latest`, `update-manifest.json` und `.sig`. | offen |
| 3 | „Ansehen“ (oder Hilfe → „Nach Updates suchen…“) | Dialog „Version 1.4.99 vom 01.12.2026“, darunter „Neuerungen“ mit dem Text aus dem signierten CHANGELOG-Abschnitt; „Jetzt installieren“ und „Später“ | offen |
| 4 | Tresor öffnen, eine Session ändern **ohne** zu speichern. „Jetzt installieren“ | **Natives Fenster:** „RAK 1.4.99 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der Windows-Installer.“ (darunter Englisch). „Abbrechen“ ändert nichts. | offen |
| 5 | Erneut „Jetzt installieren“ → „Installieren“ | Fortschritt „Lade herunter… %“. Das MSI in der Oberflächensprache wird geladen; der Windows-Installer startet, **UAC** fragt. RAK ist beendet, der Tresor gesperrt (Tresor-Datei unverändert). Installation durchlaufen lassen: Apps zeigt RAK 1.4.99. | offen |
| 6 | RAK 1.4.99 starten, Tresor öffnen | Die ungespeicherte Änderung aus Schritt 4 wird als Wiederherstellungskopie angeboten. | offen |
| 7 | Abbrechen während des Downloads (Netz drosseln oder großes MSI) | „Das Update wurde abgebrochen.“; im Temp-Ordner bleibt keine Teil-Datei; RAK läuft weiter. | offen |
| 8 | Manipuliert: im Server-Ordner ein Byte im MSI der Oberflächensprache ändern, dann installieren | „Die heruntergeladene Datei ist beschädigt (Prüfsumme stimmt nicht). Sie wurde nicht gestartet.“; kein Installer | offen |
| 9 | Manipuliert: in `update-manifest.json` den Text unter `notes` ändern, „Nach Updates suchen…“ | „Die neue Version konnte nicht geprüft werden.“ mit „Erneut versuchen“; beim Start still (kein Hinweis) | offen |
| 10 | Testserver beenden, „Nach Updates suchen…“ | „Keine Verbindung zu GitHub.“ | offen |
| 11 | `portable.flag` neben `target\debug\RAK.exe` legen, neu starten, „Nach Updates suchen…“ | „Download-Seite öffnen“ statt „Jetzt installieren“; öffnet `https://github.com/rensda/remote-army-knife/releases/tag/v1.4.99` (dort 404, erwartet). Danach `portable.flag` wieder löschen. | offen |
| 12 | Schutz: `$env:RAK_UPDATE_TEST_URL = "x"; npm run release` | Sofortiger Abbruch „refusing to build a release with update-test: RAK_UPDATE_TEST_URL is set“; nichts gebaut. Danach `Remove-Item env:RAK_UPDATE_TEST_URL`. | offen |

Aufräumen: Testserver beenden, RAK 1.4.99 deinstallieren, `git worktree remove ..\rak-update-test --force`.

## macOS (Task 8)

Gleicher Ablauf am MacBook. Der Testserver muss auf dem Rechner laufen, auf dem der Test-Build läuft, denn der Test-Build fragt `127.0.0.1`.

1. **Test-Build am Mac:** `cargo tauri build --debug --bundles app --features update-test`, die `.app` aus `target/debug/bundle/macos/` starten.
2. **Test-DMG 1.4.99:** in einer Kopie des Checkouts am Mac die Version wie oben auf 1.4.99 setzen, `cargo tauri build --target universal-apple-darwin`. Die DMG als `RAK_1.4.99_universal.dmg` nach `dist-release/1.4.99-macos/` kopieren und `SHA256SUMS-macos.txt` schreiben (`shasum -a 256 RAK_1.4.99_universal.dmg > SHA256SUMS-macos.txt`). Den Hash notieren.
3. **Signieren am Windows-PC:** den Ordner `1.4.99-macos` neben `..\rak-update-test\dist-release\1.4.99` legen und **ohne** `--windows-only` signieren (Befehl wie oben). rak-sign zeigt die SHA-256 der DMG: nur bei Gleichheit mit Schritt 2 „ja“ eingeben.
4. **Servieren am Mac:** `dist-release/1.4.99/` (mit Verzeichnis und Signatur) auf den Mac kopieren, die DMG in **denselben** Ordner legen (der Server liefert nur Dateien aus einem Ordner) und `node scripts/update-test-server.mjs --dir <Ordner> --port 8787` starten.

| # | Schritt | Erwartet | Ergebnis |
|---|---------|----------|----------|
| M1 | Titel und Über | „… – TEST-BUILD (Updates)“ | ✔ 2026-12-01, MacBook, Test-Build `65afa7e` (`--features update-test`, ad-hoc, Hardened Runtime), geklickt von René. |
| M2 | Hinweis und Dialog wie Windows 2 und 3 | wie Windows | ✔ Hinweis „Version 1.4.99 verfügbar“, „Ansehen“ öffnet den Dialog, Neuerungen als reiner Text. Testserver: beim Start nur `releases/latest`, `update-manifest.json`, `.sig` (keine DMG). |
| M3 | „Jetzt installieren“ | **Natives Fenster:** „RAK 1.4.99 installieren? … danach öffnet sich die Installationsdatei im Finder. Ziehen Sie Remote Army Knife dann in den Ordner Programme.“ „Abbrechen“ ändert nichts. | ✔ Natives Fenster, „Abbrechen“ ändert nichts. |
| M4 | „Installieren“ | Download mit Fortschritt; Finder öffnet die DMG; RAK ist beendet, der Tresor gesperrt. Kein Quarantäne-Hinweis beim Öffnen der DMG. | ✔ DMG erst jetzt geladen, liegt in `$TMPDIR/rak-update-<zufall>/RAK_1.4.99_universal.dmg`, SHA-256 `1cfee3ad…62c7fd` und 24.833.514 Bytes wie signiert. Finder hat sie eingehängt, RAK beendet. `xattr -l`: nur `com.apple.lastuseddate#PS` und `com.apple.provenance`, **kein** `com.apple.quarantine`. **Hinweis:** Beim Test wurde die Test-DMG nach „Programme“ installiert; das installierte RAK ist danach 1.4.99 und bekommt keine echten Updates mehr. Am Mac die DMG im Test nur öffnen, nicht installieren (oder ein Test-Benutzerkonto nehmen). |
| M5 | `npm run release:mac` (echter Lauf auf `feat/updater`) | Letzte Zeile `DMG SHA-256: <hash>  RAK_1.4.0_universal.dmg`; derselbe Hash wie in `SHA256SUMS-macos.txt` | ✔ 2026-12-01, MacBook, Stand `65afa7e`, frischer `TMPDIR`: Exit 0, Prüfungen grün (Rust 731/0/12, Vitest 485), Verify ok. Letzte Zeile `DMG SHA-256: b82afe4ca051ecbf4c6b2ab70e1cf8198da7baee0ebc27ce4ff7a4d3d50bf165  RAK_1.4.0_universal.dmg`, gleich mit `SHA256SUMS-macos.txt`. **Befund:** Danach lag `tools/rak-sign/sbom-rust.json` ungetrackt im Checkout (die Aufräumzeile löscht nur unter `crates/`, `tools/rak-sign` ist neu im Workspace); `release.ps1` ebenso. Der nächste Release-Lauf wäre an „working tree not clean“ gescheitert. Behoben in `0fe1fa0` (beide Skripte löschen jetzt auch unter `tools/`). |
| M6 | Schutz: `RAK_UPDATE_TEST_URL=x npm run release:mac` | Sofortiger Abbruch „refusing to build a release with update-test …“ | ✔ 2026-12-01: Abbruch nach 0 s mit „refusing to build a release with update-test: RAK_UPDATE_TEST_URL is set“, Exit 1, nichts gebaut. |
| M7 | Manipuliert wie Windows 8: Server liefert eine DMG mit einem geänderten Byte (Offset 1.000.000, SHA-256 `05b9aed5…`), Manifest und Signatur unverändert gültig; „Nach Updates suchen…“ → „Installieren“ | „Die heruntergeladene Datei ist beschädigt (Prüfsumme stimmt nicht). Sie wurde nicht gestartet.“; nichts geöffnet | ✔ 2026-12-01: Meldung erschienen (René). Testserver: manipulierte DMG ausgeliefert; danach kein Image eingehängt, RAK läuft weiter, kein neuer `rak-update-*`-Ordner im `TMPDIR` (Datei gelöscht). |

## Echte Schlüssel (Task 7)

✔ 2026-12-01, Windows-PC. René hat beide Passwörter selbst im Terminal eingegeben; sie sind nie durch Claude gegangen.

- **Release-Schlüssel:** `%USERPROFILE%\.rak-release\update-key.enc`, Passwort im Passwort-Manager. Öffentlich: `ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU=`.
- **Reserve-Schlüssel:** Änderung gegenüber der Spec (Entscheidung René): Er liegt in René's Cloud-Speicher statt auf zwei USB-Sticks, weiterhin nur verschlüsselt und mit eigenem, langem Passwort auf Papier (nicht im Passwort-Manager). Erzeugt in einem eigenen Ordner außerhalb des Sync-Ordners; René lädt die Datei selbst hoch, danach wird die lokale Kopie gelöscht. Öffentlich: `zSIXf0X/8CXn42JkVfc9Ea7DVdh9w9BivmZIa1QRyOw=`.
- Beide in `crates/rm-update/src/keys.rs` eingebaut; `placeholder_keys_fail_outside_test_builds` ist aktiv.

## Erster echter Rollout

1. **1.4.0 von Hand** auf jedem PC und Mac installieren (RAK 1.3 hat keinen Updater). Ablauf wie bisher: `npm run release`, `npm run release:mac`, Mac-Dateien holen, `npm run release:sign -- 1.4.0` (DMG-Hash mit der letzten Zeile des Mac-Skripts abgleichen, „ja“), GitHub-Release mit allen Dateien einschließlich `update-manifest.json` und `.sig`.
2. Auf einem PC prüfen: Hilfe → „Nach Updates suchen…“ zeigt „RAK ist aktuell (Version 1.4.0).“
3. **Erstes Update über RAK mit 1.4.1:** Release wie oben signieren und veröffentlichen. Auf einem PC den Hinweis abwarten (oder von Hand suchen) und installieren, danach Version im Über-Dialog prüfen. Dann die anderen PCs und den Mac.
