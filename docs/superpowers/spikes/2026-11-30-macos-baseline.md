# macOS-Ausgangslage (2026-11-30)

Umgebung: macOS 27.2.1 (arm64), Rust stable 1.100.1 (Targets aarch64/x86_64-apple-darwin, clippy), Node v26.13.1, tauri-cli, cargo-deny, cargo-audit, cargo-cyclonedx installiert.

## Ergebnisse

- `npm ci`: erfolgreich.
- `cargo test --workspace --release --no-fail-fast`: Build gelingt, auch die gepatchten Crates in `third_party/patched`. Vor der Anpassung 2 Fehlschläge, danach 467 bestanden, 0 fehlgeschlagen, 6 ignoriert (bereits vorher `#[ignore]`), keine Warnungen.
- `npx vitest run`: 47 Dateien, 333 Tests, alle bestanden (jsdom-Hinweis zu `HTMLCanvasElement.getContext` ist harmlos).
- `cargo tauri dev`: baut (1m 52s), Prozess `target/debug/remote-manager` läuft ohne Fehler- oder Panic-Ausgabe im Log. Screenshot nicht möglich: `screencapture` meldet "could not create image from display" (keine Bildschirmaufnahme-Berechtigung). Fensterinhalt (Willkommensbildschirm) daher nur indirekt bestätigt, nicht visuell.

## Auf Windows beschränkte Tests (`#[cfg(windows)]`)

Beide testen das Windows-Verhalten des Read-only-Attributs: Dort verhindert es das atomare Ersetzen der Vault-Datei per Rename, unter Unix entscheidet nur das Verzeichnis-Schreibrecht, daher gelingt das Speichern.

- `crates/rm-vault/tests/store.rs`: `save_failure_keeps_original`
- `src-tauri/src/service.rs`: `failed_save_rolls_back_so_retry_does_not_duplicate` (samt Hilfsfunktion `set_readonly`)

Die Hilfsfunktion `files_in` in `store.rs` ist nicht beschränkt, beide Plattformen nutzen sie. Unix-Gegenstücke (`*_unix`, Verzeichnis 0o555 mit Drop-Guard, später ergänzt) decken dasselbe Verhalten auf macOS ab; sie überspringen sich zur Laufzeit, wenn die Rechte nicht greifen (z. B. root). Stand danach: 469 bestanden, 0 fehlgeschlagen.

## Offene Fehlschläge

Keine.
