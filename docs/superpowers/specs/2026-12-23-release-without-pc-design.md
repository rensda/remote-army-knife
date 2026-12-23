# Release ohne PC: Freigabe am Handy, Signatur in GitHub Actions

**Status:** Richtung vom Auftraggeber gewählt am 23.12.2026 („GitHub, du gibst frei“). Ersetzt für den Normalfall die Abschnitte 4 und 5 von [Plan 15](2026-12-02-15-supply-chain-design.md), dazu dessen Ziel und Anti-Ziele, nach denen der Schlüssel nie zu GitHub kommt, die Verwerfung von Ansatz B und die Regel, dass nur Admins `v*`-Tags anlegen. Der lokale Weg bleibt als Notfallweg.

## Warum

Der Auftraggeber will keine PowerShell-Befehle mehr ausführen und keinen PC laufen lassen, damit ein Release fertig wird. Heute braucht ein Release drei Befehle auf seinem PC: Tag setzen, `release:finish` starten, Schlüssel-Passwort tippen.

## Ziele

- Ein Release läuft vom Merge des Versions-PRs bis zur Veröffentlichung ohne PC des Auftraggebers und ohne Befehl.
- **Ohne seine Freigabe wird nichts signiert und nichts veröffentlicht.** Er gibt im Browser oder in der GitHub-App frei. Handtests macht er vorher mit den Dateien aus dem Entwurf, wenn er will; der Entwurf wartet bis zu 30 Tage.
- Alle Prüfungen von `release:finish` bleiben: genaue Dateiliste, Attestation jeder Datei, SHA-256 gegen `SHA256SUMS*`, Digest im Entwurf.
- Der Reserveschlüssel kommt nie zu GitHub.

## Nicht-Ziele

- Handtests automatisieren (eigenes Thema).
- Ein neuer Signierschlüssel. Alte RAK-Versionen kennen nur die zwei eingebetteten Schlüssel.
- Code-Signing-Zertifikat, Notarisierung.

## Was sich an der Sicherheit ändert (bewusst akzeptiert)

Bisher galt: Ein übernommenes GitHub-Konto kann kein Update ausliefern, das RAK installiert. Das gilt danach **nicht mehr**: Wer das Konto des Auftraggebers übernimmt, kann die Freigabe selbst erteilen oder den Schutz entfernen. Plan 15 hatte Signieren in Actions deshalb verworfen (Ansatz B). Die Nutzer-Dokumentation muss das ehrlich sagen.

Dasselbe gilt für ein gestohlenes Zugriffs-Token mit den Rechten des Auftraggebers: Damit lässt sich die Freigabe über die API erteilen, ohne Passwort und ohne zweiten Faktor. Auch die `gh`-Anmeldung auf seinem PC kann so ein Token sein; nach dem Notfallweg wird `gh` deshalb abgemeldet.

Was weiter schützt: Ein gestohlener Schreib-Token ohne die Rechte des Auftraggebers kann den Freigabeschritt nicht erledigen. Der Schlüssel ist nur in einem Job lesbar, und erst nach der Freigabe.

## Ansätze

- **A (gewählt): Schlüssel in einem GitHub-Environment, Freigabe durch den Auftraggeber.** Kleinster Umbau, kein zweites Konto.
- **B: wie A, aber ohne Freigabe nach 24 Stunden.** Verworfen: Eine fehlerhafte oder manipulierte Änderung erreichte alle Nutzer, ohne dass jemand hinsieht.
- **C: Schlüssel in Google Cloud KMS, je Release freigeschaltet.** Schützt auch bei übernommenem GitHub-Konto, braucht aber ein zweites Konto und mehr Handgriffe je Release.

## Ablauf

1. Der Versions-PR (Version, CHANGELOG) ist der **letzte** Merge vor dem Release. `ci.yml` auf `main` ist grün.
2. **`release-tag.yml`** wird von Hand gestartet (Claude über die API, oder der Auftraggeber über „Run workflow“). Er prüft Version, CHANGELOG (Überschrift genau `## <v> – JJJJ-MM-TT`, Abschnitt nicht leer und klein genug für das Manifest) und grünen CI-Lauf, setzt den Tag `v<v>` auf diesen Commit und startet `release.yml` auf dem Tag.
3. **`release.yml`** baut, attestiert und legt den Entwurf an wie bisher. Danach startet er `release-publish.yml` auf `main`.
4. **`release-publish.yml`** hat vier Jobs:
   - `check`: prüft den Schutz des Environments, den grünen `ci.yml`-Push-Lauf auf `main` für den Tag-Commit und den Entwurf. Er baut das Manifest einmal zur Probe und verwirft es, damit Fehler im Inhalt vor der Freigabe auffallen. In die Zusammenfassung des Laufs schreibt er Version, Commit, Link zum Entwurf und den Commit von `main`, aus dem die Signier-Skripte kommen.
   - `sign`: gehört zum Environment `release-signing` und **wartet dort auf die Freigabe**. Danach prüft er den Entwurf noch einmal, signiert das Manifest und lädt es in den Entwurf.
   - `verify`: prüft Manifest und Signatur mit dem echten Code des Updaters (`rak-sign verify`), ohne Schreibrecht und ohne Schlüssel.
   - `publish`: prüft alle 26 Dateien noch einmal und veröffentlicht.

   Die Freigabe gilt nur für den Commit aus der Zusammenfassung: `check` gibt ihn weiter, und `sign` und `publish` brechen ab, wenn der Tag inzwischen auf einem anderen Commit liegt.

**Probe:** `release-publish.yml` von Hand mit `rehearsal` (Vorgabe: an) durchläuft Schutzprüfung und Freigabe, liest den Schlüssel, signiert einen festen Text und prüft die Signatur gegen den eingebetteten öffentlichen Schlüssel. Kein Entwurf, kein Upload, keine Veröffentlichung. Auch die Probe liest den echten Schlüssel: Sie wird nur freigegeben, wenn der Auftraggeber sie erwartet.

## Einstellungen auf GitHub (nur der Auftraggeber)

- Environment `release-signing`: Required reviewer = der Auftraggeber, „Prevent self-review“ aus, Deployment branches = nur Branch `main`, Bypass durch Administratoren aus.
- Zwei Environment-Secrets: `RAK_SIGNING_KEY` (Inhalt von `update-key.enc`, unverändert) und `RAK_SIGNING_PASSWORD`.
- Ruleset für `v*`-Tags: „Restrict creations“ aus. Verschieben und Löschen bleiben gesperrt. Grund: Das `GITHUB_TOKEN` ist kein Admin. Weil das Environment an `main` hängt und nicht an `v*`, hilft ein fremder Tag nicht an den Schlüssel; ein Tag, dessen Commit nicht auf `main` liegt, wird abgelehnt.

## Regeln

- Der Job `sign` benutzt keine Action (`uses:`), kein npm und kein cargo, nur `git`, `gh` und Node aus dem Runner-Image. So kommt kein Paketcode in die Nähe des Schlüssels. Deshalb liest und signiert ein kleines Node-Skript mit `node:crypto` (Argon2id, XChaCha20-Poly1305, Ed25519) statt `rak-sign`.
- Die drei Skripte, die der Job `sign` ausführt, stehen mit SHA-256 im Workflow. Wer nur ein Skript auf `main` ändert, bekommt damit nichts in die Nähe des Schlüssels; dazu muss auch `release-publish.yml` geändert werden. Ein Test hält die Werte aktuell.
- Node-Skript und `rak-sign` müssen Byte für Byte dasselbe Manifest und dieselbe Signatur erzeugen. Eine gemeinsame Referenzdatei in `tools/rak-sign/testdata/` prüft das auf beiden Seiten.
- `secrets` darf in den Workflows nur im Job `sign` von `release-publish.yml` stehen; `check-workflows.mjs` prüft das.
- Alles schlägt geschlossen fehl: fehlendes Environment, fehlender Prüfer, andere Branch-Regel, fehlendes Secret, Reserveschlüssel statt Release-Schlüssel, höhere Version schon veröffentlicht.
- Die Fragen „ja“ zu DMG- und Linux-Prüfsummen verglichen das Log des Build-Jobs mit der attestierten Datei. Das ersetzt `release.yml` selbst: Jeder Build-Job gibt den SHA-256 seiner `SHA256SUMS*`-Datei als Job-Output weiter, und der Attest-Job vergleicht, bevor er attestiert.

## Schnittstellen

`scripts/release-finish.mjs` (Notfallweg und gemeinsame Prüfungen) wird in Schritte zerlegt, ohne dass sich `finish()` nach außen ändert:

- `checkDraft(options)`: Schritte 1 bis 6 (Herkunft, Ordner, Entwurf, Download, Attestationen, Hashes). Gibt einen Kontext zurück. Mit `options.withManifest` muss der Entwurf genau 26 Dateien haben, inklusive Manifest und Signatur.
- `signDraft(ctx, sign)`: signieren, hochladen, Entwurf gegen die geprüften Hashes vergleichen.
- `publishDraft(ctx)`: Entwurf noch einmal vergleichen, dann `gh release edit --draft=false --latest`.

`scripts/ci-sign.mjs`: `readKey(json, password)`, `buildManifest(version, dist, changelog)`, `signBytes`, `verifyBytes`, Konstante `RELEASE_PUBLIC_KEY` (Test: gleich wie in `crates/rm-update/src/keys.rs`).

`scripts/release-ci.mjs <changelog|guard|check|sign|publish|rehearse> [version] [--root <Tag-Checkout>]`: Kommandos für die Workflows. Der Schlüssel kommt nur aus der Umgebung (`RAK_SIGNING_KEY`, `RAK_SIGNING_PASSWORD`), nie aus Argumenten, und erscheint nie in einer Ausgabe.
