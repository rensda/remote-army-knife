# Entsperren mit Windows Hello und Touch ID (Plan 21) – Design

**Stand:** 2026-12-16 · **Auftraggeber:** Projektinhaber · **Vom Auftraggeber entschieden:** Windows mit
echter kryptografischer Bindung an Windows Hello; macOS mit Touch ID nur als Sperre davor (schwächer,
ausdrücklich akzeptiert); Linux und Geräte ohne passende Hardware: Option ausgeblendet.

## Absicht

Wer seinen Tresor täglich mehrmals entsperrt, soll das auf seinem eigenen Rechner mit Gesicht,
Fingerabdruck oder Windows-Hello-PIN tun können, statt jedes Mal das lange Master-Passwort zu tippen.
Das Master-Passwort bleibt der eigentliche Schlüssel: Es funktioniert immer, und jeder Weg, der nicht
klappt, endet beim Passwortfeld. Keine Schutzfunktion des Passwortwegs (Rückfallschutz, Bestätigungen,
Lock-Datei, Wiederherstellungskopien, Änderungsprotokoll, Wartezeit nach Fehlversuchen) wird dabei
schwächer.

## Ziele

- Opt-in pro Rechner und pro Tresor-Datei. Einschalten nur bei entsperrtem Tresor und nach erneuter
  Eingabe des Master-Passworts, die der Kern prüft.
- Entsperrbildschirm: Knopf „Mit Windows Hello entsperren“ bzw. „Mit Touch ID entsperren“, wenn
  eingerichtet. Das Passwortfeld bleibt.
- Übersteht Neustarts von RAK.
- Ändert sich das Master-Passwort (auch durch einen Kollegen im Team-Tresor), erkennt RAK das, entfernt
  die Einrichtung, sagt es dem Benutzer und fällt auf das Passwort zurück.
- Ausschalten löscht den Windows-Hello-Schlüssel bzw. den Schlüsselbund-Eintrag und die verpackte Datei.
- Gleicher Öffnungsweg wie mit Passwort.

## Nicht-Ziele

- Entsperren ohne Benutzer (kein automatisches Entsperren beim Start, kein „angemeldet bleiben“).
- Teilen der Einrichtung zwischen Rechnern oder Benutzern. Jeder PC richtet für sich ein.
- Windows Hello oder Touch ID für andere Schritte (Passwort anzeigen, Ziel bestätigen, Update). Die
  nativen Bestätigungen des Kerns bleiben, wie sie sind.
- Linux (ein anderer Plan bringt Linux; hier meldet die Plattform nur „nicht unterstützt“).
- Automatische Sperre, Sperre bei Ruhezustand und Bildschirmsperre: unverändert.

## Anti-Ziele

- Das Master-Passwort selbst landet irgendwo auf der Platte, auch verschlüsselt.
- Ein Weg am Rückfallschutz vorbei: Eine ältere Datei wird mit Windows Hello geöffnet oder übernommen.
- Eine Einrichtung, die nach einem Passwortwechsel weiter funktioniert.
- Die Systemabfrage blockiert den Kern (Service-Sperre) oder die Oberfläche, solange sie offen ist.
- Ein Hinweis in der Oberfläche, der mehr Schutz verspricht, als es gibt (macOS).

## Was verpackt wird: der KEK, nicht das Passwort und nicht der DEK

`rm-vault` leitet aus dem Master-Passwort mit Argon2id und dem Salt des Headers den KEK ab; der KEK
entpackt den zufälligen Datenschlüssel (DEK), der DEK entschlüsselt den Inhalt. Ein Passwortwechsel
erzeugt neues Salt und neuen DEK.

- **Gewählt: der KEK** (in `rm-vault` jetzt `UnlockKey`).
  - Er öffnet genau das, was das Passwort öffnet (alle Dateien mit diesem Schlüssel: Tresor, `.bak`,
    Kopien), aber er *ist* nicht das Passwort. Wer ihn erbeutet, erfährt das Passwort nicht und kann es
    nicht anderswo ausprobieren (bei Team-Tresoren ist das Passwort geteilt).
  - Der Weg im Kern bleibt derselbe wie mit Passwort, nur ohne Argon2: Header lesen, Hochwassermarke
    prüfen, DEK mit dem KEK entpacken (AEAD prüft den KEK), Wraps für alle Formatversionen vorbereiten.
    So kann ein später Speichervorgang wie gewohnt zwischen Format 4 und 5 wechseln. Mit dem DEK allein
    ginge das nicht (die Wraps der anderen Versionen brauchen den KEK).
  - Ein Passwortwechsel macht ihn wertlos (neues Salt, neuer DEK). Das ist die gewünschte Wirkung.
  - Er gehört zu einem Fingerabdruck (`key_fingerprint` = SHA-256 über Salt und KDF-Parameter), der schon
    die Hochwassermarke bildet. Deshalb erkennt RAK einen Passwortwechsel am Header allein, ohne Abfrage.
- **Verworfen: das Passwort.** Würde Argon2 bei jedem Entsperren behalten, legt aber das geteilte,
  vielleicht wiederverwendete Passwort auf die Platte (verpackt).
- **Verworfen: der DEK.** Öffnet ebenso alles, passt aber nicht zu `rm-vault`: ohne KEK keine Wraps für
  andere Formatversionen, und ein eigener Öffnungsweg neben dem bewährten.

## Entwurf

### `rm-vault`

- `UnlockKey`: 32 Bytes, `Zeroizing`, `Debug` geschwärzt, ein einziger `expose()`.
- `UnlockedVault::key_check() -> KeyCheck`: Salt, KDF-Parameter und eigener Wrap des offenen Tresors
  (nichts Geheimes). `KeyCheck::unlock_key(password)` leitet den KEK ab (Argon2id) und prüft ihn am Wrap;
  falsches Passwort = `vault.wrong_password`. Läuft ohne den Tresor, also ohne Service-Sperre.
- `UnlockedVault::open_above_with_key(path, key, floor, accept_revision)`: derselbe Code wie
  `open_above` (gemeinsame Funktion), nur die Ableitung entfällt.

### Ablage

- `settings.json`, Feld `biometric`: je Marken-Schlüssel (`vault_id|kanonischer Pfad`, wie die
  Hochwassermarken) `{ id, method, key, createdMs }`. `id` = 16 Zufallsbytes hex, `key` = Fingerabdruck
  des Tresor-Schlüssels hex. Nichts Geheimes. Gehört dem Kern: `settings_set` übernimmt es nie aus der
  Oberfläche.
- `<Datenordner>/biometric/<id>.bin`: der verpackte KEK (unter Unix nur für den Benutzer lesbar):
  - Kopf: Magic `RAKBIO1\0`, Methode, `id`, Fingerabdruck, Länge und Daten des Anbieters (Windows: die
    Challenge, 32 Bytes).
  - Dann Nonce und XChaCha20-Poly1305(W, KEK) mit dem ganzen Kopf als AAD.
  - W = HKDF-SHA256(Salt „RAK biometric unlock v1“, IKM = Plattform-Geheimnis, Info = id ‖ Fingerabdruck ‖
    Methode).
  - Jede Änderung am Kopf und jede fremde Datei scheitert an der AEAD-Prüfung.

### Plattformen (`src-tauri/src/biometric/`)

Ein Trait `BiometricProvider` mit `method`, `availability`, `enroll`, `unlock`, `remove`; `cfg`-Implementierungen
für Windows und macOS, `Unsupported` sonst, `Fake` für Tests. Die Kernlogik (`flow.rs`) kennt nur den Trait.

- **Windows (Bindung):** `KeyCredentialManager` (WinRT, `windows`-Crate in der Linie 0.62 von
  `windows-core`, nur die nötigen Features).
  - Je Einrichtung ein eigener Schlüssel `RAK-vault-unlock-<id>` (RSA-2048, im TPM, wo vorhanden).
  - Plattform-Geheimnis = Signatur dieses Schlüssels über die zufällige Challenge aus dem Blob.
    Windows Hello gibt die Signatur nur nach Gesicht, Fingerabdruck oder PIN heraus.
  - PKCS#1 v1.5 ist deterministisch: gleiche Challenge, gleiche Signatur, gleicher Wrapping-Schlüssel.
    Beim Einrichten prüft RAK die erste Signatur mit dem öffentlichen Schlüssel als PKCS#1 v1.5/SHA-256
    (`rsa`-Crate, schon im Baum). Signiert ein Windows anders (z. B. PSS, zufällig), lehnt RAK das
    Einrichten ab, statt später unbrauchbar zu werden.
  - Vorbild KeePassXC (`src/quickunlock/WindowsHello.cpp`) und Chromium (`crypto/user_verifying_key_win.cc`):
    - Aufrufe blockieren bis zur Antwort. Sie laufen auf einem Arbeits-Thread (MTA), nie im UI-Thread,
      nie unter der Service-Sperre.
    - Der Hello-Dialog erscheint bei Win32-Apps hinter den anderen Fenstern (Windows-Fehler). Ein
      Hilfs-Thread sucht das Fenster „Credential Dialog Xaml Host“ und holt es nach vorn: alle 100 ms bis
      4 s, danach alle 500 ms (auch für Wiederholungen).
    - Die Varianten mit Besitzerfenster (`RequestCreateForWindowAsync`, `RequestSignForWindowAsync`) fehlen
      in den Metadaten der `windows`-Linie 0.62; ein eigener Interop-Aufruf ohne Metadaten wäre riskanter
      als der bewährte Weg.
    - Abbrechen (und „Stattdessen Passwort“) ist kein Fehler der Einrichtung.
  - Einschalten fragt zweimal (Schlüssel anlegen, dann signieren), Entsperren einmal.
- **macOS (Sperre):** RAK ist nur ad hoc signiert. Schlüsselbund-Einträge mit biometrischer
  Zugriffskontrolle brauchen den Data-Protection-Schlüsselbund und damit eine Berechtigung
  (`keychain-access-groups`), die eine ad-hoc-signierte App nicht hat (`errSecMissingEntitlement`).
  - Plattform-Geheimnis = 32 Zufallsbytes als generisches Passwort (Dienst „RAK vault unlock“, Konto
    `RAK-vault-unlock-<id>`) im Anmelde-Schlüsselbund, mit der Standard-Zugriffsliste (nur RAK).
  - RAK liest es erst nach `LAContext evaluatePolicy` mit `DeviceOwnerAuthenticationWithBiometrics`.
  - Kein „Passwort eingeben“ in der Systemabfrage (`localizedFallbackTitle` leer): Das Mac-Passwort wäre
    ein schwächerer Weg als das Master-Passwort. Der Ausweg ist das Passwortfeld von RAK.
  - Nach einem Update ändert sich die Ad-hoc-Signatur; macOS fragt dann beim Lesen nach dem
    Anmeldepasswort. Lehnt der Benutzer ab, bleibt die Einrichtung, und RAK fällt auf das Master-Passwort
    zurück.
  - Text in der Oberfläche (de): „Touch ID bestätigt; der Schlüssel liegt im Schlüsselbund und ist nicht
    an Touch ID gebunden, solange RAK nicht mit Developer ID signiert ist.“
  - Mit Developer-ID-Signatur später: Eintrag im Data-Protection-Schlüsselbund mit
    `SecAccessControl(.biometryCurrentSet)` statt der Sperre; Blob-Format und Kernlogik bleiben.

### Abläufe

- **Einschalten** (`biometric_enable(password, lang)`):
  1. Unter der Service-Sperre: offener Tresor, Marken-Schlüssel, `KeyCheck`. Ohne offenen Tresor
     `vault.locked`.
  2. Ohne Sperre: Argon2id-Prüfung des Passworts. Falsch: `vault.wrong_password`, keine Abfrage.
  3. Ohne Sperre: Systemabfrage, Blob schreiben (temporär + Umbenennen).
  4. Unter der Sperre: Ist noch derselbe Tresor mit demselben Schlüssel offen? Sonst alles zurück und
     `biometric.vault_changed`. Dann Eintrag setzen; ein früherer für dieselbe Datei wird ersetzt und
     danach samt Blob und Plattform-Schlüssel gelöscht. Schlägt das Schreiben der Einstellungen fehl,
     wird alles zurückgenommen (`vault.io`).
- **Entsperren** (`biometric_unlock(path, lang)`; Pfad wie bei `vault_open` nur aus der Liste des Kerns):
  1. Unter der Sperre, ohne Abfrage:
     - Unbestätigter Einstellungs-Reset → `vault.settings_reset_unconfirmed` (das Öffnen würde ihn
       ohnehin verweigern; keine Abfrage umsonst).
     - Eintrag für den Pfad (sonst `biometric.not_enrolled`).
     - Header der Datei lesen.
     - Hochwassermarke prüfen: zurückgesetzt → `vault.rolled_back` wie beim Passwort; die Einrichtung
       bleibt.
     - Fingerabdruck vergleichen: anders → Passwort wurde geändert → Einrichtung entfernen,
       `biometric.stale`.
     - Blob lesen und Kopf mit dem Eintrag vergleichen (id, Fingerabdruck, Methode): fehlt, kaputt oder
       fremd → entfernen, `biometric.invalid`.
  2. Ohne Sperre: Systemabfrage. Abgebrochen `biometric.canceled`, gesperrt `biometric.locked`, sonstiger
     Fehler `biometric.failed`: Einrichtung bleibt. Plattform-Schlüssel weg → entfernen,
     `biometric.invalid`.
  3. Blob öffnen. AEAD scheitert (z. B. Hello-Schlüssel neu erzeugt, andere Signatur) → entfernen,
     `biometric.invalid`.
  4. Wie `open_vault`: Geheimnisse des vorigen Tresors vergessen und die Entsperr-Schranke
     (`AppState::unlock_gate`) bis zum Ende halten; prüfen, dass die Einrichtung noch dieselbe ist;
     dann `VaultService::open_with_key_outside`. Das ist `open_outside` mit anderem Öffner, dieselben
     Phasen `open_begin`/`open_finish`: Verweigerung bei unbestätigtem Einstellungs-Reset
     (`vault.settings_reset_unconfirmed`), Wartezeit nach Fehlversuchen ohne Service-Sperre, Marke,
     Epoche (`vault.changed_meanwhile`, erneute Prüfung bei geänderter Marke), Lock-Datei und
     Hinweis, Bindungen (M5), Prüfung des Änderungsprotokolls, Wiederherstellungshinweis, zuletzt
     geöffnete Tresore. Hat die Datei inzwischen einen anderen Schlüssel: entfernen,
     `biometric.stale`.
  - Ein älterer Stand wird über diesen Weg nie übernommen (`accept_revision` immer leer). Die
    Entscheidung „trotzdem öffnen“ oder „Stand vergessen“ braucht das Passwort. Die Oberfläche sagt
    das, statt den Dialog zu öffnen.
- **Ausschalten** (`biometric_disable()`): für den offenen Tresor; Eintrag, Blob und Plattform-Schlüssel
  weg. Kein Passwort nötig, es nimmt nur einen Weg weg.
- **Passwortwechsel:** Nach `vault_change_password` und nach `vault_reopen` (Kollegen-Wechsel übernommen)
  entfernt der Kern eine Einrichtung, deren Fingerabdruck nicht mehr zum offenen Tresor passt. Der Dialog
  „Master-Passwort ändern“ sagt vorher, dass Windows Hello/Touch ID danach aus ist. Wechselt ein Kollege
  das Passwort, während dieser PC gesperrt ist, merkt es das nächste Entsperren (Schritt 1, ohne Abfrage)
  und sagt es.
- **Status** (`biometric_status(path?)`): Methode (`null` = ausblenden), Verfügbarkeit (`available`,
  `notSetUp`, `unsupported`), eingerichtet ja/nein.

### Oberfläche

- `Unlock.tsx`: Knopf links neben „Entsperren“, nur wenn eingerichtet und verfügbar. Fehlertexte unter dem
  Feld, mit dem Namen der Methode. `stale`, `invalid`, `not_enrolled` lassen den Knopf verschwinden.
  Kein automatisches Auslösen beim Erscheinen des Bildschirms. Der Hinweis auf ein schwaches Passwort
  bleibt nach biometrischem Entsperren aus (nichts getippt, nichts zu beurteilen).
- Einstellungen: Schalter „Mit Windows Hello entsperren“ bzw. „Mit Touch ID entsperren“ mit ehrlichem
  Hinweis. Einschalten öffnet ein Passwortfeld im Dialog; die Änderung wirkt sofort, unabhängig von
  „Speichern“. Nicht eingerichtet: Schalter gesperrt, mit Hinweis, wo man es einrichtet.
- Texte in en, de, fr, es, it mit gleichen Schlüsseln; nur CSS-Klassen, kein `style=`.
- Die Abfragetexte (Touch ID zeigt „RAK versucht, …“) wählt der Kern aus festen Texten; die Oberfläche
  schickt nur die Sprache.

## Bedrohungsmodell

| Angreifer | Windows | macOS |
|-----------|---------|-------|
| Hat nur die Tresor-Datei (Freigabe, Backup) | nichts Neues: Blob und Einstellungen liegen nicht dort | ebenso |
| Hat eine Kopie des Datenordners (Diebstahl, Backup des Profils) | Blob ohne Hello-Schlüssel (im TPM dieses PCs) wertlos | Blob ohne Schlüsselbund-Eintrag wertlos; mit Kopie des Anmelde-Schlüsselbunds *und* Mac-Passwort lesbar |
| Kennt das Windows- bzw. Mac-Anmeldepasswort, sitzt am entsperrten Rechner | braucht trotzdem Hello (Gesicht, Finger oder **PIN**) | kann den Schlüsselbund-Eintrag mit dem Mac-Passwort freigeben lassen (Zugriffsdialog), ohne Touch ID |
| Code läuft als derselbe Benutzer, während RAK läuft | kann die Hello-Abfrage nicht selbst bestehen; kann aber den Prozessspeicher von RAK lesen (wie bisher: entsperrter Tresor) | wie Windows; dazu: ein manipuliertes oder fremdes Programm, das der Benutzer im Zugriffsdialog zulässt |
| Schreibt in den Datenordner | kann Einrichtungen löschen oder beschädigen (nur Ausfall, Passwort geht weiter); kann keinen fremden Blob unterschieben (AEAD, id, Fingerabdruck) | ebenso |
| Kollege mit Master-Passwort ändert es | Einrichtung erlischt beim nächsten Entsperren | ebenso |
| Legt eine ältere Tresor-Datei zurück | Rückfallschutz greift vor der Abfrage, keine Übernahme ohne Passwort | ebenso |

## Ehrliche Grenzen

- Der verpackte KEK öffnet alles, was das aktuelle Master-Passwort öffnet, auch alte Exporte mit demselben
  Schlüssel. Wer den Rechner *und* Windows Hello (Gesicht, Finger oder PIN) kontrolliert, öffnet den
  Tresor. Die Windows-Hello-PIN ist damit so viel wert wie das Master-Passwort, auf diesem PC.
- macOS: eine Sperre, keine Bindung. Wer das Mac-Anmeldepasswort kennt oder als derselbe Benutzer ein
  Programm laufen lässt, das der Benutzer im Schlüsselbund-Dialog zulässt, kommt ohne Touch ID an den
  Schlüssel. Ein ad-hoc-signiertes RAK ohne Hardened Runtime kann zudem durch eingeschleusten Code im
  eigenen Prozess verändert werden. Erst eine Developer-ID-Signatur erlaubt die echte Bindung.
- Nach einem RAK-Update fragt macOS einmal nach dem Anmeldepasswort, bevor RAK den Eintrag wieder lesen
  darf (neue Ad-hoc-Signatur).
- Windows ohne TPM legt den Hello-Schlüssel in Software ab: geschützt durch das Benutzerprofil, nicht durch
  Hardware.
- Ein Windows-Hello-Reset (PIN vergessen) löscht die Schlüssel; die Einrichtung meldet sich dann als
  ungültig und wird entfernt.
- Die Wartezeit nach Fehlversuchen gilt wie beim Passwort; Abbruch und falscher Finger zählen dort nicht.
  Die Fehlversuche begrenzt die Plattform selbst (Hello-Anti-Hammering, Touch-ID-Sperre).
- Kopien des Plattform-Geheimnisses im Speicher von WinRT und Security.framework kann RAK nicht überall
  überschreiben; die eigenen Kopien werden gelöscht (`Zeroizing`).

## Randbedingungen

- Neue Befehle in `build.rs`, `generate_handler!` und `capabilities/default.json` (Test prüft alle drei).
- Neue Crates nur, wo nötig: `hkdf`, `chacha20poly1305`, `rsa` (Windows), `windows` 0.62 (Windows),
  `security-framework` und `objc2-local-authentication` (macOS). Alle MIT/Apache, `cargo deny` prüft.
- Andere Arbeiten ändern `service.rs` und `commands.rs` gleichzeitig: Die Logik steht in
  `src-tauri/src/biometric/`, im Service nur `open_with_key_outside` (die Phasen von `open_outside`) und vier kleine Zugänge.

## Tests

- `rm-vault` (`unlock_key.rs`): Schlüssel aus Passwort öffnet wie das Passwort (auch Formatwechsel beim
  Speichern), falsches Passwort, Fingerabdruck = Marke, Passwortwechsel macht den alten Schlüssel wertlos
  (auch für die `.bak`), Marke vor dem Schlüssel, fremder Schlüssel.
- `biometric::blob`: Rundweg, falsches Geheimnis, jedes Byte authentisiert, kaputte Längen,
  Abhängigkeit des Wrapping-Schlüssels von jedem Kopffeld.
- `biometric::rsa_check`: PKCS#1 v1.5 angenommen, PSS und Unsinn abgelehnt (Testschlüssel von OpenSSL).
- `biometric::flow` mit `Fake` auf Linux: einrichten und entsperren (auch nach Neustart), falsches Passwort
  ohne Abfrage, nichts Geheimes in den Einstellungen und kein Klartext-Schlüssel im Blob, Abbruch und
  Sperre behalten die Einrichtung, abgebrochene Einrichtung hinterlässt nichts, eigener und fremder
  Passwortwechsel, Ausschalten, erneutes Einrichten ersetzt, manipulierter und fremder Blob,
  ersetzter oder gelöschter Plattform-Schlüssel, zurückgesetzte Datei vor jeder Abfrage, Fehlversuchs-
  zähler, nicht unterstützte Plattform, Einstellungen aus der Oberfläche ändern nichts, neuer Tresor am
  selben Pfad.
- Oberfläche (Vitest): Knopf und Fehlerfälle im Entsperrbildschirm, Schalter in den Einstellungen,
  Hinweis im Passwort-Dialog.
- Von Hand auf echter Hardware (Windows mit Hello, Mac mit Touch ID): siehe Abnahmeliste im Bericht.
