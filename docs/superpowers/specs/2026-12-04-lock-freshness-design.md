# Lock-Hinweis nur bei frischem Lock (Kurzdesign)

Kurzdesign, 4.12.2026. Anlass: Bei der Mac-Abnahme von 1.7.0 meldete RAK „This vault is also open on
ROG666 (process 45552)“, obwohl ROG666 ausgeschaltet war. Die Lock-Datei `<tresor>.lock` war
liegengeblieben (Befund in `docs/superpowers/spikes/2026-12-04-plan17-mac-acceptance.md`).

## Absicht

Der Hinweis „auch geöffnet auf X“ soll nur kommen, wenn er stimmt. Ein Lock, den ein ausgeschalteter
oder abgestürzter PC hinterlassen hat, wird als leise Zeile „Zuletzt geöffnet auf X am …“ gezeigt
(Entscheid René), nicht als Warnung.

## Heute

- `crates/rm-vault/src/lockfile.rs`: zwei Zeilen, Rechner und PID, keine Zeit. Nur ein Hinweis,
  blockiert nie.
- `service.rs` `vault_open`: liest den Lock, gibt ihn als `lock_holder` zurück, schreibt den eigenen.
  Jeder Öffnende überschreibt.
- `vault_lock` und `RunEvent::Exit` löschen den Lock, aber nur den eigenen.
- `LockHolderNotice` zeigt jeden Lock als Warnung (`notice warn`, Text `unlock.in_use_by`).

## Ziele

- Ein frischer Lock eines anderen Rechners warnt wie heute.
- Ein veralteter Lock zeigt nur „Zuletzt geöffnet auf X am <Datum, Uhrzeit>“, schließbar, ohne Warnfarbe.
- Ein Rest eines Absturzes auf diesem Rechner (eigener Rechnername, Prozess läuft nicht mehr) zeigt nichts.
- Ältere RAK-Versionen lesen das neue Format weiter (sie nehmen nur die ersten zwei Zeilen).

## Nicht-Ziele

- Kein Hinweis während der Sitzung, wenn ein anderer PC den Tresor später öffnet (nur beim Entsperren,
  wie heute).
- Keine Sperre des Öffnens, keine Betriebssystem-Dateisperren (die gehen über Cloud-Sync nicht).
- Die Konfliktprüfung beim Speichern und die Schreibsperre (`writelock`) bleiben unverändert.

## Anti-Ziele

- Ein wirklich offener Tresor auf einem PC mit aktuellem RAK darf nie als „zuletzt geöffnet“ erscheinen.
- Das Auffrischen darf nie den frischen Lock eines anderen Rechners überschreiben.
- Nicht mehr Schreibzugriffe in den Cloud-Ordner als eine kleine Datei alle 5 Minuten.

## Ansätze

- **A (gewählt): Zeitstempel im Lock und Auffrischen.** RAK schreibt die Zeit in den Lock und erneuert
  sie, solange der Tresor offen ist. Wer entsperrt, sieht am Alter, ob der andere noch da ist.
  Trägt sicher über Cloud-Sync, braucht aber regelmäßige kleine Schreibzugriffe.
- B: nur das Alter der Datei (Änderungszeit) anzeigen, ohne Auffrischen. Kein zusätzlicher Schreibzugriff,
  aber ein stundenlang offener Tresor sähe genauso alt aus wie ein liegengebliebener; die falschen
  Warnungen blieben.
- C: Betriebssystem-Sperren (`flock`, `LockFileEx`). Wirken nicht über iCloud, OneDrive oder SMB
  zwischen Rechnern. Verworfen.

## Entwurf

- **Format:** drei Zeilen, `<rechner>\n<pid>\n<zeit>\n`, Zeit als Unix-Millisekunden (UTC,
  `rm_vault::now_ms`). Leser akzeptieren zwei oder drei Zeilen; eine unlesbare dritte Zeile zählt
  wie keine.
- **Einordnung** (in `rm-vault`, mit `now` als Parameter, damit testbar):
  - `Open`: Zeit vorhanden und höchstens 15 Minuten von `now` entfernt (in beide Richtungen, wegen
    abweichender Uhren).
  - `Stale`: Zeit vorhanden und weiter entfernt.
  - `Legacy`: keine Zeit (RAK bis 1.7). Es bleibt bei der Warnung wie heute, ergänzt um „seit <Uhrzeit>“
    aus der Änderungszeit der Datei. Ein altes RAK frischt nicht auf; sein Alter sagt also nichts.
- **Eigener Rechner:** Nennt der Lock diesen Rechner (`lock_host()`) und läuft die PID nicht mehr, gibt
  `vault_open` keinen Hinweis zurück. Prozessprüfung: macOS `libc::kill(pid, 0)`, Windows
  `OpenProcess` + `GetExitCodeProcess` (`windows-sys` ist schon da). Läuft die PID (anderer
  Datenordner, z. B. eine portable Kopie), gilt die normale Einordnung.
- **Entsperren:** wie heute lesen, einordnen und dann den eigenen Lock (mit Zeit) schreiben.
- **Auffrischen:** im Thread von `vault_watch`, alle 5 Minuten, solange ein Tresor entsperrt ist, auch
  bei ungespeicherter Änderung (unabhängig von `watch_target`). Ablauf: Lock lesen; ist er unser,
  fehlt er oder ist er veraltet (oder `Legacy`), den eigenen schreiben; ist er fremd und frisch, nichts
  tun. Fehler beim Schreiben werden still ignoriert, wie heute.
- **Schnittstelle:** `LockHolderDto` bekommt `state` (`"open" | "stale" | "legacy"`) und `at`
  (Millisekunden oder `null`; bei `legacy` die Änderungszeit der Datei).
- **Oberfläche:** `LockHolderNotice`
  - `open`: Text und Stil wie heute (`unlock.in_use_by`, `notice warn`).
  - `legacy`: Warnung mit Zeit (neuer Schlüssel `unlock.in_use_since`).
  - `stale`: schlichtes `notice` mit `unlock.last_opened` („Zuletzt geöffnet auf {{host}} am {{time}}.“).
  - Datum und Uhrzeit lokal, `Intl.DateTimeFormat` mit `dateStyle: "short", timeStyle: "short"` wie
    `formatDate` in `src/tabs/files/format.ts`. Alle drei schließbar.
  - Neue Texte in de, en, fr, es, it (deutsch in Sie-Form); danach `npm run translations`.
- **CHANGELOG:** Eintrag unter „Unreleased“, Abschnitt „Fixes“.

## Dem Bauenden überlassen

- Namen von Typen und Funktionen, wo genau der 5-Minuten-Takt im Thread gezählt wird.
- Tests: `lockfile` (Lesen von zwei und drei Zeilen, Schreiben, Einordnung an den Grenzen 15 min und
  Uhr in der Zukunft), `service` (Entsperren meldet `open`/`stale`/`legacy`, eigener toter Prozess
  meldet nichts), Auffrischen (eigener Lock erneuert, fremder frischer bleibt, fremder veralteter
  ersetzt, läuft auch mit ungespeicherter Änderung), `LockHolderNotice` (drei Varianten).
