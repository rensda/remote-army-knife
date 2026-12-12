# Plan 13 + 13b: rulings and deferred minors

Collected from the SDD ledgers before deleting them (2026-12-02). Each ruling: what was decided — why — cost if wrong.

## Rulings

- Pre-flight: Ruling: T4 adds `UnlockedVault::file_version() -> u16` (version of the file as last read/written) and the service asks `vault.format4_question` before calling save when vault_id is set and file_version() < 4; the store itself always writes v4 (T1) — spec 8 says 1.5 never writes v3 — cost if wrong: a team vault converted without the question if a save path bypasses the service check (T4 tests cover vault_save, session/folder save, import)
- Pre-flight: Ruling: T3 adds RecordKind::AuditPolicy; T6 adds its label ("Aufbewahrung des Änderungsprotokolls") in MergeConflictDialog — cost if wrong: an unlabeled conflict row
- Task 2: Ruling: forged whole-log truncation (design question from review) — mark gains at_ms (`ChainMark { seq, hash, at_ms }`); a mark below the anchor is accepted only if the anchor really links log[0] (log[0].seq == aseq+1 && log[0].prev == ahash) AND (remaining log has >= MIN_ENTRIES entries OR the Pruned entry's at_ms - mark.at_ms > MIN_AGE_DAYS); the residual (insider with master password forging >=1000 plausible entries) goes into the honest-limit text (README/dialog, Task 6/13); forged Pruned entries stay visible in the log with who@PC — cost if wrong: an insider can still hide history at the cost of forging a plausible prune; Task 4 settings mark must store at_ms
- Task 2: Ruling: minor #2 (secret FieldChange value) — Task 3 makes `chain` clear old/new for secret fields and tests it (Task 3 is where values first flow) — cost if wrong: none
- Task 2: Ruling: overflow on attacker-controlled log values (re-review minors: `pruned.at_ms - m.at_ms`, `aseq + 1`, loop `p.seq + 1`, prune `now_ms - e.at_ms`) — carried into Task 3 as a requirement (saturating/checked arithmetic on every value read from the log + a test with i64::MIN/u64::MAX values), because a crafted vault must never panic RAK on open — cost if wrong: none
- Task 3: Ruling: PolicyChanged must follow merge outcome — Task 5 emits the policy entry record-based (like own_changes: written policy == mine != base), not via push_event, so a "theirs" policy pick logs nothing — cost if wrong: a false policy entry
- Task 3: Ruling: notes logged as "changed" without text (spec 9.2 allows field names; notes are free text that may hold sensitive info) — keep; Task 6 renders "Notizen geändert" — cost if wrong: less detail in the log
- Task 3: Ruling: Task 1 concern "declined team upgrade writes v4" is consistent with spec 8 (personal vaults convert silently; the format-4 question is only for vaults with vault_id whose file is < v4) — no change — cost if wrong: a 1.1-style shared personal vault locks out 1.4 users without a question
- Task 4: Ruling: format-4 question only when the FILE already is a team vault (base().vault_id), so a just-accepted 1.2 team upgrade does not ask twice — cost if wrong: none (a v1/v2 file had no 1.4 team users)
- Task 4: Ruling: write_back, restore confirm and change_password must also ask vault.format4_question first when the file is a team vault below v4 (spec 8: before the first v4 write of a team vault) — the action is retried by the user after accepting — cost if wrong: one extra click in rare flows
- Task 4: Ruling: audit_acknowledge returns Err("audit.cancelled") when the native confirmation is declined — cost if wrong: none
- Task 4: Ruling: vault_open_accept_older (deliberate open with its own native confirmation) — when the file is a team vault below v4, the existing native confirmation text gets the format-4 sentence (one confirmation covers both); no separate question — cost if wrong: none
- Task 6: implementer DONE 96458e9 — Ruling: no "Tresor" menu exists; "Änderungsprotokoll…" placed in Datei after "Aus Sicherung wiederherstellen…" (vault actions live there) — docs (T13) say Datei → Änderungsprotokoll… — cost if wrong: menu position
- Task 9: Ruling: dangling credential -> write neither credential nor auth (import then keeps an existing session's login unchanged); spec 10.5 "exactly one" gets a note — cost if wrong: none
- Task 9: Ruling: control-char filter must follow the XML 1.0 Char rule exactly (drop C0 except tab/LF/CR, plus U+FFFE/U+FFFF; keep DEL and C1) — included in the fix round because the vault's own export must always re-import (Task 10 strict parser) — cost if wrong: none
- Task 10: Ruling: XML comments are ALLOWED and ignored (my dispatch listed "whitespace, comments" as acceptable; comments help hand-editing in Notepad); other processing instructions stay errors — cost if wrong: none
- Task 11: Ruling: scope — Task 12 offers import from Datei (scope = whole tree) and from the folder context menu "In diesen Ordner importieren…" (scope = that folder; file must be that folder's export) — cost if wrong: none
- Task 11: Ruling: I1 fix = (a) apply refuses with `import.unsaved` when unsaved own changes or queued events exist; (b) the note is bound to the import's record ids (store API: change note applies only to entries whose record is in the given id set, cleared on the write that seals them), so later hand edits are never labeled "import"; tests for both + indirect-confirmation regression test (import new target, then unrelated editor save, check_binding still asks) — cost if wrong: none
- Task 11: Ruling: I2 in scope (project rule: weakening steps go through native_confirm) — the native question before apply also names sessions whose stored password/key would be removed (count + first 5), even in merge mode — cost if wrong: one extra click
- Final: Ruling: add a domain/version prefix to the audit entry hash now — nothing shipped yet, free now, fixed forever after 1.5.0 — cost if wrong: one extra prefix in the hash input.
- Final: Ruling: re-grade "export dialog may propose / overwrite the open vault file" to Important — writing XML over connections.rmvault destroys the vault — cost if wrong: a small guard.
- Final: Ruling: re-grade "secret fields carry values in audit DTO to UI" to Important — defence in depth for secrets — cost if wrong: small.
- Final: Ruling: retention 50,000/730 stays — user decision 2026-12-02 — cost: 16.5 MiB vault at full log.
- Final: Ruling: format-4 question stays a page dialog — conversion weakens nothing, follows 1.2 upgrade_question — cost if wrong: one native dialog more.
- Final: Ruling: notes exported in plain text — spec 10.3 lists notes, file is a network map — cost if wrong: notes visible in Notepad.
- Final: Ruling: insider forging a plausible prune stays the documented honest limit — spec 9.4/12 — cost: undetected forgery by key holder.
- Final: Ruling: Ctrl+Shift+B inactive in focused terminal/RDP/VNC tab — documented, same as Ctrl+L/T/W — cost if wrong: user must click button.
- Final: Ruling: 1,000-entry floor also binds age pruning (spec 9.5 deviation) — keeps verify strict without trusting a Pruned timestamp — cost: small teams keep >2-year-old entries up to 1,000.
- Final: Ruling: drop verify's old_enough rule; a prune is plausible only with >=1,000 entries left — closes the future-clock wipe — cost: residual limit "forged prune keeping >=1,000 entries".
- Final: Ruling: age measured from colleagues' newest entry capped by own clock (age_reference) — defends against future-clock PC — cost: age pruning lags with a single writer; relies on self-reported who.
- Final: Ruling: hysteresis one tenth (cut to 90 % by count; age 10 % past limit, min 1 day) — rare Pruned entries — cost: log briefly ~1,100 near min.
- Final: Ruling: fix the residual Important now (resume fix implementer: MarkMissing if mark exists, log starts after a prune and len < MIN_ENTRIES; test with 10-entry tail) plus spec 9.4/9.5 sentences for the floor/age deviations — one line, makes the documented guarantee true — cost if wrong: one extra test.
- Task 1: Ruling: keep accepting the favorites id in tree_set_collapsed though the UI stores favorites collapse separately (settings.favoritesCollapsed) — harmless, matches brief — cost: one unused branch.
- Task 2: Ruling: text filter is view-only, export follows server filters (who/period/record) only — the plan placed the text filter client-side — cost if wrong: export may hold more rows than the filtered view.
- Final: Ruling: format conversion reported by event vault-format-raised, not the status DTO — vault_status is &self, event matches vault-restored — cost: a window created after the event misses a 10 s hint.
- Final: fixed settings_set reset — the_collapsed_folders_belong_to_the_core RED→GREEN, check green (fb9125a). Ruling: no subagent re-review for this 14-line diff — it is the reviewer's suggested line verbatim plus the suggested test, read by the controller — cost if wrong: an unreviewed one-liner.

## User decisions

- RESOLVED USER DECISION (2026-12-02, user: "bei 50000 bleiben"): keep default 50,000 entries and 730 days. Was: full audit log = 16.5 MiB vault file transferred on every save to the SMB share (compression needs a new crate -> user approval; or lower default max entries)
- USER DECISION (2026-12-02, "Windows version"): feat/plan13 becomes 1.5. Mac plan-13 commits e113ace..3fb8865 on origin/main superseded via merge -s ours 12fade9 (tree unchanged). Mac-only features not ported: remembered collapsed folders, per-session history, status-bar format-4 hint.
- USER DECISION (2026-12-02, "mach jetzt dazu"): 1.5 = Windows base + port 4 Mac-only features (remembered collapsed folders per vault, per-session "Verlauf…", text filter in log dialog, status-bar notice on first v4 save). Reference code: origin/main e113ace..3fb8865.
- USER DECISION (2026-12-02, "bleibt so"): personal vaults also go to format 4 on first 1.5 save (spec 8); 1.4 cannot open them afterwards.

## Deferred minors

- Task 1: minor (deferred): store.rs their_file_is_team: v4 + different key reports Conflict instead of PasswordChanged on rollout day
- Task 1: minor (deferred): their_file_is_team decrypts the payload twice
- Task 1: minor (deferred): genuine v3 file merged into id-less vault branch (store.rs:386) no longer tested; "as RAK 1.1 left it" comments stale (tests/store.rs:752, service.rs:3633)
- Task 1: minor (deferred): format.rs:216 rustfmt stray space; fuzz seeds lack version 4; for_data unused param; needs_v2 only used by a test, stale docs
- Task 2: minor (deferred): prune by age uses take_while (clock skew keeps older entries; comment); hash has no domain/version prefix ("rak-audit-v1"); chain relies on prune never emptying the log (no explicit anchor+1 path)
- Task 2: minor (deferred): verify doc understates that the Pruned entry's date is forgeable; clock skew between PCs can give a false MarkMissing (warning only); big_enough relies on max_entries >= MIN_ENTRIES clamp (Task 5 enforces minimums)
- Task 3: minor (deferred): change_password has no last_writer/common time; KnownHost host diff dead (normalized lowercases); retract_last_event pops without identity check (fragile once more events queue); extra VaultData clone per write (measure in T13)
- Task 4: minor (deferred): acknowledge moves mark to a tip that may include a rewrite landing between confirm and save (narrow window; comment); write_back format4 flow only tested on a fresh v3 file, not in a real rolled-back state; each PC acknowledges the same break itself (state for Task 6 UI); AuditWarningDto.kind free String; is_old_team_file (version==3) vs asks_format4 (vault_id) two definitions; accept_older_question_for reads file outside service lock (TOCTOU, negligible)
- Task 4: minor (deferred): routine prune removing k-1 after an acknowledged break re-shows the old warning (accept ack whose before_hash == anchor_hash of a Pruned with anchor_seq == k-1); no tests for prune-after-acknowledge or prefix-deletion attack
- Task 5: minor (deferred): AuditEntryDto::of copies old/new even for secret fields (defensive None + JSON test); policy plan computed before await (merge between could turn it into an unconfirmed lowering; merge conflict dialog catches concurrent policy edits); suggested_file_name falls back to .rmvault for audit-export; CSV action/kind via Debug vs JSON serde names; no command-level audit_policy_set test
- Task 6: minor (deferred): t() for action/kind without defaultValue; key={f.field} collisions; list reload per keystroke without stale-response cancel; Format4 test lacks status-bar "save again" assertion; fr/es/it translations written by the implementer (native review suggested to user)
- Task 7: minor (deferred): api.folderSave icon/color default null (make required); dialogs capture style at open (merge conflict covers concurrent edits); no TS/Rust key-list parity test; swatch contrast not measured
- Task 8: minor (deferred): Ctrl+Shift+B does not toggle while a terminal/RDP/VNC tab has focus (parity with Ctrl+L/T/W; button works) — tell user; saveSettings writes whole snapshot (existing pattern); save failures swallowed; favourite selected in two rows (aria-selected twice); no focused-terminal shortcut test
- Task 9: minor (deferred): export doesn't check import limits (20k sessions/5k folders/depth 32/10 MiB); folders in a parent cycle omitted from full export; O(folders*(folders+sessions)) emission; import must treat missing user as None (Task 11)
- Task 10: minor (deferred): newlines Vec<usize> up to 8x input (u32 offsets); prescan entity error stops before structural errors (one problem per attempt; Task 12 UI note); line_of fallback could misattribute; whitespace-only credential + auth gives two errors; export could write port 0 or a name clean_name empties (unimportable own export)
- Task 10: minor (deferred): newline index up to ~80 MB transient for a newline-only 10 MiB file (lazy line computation)
- Task 11: minor (deferred): folder-scoped import can move records with ids outside the scope (warn); VNC tunnel dangling after protocol change/deletion (warn); credential-link removal shows only as login change; no-op import still writes an Imported event
- Task 11: minor (deferred): hand edit to an import-touched record while the save waits shares the "import" entry (doc line on set_change_note); key with empty private_key but stored passphrase not warned on auth change
- Task 12: minor (deferred): locale-completeness test uses a fixed Rust file list (glob all *.rs); folderExportName lacks Windows reserved-name/length guard; merge-mode label only shown when unchecked; picker purpose typing inconsistent
- Task 13: minor (deferred): README download examples still RAK_1.4.0_ (update at release)
- Final: minor (deferred): export target check does not detect a hard link to the vault under another name.
- Final: minor (deferred): break_acknowledged O(m^2) comparisons on a crafted log (~1 s at 50k, terminates).
- Task 1: complete (commits 4bc94dd..a104e36, review clean). Minors deferred: isolation test uses vault without id; toggle before initial load overwritten; no debounce-reset test; __favorites id duplicated Rust/TS.
- Task 2: complete (commits a104e36..84b17b6, review clean). Minors deferred: fieldWords duplicates fieldLine branches; "Verlauf: " title with missing session; fr/es/it need native check.
- Task 3: complete (commits 84b17b6..90c8aa0, review clean). Minors deferred: accept-older emit has no own test; flag taken under a second lock after spawn_blocking (negligible).
- Final: minor (deferred): poll-thread rollback repair sets format_raised but does not emit (notice late); same pre-existing gap for take_restored.
- Final: minor (deferred): collapse toggles make whole-file settings writes frequent, widening the known two-process race (M3 from plan 10) that can overwrite marks/audit_marks — follow-up: re-read+merge core maps before save or single-instance guard.

Final review minors of plan 13 not fixed: items 3, 5, 7-13, 15-17 of the final review (kept below).

### Minor (Nice to Have)

Triage of the ledger's deferred and parked items is included here; items I consider must-do before *push*
(not before merge) are marked **[before push]**.

1. **[before push] Commit trailers.** 315d8ed and 038f74b still end with `Co-Authored-By: Claude Sonnet 5.5`
   (controller TODO in the ledger, line 67; confirmed with `git log`). Reword them to the Opus trailer before
   anything is pushed.
2. **[before release] Hash domain prefix.** The ledger deferred it (Task 2). `entry_hash` (`audit.rs:176`) has no
   `"rak-audit-v1"` prefix or version. Once 1.5.0 ships, every vault's chain pins this encoding forever. Changing
   it later means a chain migration. Decide now: add it, or explicitly accept the current form.
3. `format.rs:411`: `UnsupportedVersion( 5)`, a rustfmt stray space (Task 1 deferred). `npm run check` does not
   run `cargo fmt --check`, so it slipped through. Trivial.
4. `dto.rs:591`: `AuditEntryDto::of` copies `old`/`new` even for `secret: true` fields (Task 5 deferred).
   `chain` strips them, but a crafted vault could carry values there that the dialog would show next to a secret
   label. Set them to `None` for secret fields as defence in depth (one line plus a JSON test).
5. `src/api.ts:181`: `folderSave` defaults icon and colour to `null`, which clears them (Task 7 deferred). All
   current callers pass them, but a future caller that forgets will silently erase a colleague's unknown
   future-version key (spec 7: keep unknown keys). Make both parameters required.
6. `commands.rs:207`: `suggested_file_name` falls back to `connections.rmvault` for the `audit-export` and
   `sessions-export` purposes too. The default vault name is the same string. `folderExportName` filters only
   U+0000–U+001F, so a folder name with U+0085 or U+007F reaches the Rust fallback. In the vault's directory, the
   XML save dialog then proposes the team vault's own file name. `sessions_export_to` and `audit_export_to`
   (`commands.rs:649/657`) use `std::fs::write`, so after the OS overwrite prompt the shared vault would be
   replaced with XML. Use a fallback per purpose (`sitzungen.xml`, `aenderungsprotokoll.csv`) and refuse a `dest`
   equal to the open vault, its `.bak` or its lock file.
7. `sessions_xml.rs:90/165`: folders caught in a parent cycle in damaged data are left out of the full export
   (Task 9 deferred). Re-importing that file in "Auch löschen" mode would delete their sessions. That needs the
   double native confirmation, but the user never touched those sessions. Emit unreached folders at the top
   level, as the tree shows them.
8. `commands.rs:172` and `service.rs` `vault_open_accept_older`: deliberately taking over an older file writes
   back that file's own, older log. Every other PC then shows "Protokoll verändert oder gekürzt", and so does this
   PC (its mark came from the newer state). This is technically accurate, since the entries really are gone, but
   no document mentions it. Add a sentence to the native question or README, or put the revision in the
   `WrittenBack` entry's note so colleagues can see why.
9. `service.rs:517` (`asks_format4`): if a colleague converted the file while this PC holds an own unsaved change,
   `refresh_from` does not take over the new version, so the next save still asks the format-4 question. If the
   user agrees, a duplicate `FormatUpgraded 3→4` entry is logged. This is cosmetic. Check the version of the
   file on disk in `persist` instead.
10. `service.rs:1179` (`vault_lock`): queued vault events (`Imported`, `FormatUpgraded`, `Restored`) are not part
    of the recovery copy. If the user locks while such a change waits, the change is kept but its summary entry
    is lost. Document it, or derive the events again.
11. Export can produce a file that cannot be imported as is: port 0, a name that `clean_name` empties, or hidden
    characters that the reader strips, which shows up as "changed" on re-import (Task 10 deferred). Clean
    names and hosts with `clean_name` on export too, and treat port 0 as absent.
12. Performance at 50k entries (Task 3/9/10 deferred): `import_pending.seen` clones the full `VaultData` (about
    16 MB) per preview. `unmerged()` and `seal_audit` clone again on every save. The export's emission is
    O(F·(F+S)), `delete_missing` loops O(depth·(S+F)), and the newline index can reach 8× the input. None of this
    blocks merge. Keeping `seen` as a hash of non-audit data would remove the largest clone.
13. `service.rs` `audit_policy_set` (Task 5 deferred): the plan is computed before the await, so a colleague's
    higher policy taken over in between can turn the "raise" into an unconfirmed lowering. The window is narrow.
    Re-check `audit_policy_plan` inside `policy_answer`.
14. Prune after acknowledge (Task 4 deferred): once routine pruning removes entry k−1 of an acknowledged break,
    the warning returns for one entry's lifetime. I2 makes this happen sooner. Accept an acknowledgement whose
    `before_hash` equals the `anchor_hash` of a `Pruned` entry with `anchor_seq == k−1`.
15. `store.rs` `their_file_is_team`: decrypts the payload twice, and a v4 file with a different key reports
    `Conflict` instead of `PasswordChanged` for personal vaults (Task 1 deferred). Rare; keep deferred.
16. Stale comments and tests from Task 1 (`model.rs` v2/v3 docs, `needs_v2` used only by a test,
    `tests/store.rs:752` "as RAK 1.1 left it"). Clean up when convenient.
17. Spec 9.4 deviation (acceptable): the restore does not compare "the longer valid chain containing the own
    mark". It always takes the file's chain (merge path), or the chain in memory for a rolled-back write-back. In
    all reachable cases the outcome matches the spec's intent. Note it in the spec or plan for the record.

---

## Status 2026-12-12 (checked against main at 1.7.3)

Checked by reading the code; no tests run. The history starts at the snapshot 81753f3 (2026-12-02), so fixes
older than that have no commit. Line numbers as of e791027.

### Tasks 1–5 and final review item 17

| Item | Status | Evidence |
|---|---|---|
| T1 v4 + other key gives Conflict, not PasswordChanged | open | rm-vault store.rs:436-437, :552-555 |
| T1 decrypts payload twice | open | store.rs:437 and :558 |
| T1 v3 file into id-less vault: branch untested | open | store.rs:435; only a v4 test (tests/store.rs:544-571) |
| T1 stale "as RAK 1.1 left it" comments | partly | tests fixed in 6a08abc; still in src-tauri service.rs:3112, :4805 |
| T1 format.rs `UnsupportedVersion( 5)` | done | not present (grep; rustfmt not installed to confirm) |
| T1 fuzz seeds lack version 4 | open | rm-vault fuzz.rs:94-104 (v2, v3, v6 only) |
| T1 for_data unused param | done | format.rs:85-86 |
| T1 needs_v2 only used by a test | done | removed in 6a08abc |
| T2 prune take_while / clock skew | open | audit.rs:398, no comment |
| T2 hash domain "rak-audit-v1" | done | b0c943d; audit.rs:25, :171, :183 |
| T2 chain relies on prune never emptying log | done (invariant) | 255c324; audit.rs:387, :403 |
| T2 verify doc / Pruned date forgeable | done | 255c324; audit.rs:326-330 |
| T2 big_enough clamp | done | 255c324, 099ce9e; audit.rs:389, :338-342 |
| T3 change_password no last_writer | open | store.rs:722-741 |
| T3 KnownHost host diff dead | open | audit.rs:612-613; merge.rs:146-147, :183 |
| T3 retract_last_event no identity check | open | store.rs:476-480 |
| T3 extra VaultData clone per write | open | store.rs:454, :516-519 |
| T4 acknowledge window comment | open | service.rs:890-937 |
| T4 write_back format4 tested only on fresh v3 | open | service.rs:7293 |
| T4 AuditWarningDto.kind free String | open | dto.rs:428-431 |
| T4 is_old_team_file vs asks_format4 | open | store.rs:102-103 vs service.rs:618-620, :626-627 |
| T4 accept_older_question_for outside lock | open | commands.rs:187-188, called at :543 |
| T4 prune-after-acknowledge + tests (review 14) | done | 2405252, bd983c1, 9d88430; service.rs:222-266, tests :7485-7603 |
| T5 AuditEntryDto::of secret old/new (review 4) | done | 7d2685f; dto.rs:680-682 |
| T5 audit_policy_set plan before await (review 13) | done | bd983c1; commands.rs:870-910 |
| T5 suggested_file_name fallback (review 6) | done | 004d984; commands.rs:225-243 |
| T5 CSV action/kind via Debug | open | audit_cmd.rs:83-84 |
| T5 command-level audit_policy_set test | partly | core tested (commands.rs:3421-3468); async command not |
| Review 17 spec 9.4 deviation noted | open | spec 2026-12-01-13 :134 and plan :145 unchanged |

### Tasks 6–13, final, favourites/history, review items 5–12

| Item | Status | Evidence |
|---|---|---|
| T6 t() action/kind without defaultValue | open | AuditLogDialog.tsx:43, 223, 226 |
| T6 key={f.field} collisions | open | AuditLogDialog.tsx:230 |
| T6 reload per keystroke, no stale cancel | open | AuditLogDialog.tsx:107-117 |
| T6 Format4 test lacks "save again" assertion | open | Format4Dialog.test.tsx:47-54 |
| T6 fr/es/it native review | open | plan13-acceptance.md:16, 49 |
| T7 folderSave icon/color required (review 5) | done | 17229e2; api.ts:188-194 |
| T7 TS/Rust key-list parity test | open | folderIcons.test.tsx:4-9 |
| T7 swatch contrast | open | no measurement found |
| T8 Ctrl+Shift+B in terminal/RDP/VNC | won't fix (documented) | CHANGELOG.md:144 |
| T8 settings save failures swallowed | open | MainWindow.tsx:136, SessionTree.tsx:99 |
| T8 favourite aria-selected twice | open | SessionTree.tsx:174 |
| T8 focused-terminal shortcut test | open | MainWindow.test.tsx:454-462 |
| T9 export doesn't check import limits | open | service.rs:951-958, sessions_xml.rs:229 |
| T9 parent-cycle folders (review 7) | done | 17229e2; sessions_xml.rs:241-253 |
| T9 O(F*(F+S)) emission | open | sessions_xml.rs:142-143 |
| T10 newline index Vec<usize> | open | parse.rs:225, 236 |
| T10 prescan stops before structural errors | open | parse.rs:296-300 |
| T10 line_of fallback | open | parse.rs:246-249 |
| T10 whitespace credential double error | open | parse.rs:441-442, 458-459 |
| T10 export port 0 / empty name (review 11) | done | 17229e2, 6c508fa, 5f537f3; sessions_xml.rs:33-40, 175-182 |
| T11 folder import moves out-of-scope ids (warn) | open | import.rs:428, 431 only |
| T11 dangling VNC tunnel (warn) | open | no warning in import.rs |
| T11 no-op import writes Imported event | open | service.rs:1067 |
| T11 set_change_note doc | open | store.rs:482-486 |
| T11 empty private_key + passphrase warn | open | import.rs:430 |
| T12 locale test fixed Rust file list | open | ImportDialog.test.tsx:13-16 |
| T12 folderExportName reserved names/length | open | vaultFiles.ts:25-28 |
| T12 merge-mode label | open | ImportDialog.tsx:145 |
| T12 picker purpose typing | open | api.ts:130 vs vaultFiles.ts:12 |
| T13 README RAK_1.4.0_ examples | done | c182bb3; README.md:77 |
| Final: export target hard link | done | 17229e2; commands.rs:714-719 |
| Final: break_acknowledged O(m^2) | open | service.rs:198-216, 261-279 |
| Final: poll-thread rollback repair emits | open | vault_watch.rs:95-113 |
| Final: settings two-process race | done (single instance) | 92e1811 |
| Fav: isolation test vault without id | unclear | today's test uses vault_create (service.rs:4457-4472) |
| Fav: toggle before initial load | open | MainWindow.tsx:145-151 |
| Fav: debounce-reset test | open | MainWindow.test.tsx:493 |
| Fav: __favorites id in Rust and TS | open | service.rs:153, SessionTree.tsx:31 |
| Fav: fieldWords duplicates fieldLine | open | AuditLogDialog.tsx:32-55 |
| Fav: "Verlauf: " title with missing session | open | MainWindow.tsx:424, AuditLogDialog.tsx:168 |
| Fav: accept-older emit test | open | commands.rs:557-562 |
| Review 6 dest == vault/.bak/lock refused | done | 004d984; commands.rs:708-713, service.rs:1522-1530 |
| Review 8 accept-older log documented | done | 6a08abc; README.md:339-340 |
| Review 9 duplicate FormatUpgraded | done | aeb8662; service.rs:605, 626-627, 844 |
| Review 10 vault_lock queued events | done (documented) | 6a08abc; README.md:341-342 |
| Review 12 import_pending.seen clone | open | service.rs:163, 988 (plan 16: performance out of scope) |
