# Final whole-branch review: feat/plan13 (e113ace..0e9c180), target RAK 1.5.0

Reviewer: final code reviewer (read-only, single pass over the review package plus the current sources).
Method: `code-reviewer.md` (superpowers requesting-code-review). Inputs: review package diff, spec
`2026-12-01-13-tree-audit-import-design.md`, plan Global Constraints and Review Focus, ledger `progress.md` with its rulings.

How I reviewed it: I read the vault core in full (`audit.rs`, and the diffs of `format.rs`, `store.rs`, `merge.rs`
and `model.rs`). I read the service and command layers for every new path (`service.rs` diff, `commands.rs` diff,
`audit_cmd.rs`, `import.rs`, `sessions_xml.rs`, `sessions_xml/parse.rs`, `settings.rs` diff), plus the key tests
(`tests/store.rs` audit block, the service focus tests, the import focus tests). I also looked at 1.4's `save_with`
and `parse` at e113ace to check Review Focus 1. Frontend only spot-checked (MainWindow, ImportDialog). I re-ran no
test suites.

---

## Strengths

- **Format 4 refusal is airtight in 1.4 (Focus 1).** `for_data` always writes 4 (`format.rs:72`). 1.4's
  `Header::parse` caps at 3. Every 1.4 write path (`save_with`, `write_back`, `change_password`) reads the file
  header through `refuse_below_floor`/`peek`/`Header::parse` before writing, so a 1.4 PC that has a v3 file open
  gets `UnsupportedVersion(4)` and cannot downgrade the file. `v4_file_is_refused_by_a_version3_reader` pins it.
- **Chain sealing under the write lock is clean (Focus 2).** `seal_audit` (`store.rs:495`) runs after the merge.
  The merge always takes the file's log (`merge.rs`, `audit: theirs.audit.clone()`). The unmerged path uses
  `base.audit` (`store.rs:513`), so the chain cannot fork. Pending events survive failed writes and are cleared
  only in `written()`. The conflict/"theirs" logic in `own_changes` is correct and tested.
- **Canonical hash encoding** (`audit.rs:176`) is length-prefixed and independent of serde. Secret fields are
  stripped inside `chain` whatever the caller passes. Checked and saturating arithmetic covers every value read
  from the log, and a dedicated extreme-values test pins it (`audit.rs:843`).
- **Strict XML reader.** It refuses `<!DOCTYPE` anywhere (raw byte scan) and allows only the five predefined
  entities plus numeric references to XML `Char`s. Nesting is bounded for every element kind, the error list is
  capped, and BOM and line numbers are handled. Values are decoded by hand, not by quick-xml's unescaper. Unknown
  elements and attributes are errors. This is a solid answer to the hostile-input focus.
- **Export never carries secrets (Focus 3).** `sessions_xml.rs` writes only auth kinds and credential names.
  Dangling credential links write neither attribute, and escaping goes through `quick_xml::escape` plus explicit
  CR/LF/TAB references.
- **Import never confirms a target (Focus 4).** `import.rs` never touches bindings. `check_binding` compares the
  full binding (host, port, protocol, user, secret source, tunnel), and the `import_change_of_target_is_not_confirmed`
  and `new_session_with_credential_by_import_asks_on_connect` tests cover host-only and user-only changes. Secrets
  can never move between sessions, because `login()` only reuses the matched session's own `Auth`.
- **Restore keeps the newer chain (Focus 5).** `replace_content` (`store.rs:697`) keeps the log, and the restore
  goes through `write_back`, which is a normal merge whenever the file is not rolled back.
  `mark_survives_a_restore_on_another_pc` models the cross-PC case faithfully.
- **Import apply is well guarded.** The token binds file hash, revision, mode and scope. Apply re-plans against
  identical vault state, refuses `import.unsaved`, and needs a native confirmation that must match exactly the
  deletions and secret removals. The "import" note is bound to the touched record ids.
- **CSV export escapes formulas** (`audit_cmd.rs`, `cell`).
- **Ledger discipline.** Every Important finding raised in the task reviews was fixed and pinned by a test.

---

## Issues

### Critical (Must Fix)

**C1. Changing the vault's `vault_id` silently disables the audit chain check on every PC**
- File: `src-tauri/src/service.rs:743-746` (`audit_key`), `src-tauri/src/service.rs:753-765` (`check_audit`),
  `src-tauri/src/settings.rs:464-476` (`audit_mark`/`set_audit_mark` keyed by `mark_key(vault_id, path)`).
- What's wrong: the chain mark is looked up under `vault_id|canonical_path`. Someone with the master password can
  write a file that holds a rewritten or truncated log plus a new random `vault_id`. Every PC then takes it over
  (`refresh_from` copies `vault_id` wholesale; a merge takes `theirs.vault_id`). `check_audit` finds no mark under
  the new key, so `verify(log, None)` returns `Ok`, and the mark is set to the forged tip. No warning appears,
  nothing in the log records the id change, and the bindings move quietly (`follow_binding_scope`). The rollback
  mark avoids this by looking up by path (`mark_for_path`, `settings.rs:435`). The audit mark does not.
- Why it matters: the feature's only security claim is "deleting or rewriting entries this PC already saw is
  detected" (spec 9.4/12, CHANGELOG, README). An attacker with the master password is exactly the threat that
  claim addresses, and this bypass costs them one extra field. Unlike the accepted residual (a plausible forged
  prune that keeps ≥ 1,000 entries or removes only history older than 90 days), it hides everything, including the
  last minutes. Spec anti-goal: "Das Protokoll lässt sich unbemerkt kürzen oder umschreiben."
- Same root cause, legitimate case: on rollout day a colleague's conversion (`"|path"` → `"id|path"`) silently
  drops the mark, which turns the next check into a first contact.
- Fix: look the mark up by canonical path, as the rollback mark does (pick the mark with the highest `seq` among
  keys whose `path_of(k) == canonical`). Alternatively, carry the mark to the new key whenever `vault_id` changes
  (in `follow_vault_id` and on take-over) and drop the old key. Then a changed id with a rewritten log yields
  `MarkMissing`. Add a service test: PC A has a mark, a crafted file with a new `vault_id` and a rewritten log is
  taken over, and the warning must show. `forget_marks_of_path` already clears audit marks on re-create, so
  re-creating a vault at the same path stays clean.

### Important (Should Fix)

**I1. A crafted log can put `audit_status` into an endless loop, which freezes RAK on open and on every poll**
- File: `src-tauri/src/service.rs:167-175` (`audit_status`), `:192-205` (`break_acknowledged`), `:208-222`
  (`status_after`).
- What's wrong: the loop re-enters as long as `status_after` returns `Broken { at_seq }` and
  `break_acknowledged(log, at_seq, m.seq)` holds. Nothing forces `at_seq` to advance, and both helpers look the
  entry up with `position(|e| e.seq == at_seq)`, the *first* entry with that seq. A log like this one loops
  forever on any PC whose mark has `seq ≥ 3`, which is every PC that used the vault:
  1. seq 1, valid.
  2. seq 2, hash broken.
  3. seq 3, a forged `CheckAcknowledged` with found=broken, found_seq=2 and before_hash=hex(seq 1), correctly
     linked to entry 2.
  4. a second entry with seq 2, linked to entry 3.

  `verify` gives Broken{2}. The acknowledgement matches, so `status_after` runs and gives Broken{2} again at the
  duplicate, and the cycle repeats. `check_audit` runs under the service mutex in `vault_open`, `apply_refresh`
  and after every write, so the whole app hangs, and a restart hangs again on open.
- Why it matters: the Task 2 ruling requires that "a crafted vault must never panic RAK on open"; a permanent
  hang is the same failure. Only a PC without a mark escapes it.
- Fix: keep the last handled position (or `at_seq`) and stop with the current `Broken` status unless the next
  break lies strictly further on. Better still, work with positions instead of seq lookups. Add a test with a
  duplicate seq after an acknowledged break.

**I2. Once the log is at its limit, every save adds a `Pruned` entry, until up to half the log is pruning noise**
- File: `crates/rm-vault/src/store.rs:504-508` (`seal_audit`), `crates/rm-vault/src/audit.rs:330-349` (`prune`).
- What's wrong: `prune` runs on every write and removes exactly the overflow. At 50,000 entries the steady state
  of each save is: append k own entries, prune k + 1, append one `Pruned`. Each save therefore leaves one `Pruned`
  entry. With the typical k = 1, half of the retained entries end up being `Pruned` entries, which halves the
  effective history and fills the dialog and exports. Age pruning behaves the same way: after two years almost
  every save of an active team crosses the age boundary for some entry. Moving acknowledged breaks to the front
  this fast also makes the deferred "prune after acknowledge re-shows the warning" case more frequent.
- Why it matters: anyone who opens the change log after the second year sees mostly "Protokoll gekürzt" rows, and
  the configured 50,000 entries keep only about 25,000 real changes. The size measurement in the acceptance doc
  does not show this.
- Fix: prune in batches with hysteresis. By count: when `len > max_entries`, prune down to
  `max(MIN_ENTRIES, max_entries − max_entries/10)`. Never go below `MIN_ENTRIES`, or `verify`'s `big_enough` test
  starts raising false `MarkMissing` alarms. By age: prune only when the oldest entry is older than
  `max_age + 1 day`, or at most once per day (compare with the latest `Pruned.at_ms`). Add a store test that runs
  N saves at the cap and asserts the number of `Pruned` entries.

**I3. One PC with its clock set in the future silently wipes the team's audit history**
- File: `crates/rm-vault/src/audit.rs:333` (`by_age` uses the writer's `now_ms`), `store.rs:504-507`.
- What's wrong: age pruning trusts the local clock of whichever PC saves. Take a PC whose clock is years ahead
  (wrong BIOS year, a skewed VM, a typo in a manual time setting). Its next save removes every entry older than
  730 days *relative to its clock*, which can mean the whole history except the newest entry. On the other PCs
  `verify` accepts it: the anchor links, and `pruned.at_ms − mark.at_ms > 90 d` holds, because the `Pruned` entry
  carries the same future time. No warning appears anywhere, and the deletion travels to everyone through the
  shared file.
- Why it matters: the anti-goal says the log must not be shortened unnoticed, and this is accidental loss of
  shared data (the brief asks for "anything that can lose a teammate's data on the shared vault"). It needs no
  malice.
- Fix: limit age pruning to plausible clocks. For example, skip age pruning when `now` is ahead of the newest
  entry *already in the file* by more than `max_age_days`, or measure age against the newest file entry's time
  instead of the local `now`. Log the skipped prune, or show it as a status hint. Add a test with `now` far in the
  future: the log must stay intact.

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

## Ledger rulings: assessment

- Format-4 question only for files that already are team vaults (Task 4), and the accept-older sentence merged
  into the one native question: sound.
- Personal vaults convert silently to v4 (Task 3 ruling, from spec 8): consistent with the spec. The residual risk
  (a 1.1-style personal vault shared with a 1.4 colleague) is documented in the CHANGELOG team-upgrade box.
- Verify anchor rules (`ChainMark.at_ms`, `MIN_ENTRIES`/`MIN_AGE_DAYS`): correct as implemented. Note that I2's fix
  must not prune below `MIN_ENTRIES`, or the `big_enough` branch starts raising false alarms. I3 shows that
  `old_enough` trusts the pruning PC's clock.
- Import note bound to record ids, `import.unsaved`, native question for secret removal (Task 11): sound and
  well tested.
- Dangling credential writes neither attribute; the XML Char filter (Task 9): correct.
- XML comments allowed (Task 10): fine. The prescan's comment tracking is correct, because `<` cannot occur inside
  attribute values (`decode_value` rejects it).

## Recommendations

- Add a "hostile vault" test group in `service.rs` next to the existing extreme-values test in `audit.rs`: a
  changed `vault_id` (C1), duplicate seqs after an acknowledgement (I1), a future clock (I3). The current tests
  pin the honest paths well but barely cover crafted shared-file states at the service level.
- Run the 50,000-entry measurement again after the I2 fix, with 50 saves at the cap, and record the share of
  `Pruned` entries in the acceptance doc.
- Consider `cargo fmt --check` in `npm run check`.

## Declined to judge

- Retention defaults of 50,000 entries / 730 days and the 16.5 MiB file: user decision of 2026-12-02.
- The format-4 question is a page dialog, not a native one: it follows the 1.2 `upgrade_question` pattern, and
  the conversion weakens nothing (project rule: only deleting or weakening steps need `native_confirm`).
- Notes are exported in plain text: spec 10.3 lists `notes` explicitly, and spec 12 says the file is a network map.
- An insider forging a plausible prune: the confirmed honest limit (spec 9.4/12, Task 2 ruling).
- fr/es/it wording quality: a native-speaker review is already suggested to the user (ledger Task 6).
- Visual design of icons, colour contrast and the button position: implementer's choice under spec 5/7/11.
- Ctrl+Shift+B not acting while a terminal, RDP or VNC tab has focus: documented in the CHANGELOG, in line with
  Ctrl+L/T/W.
- Exactly what 1.4 shows when it meets a v4 file: verified in the ledger (Task 13 step 2), not re-checked here.

## Assessment

**Ready to merge?** With fixes

**Reasoning:** The format, merge, export and import paths are correct, and all five Review Focus cases hold as
pinned. The tamper-evidence of the audit log, though, can be switched off by rewriting `vault_id` (C1). A crafted
log can hang every PC (I1). Retention pruning on every save (I2) and on one wrong clock (I3) quietly degrades or
erases the shared history. All four are small, local fixes with clear tests.

Counts: Critical 1, Important 3, Minor 17.
