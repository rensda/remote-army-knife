# Change log (audit)

File → "Change log…" shows who changed what in the vault, and when.

- **What is recorded:** creating, changing, deleting and moving folders, sessions, credentials and known hosts; and vault events (master password changed, restore from backup, "Write my state back", switch to format 4, import, pruning of the log, "Warning seen"). A change lists the names of the changed fields and, for harmless fields, old → new (for example `host`). Passwords, keys and passphrases only appear as "changed", never with a value, hash or length.
- **Not recorded:** favourites, reading, unlocking, exports. Changes you took over from a colleague are not logged again; each entry comes from the PC that made the change.
- **Dialog:** columns for time, user@PC, action, kind, name and fields; filters for user and period, plus a text filter over names, users, actions and field names; export as CSV or JSON (the export follows the user and period filters, not the text filter).
- **History of one session:** right-click a session → "History…" shows only that session's entries, also those from before a rename; its export holds only that session.
- **Retention:** by default 730 days and 50,000 entries; older entries are pruned in batches (a tenth of the limit at a time), and each pruning is logged. The log never shrinks below 1,000 entries, and age counts from the team's newest entry, so one PC with a wrong clock cannot erase the history. "Retention…" in the dialog changes this; the minimum is 90 days and 1,000 entries. Lowering a limit asks in a window of RAK itself and is logged.
- **Integrity check:** the entries form a hash chain inside the encrypted vault. Each PC remembers the newest entry it has seen. If an entry this PC already saw is rewritten or deleted, the dialog and the status bar show a warning. The remembered mark does not move until you press "Warning seen" (confirmed in a window of RAK itself), which writes a "check acknowledged" entry. Each PC acknowledges for itself.
- **Honest limits:**
  - `user@PC` is self-reported by each RAK. It is not an identity check.
  - Anyone with the master password can forge new entries, or fake a plausible pruning (at least 1,000 entries remaining). What the check detects is deleting or rewriting entries that this PC has already seen.
  - It is a tool for traceability in a team that trusts each other, not proof in a dispute.
