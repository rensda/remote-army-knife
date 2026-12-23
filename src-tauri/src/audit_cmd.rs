//! Audit log commands (plan 13): listing, filtering, export (CSV, JSON) and the retention
//! policy. The Tauri wrappers are in `commands/audit.rs`; the vault itself is read and written
//! through [`VaultService`].

use rm_vault::audit::{self, AuditEntry, AuditPolicy, MIN_AGE_DAYS, MIN_ENTRIES};

use crate::dto::{AuditEntryDto, AuditFilter, AuditPolicyDto, CommandError};
use crate::service::VaultService;

type Res<T> = Result<T, CommandError>;

/// Whether `e` passes `f`.
fn matches(e: &AuditEntry, f: &AuditFilter) -> bool {
    f.who.as_ref().is_none_or(|w| &e.who == w)
        && f.from_ms.is_none_or(|t| e.at_ms >= t)
        && f.to_ms.is_none_or(|t| e.at_ms <= t)
        && f.record.as_ref().is_none_or(|r| e.record.is_some_and(|id| id.to_string().eq_ignore_ascii_case(r.trim())))
}

/// The entries of `log` that pass `f`, newest first.
pub fn list(log: &[AuditEntry], f: &AuditFilter) -> Vec<AuditEntryDto> {
    log.iter().rev().filter(|e| matches(e, f)).map(AuditEntryDto::of).collect()
}

/// The distinct writers in `log`, sorted, for the filter.
pub fn who(log: &[AuditEntry]) -> Vec<String> {
    let mut names: Vec<String> = log.iter().map(|e| e.who.clone()).collect();
    names.sort();
    names.dedup();
    names
}

/// `ms` since the epoch as `2026-12-01T10:00:00Z` (UTC, whole seconds).
pub fn iso_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from the day number (proleptic Gregorian, after H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// One CSV field (`;` separated, RFC 4180 quoting). Entries carry names a user chose, so
/// nothing in it may start a cell that a spreadsheet reads as a formula (`=`, `+`, `-`, `@`,
/// or their full-width forms, which some versions of Excel may take for them): a `'` goes before
/// it. Also inside the field: where the system's list separator is a comma, Excel splits there
/// too, and our quotes are then plain text. A control character becomes a space: a line break
/// or tab would start a cell as well, and LibreOffice drops a NUL in front of a formula. The
/// JSON export keeps the values exactly.
fn cell(s: &str) -> String {
    let mut safe = String::with_capacity(s.len());
    // Whether `c` may be the first character of a cell, not counting spaces and quotes.
    let mut first = true;
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if first && matches!(c, '=' | '+' | '-' | '@' | '\u{FF1D}' | '\u{FF0B}' | '\u{FF0D}' | '\u{FF20}') {
            safe.push('\'');
        }
        first = matches!(c, ',' | ';') || (first && matches!(c, ' ' | '"'));
        safe.push(c);
    }
    if safe.contains([';', '"']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

/// `field: old → new` for each changed field, joined with `, `. A secret field reads
/// `field: <changed>`; its values (there are none in the log) are never looked at.
fn fields_text(e: &AuditEntryDto, changed: &str) -> String {
    let side = |v: &Option<String>| v.clone().unwrap_or_else(|| "–".to_string());
    e.fields
        .iter()
        .map(
            |f| {
                if f.secret {
                    format!("{}: {changed}", f.field)
                } else {
                    format!("{}: {} → {}", f.field, side(&f.old), side(&f.new))
                }
            },
        )
        .collect::<Vec<_>>()
        .join(", ")
}

/// The export as CSV: UTF-8 with a BOM (Excel), `;` separated, header
/// `time_utc;who;action;kind;name;fields;note;seq;hash`. `german`: the word for a changed
/// secret is "geändert", else "changed".
pub fn to_csv(entries: &[AuditEntryDto], german: bool) -> Vec<u8> {
    let changed = if german { "geändert" } else { "changed" };
    let mut out = String::from("\u{feff}time_utc;who;action;kind;name;fields;note;seq;hash\r\n");
    for e in entries {
        let row = [
            iso_utc(e.at_ms),
            e.who.clone(),
            format!("{:?}", e.action),
            format!("{:?}", e.kind),
            e.name.clone(),
            fields_text(e, changed),
            e.note.clone().unwrap_or_default(),
            e.seq.to_string(),
            e.hash.clone(),
        ];
        out.push_str(&row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(";"));
        out.push_str("\r\n");
    }
    out.into_bytes()
}

/// The export as JSON: an array of [`AuditEntryDto`].
pub fn to_json(entries: &[AuditEntryDto]) -> Res<Vec<u8>> {
    serde_json::to_vec_pretty(entries).map_err(|_| CommandError::invalid())
}

/// The bytes of an export in `format` (`"csv"` or `"json"`); anything else is `input.invalid`.
/// The CSV says "geändert" when the app's language is German, else "changed".
pub fn export_bytes(svc: &VaultService, filter: &AuditFilter, format: &str) -> Res<Vec<u8>> {
    let entries = svc.audit_list(filter)?;
    match format {
        "csv" => {
            let german = svc.settings_get().language.as_deref().is_some_and(|l| l.to_ascii_lowercase().starts_with("de"));
            Ok(to_csv(&entries, german))
        }
        "json" => to_json(&entries),
        _ => Err(CommandError::invalid()),
    }
}

/// The retention in force, with the lowest values it may be set to.
pub fn policy_dto(p: &AuditPolicy) -> AuditPolicyDto {
    AuditPolicyDto {
        max_age_days: p.max_age_days,
        max_entries: p.max_entries,
        min_age_days: MIN_AGE_DAYS,
        min_entries: MIN_ENTRIES,
        modified_ms: p.modified_ms,
        modified_by: p.modified_by.clone(),
    }
}

/// Values below the minimums are `input.invalid`.
pub fn check_policy(max_age_days: u32, max_entries: u32) -> Res<()> {
    if max_age_days < MIN_AGE_DAYS || max_entries < MIN_ENTRIES {
        return Err(CommandError::invalid());
    }
    Ok(())
}

/// How many entries the retention `new` would remove from `log` when `writer` saves at
/// `now_ms` (as [`audit::seal`] prunes: in batches, never below the minimum).
pub fn would_go(log: &[AuditEntry], new: &AuditPolicy, writer: &str, now_ms: i64) -> usize {
    let mut copy = log.to_vec();
    audit::prune(&mut copy, new, audit::age_reference(log, writer, now_ms));
    log.len().saturating_sub(copy.len())
}

/// Text of the core's own question before a retention is lowered: German and English
/// (the UI language is not known to the core).
pub fn policy_question(going: usize, max_age_days: u32, max_entries: u32) -> String {
    format!(
        "Die Aufbewahrung des Änderungsprotokolls wird verkürzt (höchstens {max_age_days} Tage, {max_entries} Einträge). \
         Dadurch werden jetzt {going} Einträge unwiderruflich gelöscht, für alle, die diesen Tresor nutzen.\n\n\
         The change log retention is shortened (at most {max_age_days} days, {max_entries} entries). \
         This permanently deletes {going} entries now, for everyone who uses this vault."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_vault::audit::{chain, plain, AuditAction, AuditKind, FieldChange, PendingEntry};
    use rm_vault::Uuid;

    fn pend(name: &str, record: u128, fields: Vec<FieldChange>) -> PendingEntry {
        PendingEntry {
            action: AuditAction::Changed,
            kind: AuditKind::Session,
            record: Some(Uuid::from_u128(record)),
            name: name.into(),
            fields,
            note: None,
        }
    }

    /// Entries at t = 1000, 2000, 3000, 4000 by alice, bob, alice, bob.
    fn sample() -> Vec<AuditEntry> {
        let mut log = Vec::new();
        chain(&mut log, vec![pend("a", 1, vec![])], "alice", 1000);
        chain(&mut log, vec![pend("b", 2, vec![])], "bob", 2000);
        chain(&mut log, vec![pend("c", 1, vec![])], "alice", 3000);
        chain(&mut log, vec![pend("d", 2, vec![])], "bob", 4000);
        log
    }

    fn names(v: &[AuditEntryDto]) -> Vec<&str> {
        v.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn list_filters_by_who_period_and_record() {
        let log = sample();
        assert_eq!(names(&list(&log, &AuditFilter::default())), ["d", "c", "b", "a"], "newest first");
        let f = |who: Option<&str>, from, to, record: Option<u128>| AuditFilter {
            who: who.map(String::from),
            from_ms: from,
            to_ms: to,
            record: record.map(|r| Uuid::from_u128(r).to_string()),
        };
        assert_eq!(names(&list(&log, &f(Some("alice"), None, None, None))), ["c", "a"]);
        assert_eq!(names(&list(&log, &f(None, Some(2000), Some(3000), None))), ["c", "b"], "both ends included");
        assert_eq!(names(&list(&log, &f(None, None, None, Some(2)))), ["d", "b"]);
        assert_eq!(names(&list(&log, &f(Some("bob"), Some(3000), None, Some(2)))), ["d"]);
        assert!(list(&log, &f(Some("nobody"), None, None, None)).is_empty());
        let dto = &list(&log, &AuditFilter::default())[3];
        assert_eq!((dto.prev.as_str(), dto.hash.len(), dto.at_ms), ("0".repeat(64).as_str(), 64, 1000));
        assert_eq!(who(&log), ["alice", "bob"]);
    }

    #[test]
    fn audit_list_filters_by_record() {
        // Session 7 is renamed twice; the record id, not the name, ties its entries together.
        let mut log = Vec::new();
        chain(&mut log, vec![pend("old", 7, vec![])], "alice", 1000);
        chain(&mut log, vec![pend("other", 8, vec![])], "alice", 2000);
        chain(&mut log, vec![pend("renamed", 7, vec![plain("name", Some("old".into()), Some("renamed".into()))])], "bob", 3000);
        chain(&mut log, vec![PendingEntry { record: None, ..pend("vault", 0, vec![]) }], "bob", 4000);
        let id = Uuid::from_u128(7).to_string();
        let f = |record: String| AuditFilter { record: Some(record), ..AuditFilter::default() };
        assert_eq!(names(&list(&log, &f(id.clone()))), ["renamed", "old"]);
        assert_eq!(names(&list(&log, &f(format!("  {}  ", id.to_uppercase())))), ["renamed", "old"], "trimmed, case-insensitive");
        assert!(list(&log, &f(Uuid::from_u128(99).to_string())).is_empty());
        assert!(list(&log, &f("not-an-id".into())).is_empty());
        // The export is built from the same list, so it holds the same rows.
        let json: serde_json::Value = serde_json::from_slice(&to_json(&list(&log, &f(id))).unwrap()).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 2);
    }

    fn dto_of(e: PendingEntry, who: &str, at: i64) -> AuditEntryDto {
        let mut log = Vec::new();
        chain(&mut log, vec![e], who, at);
        AuditEntryDto::of(&log[0])
    }

    #[test]
    fn dto_json_carries_no_values_of_secret_fields() {
        // A crafted vault can store values on a secret field (the chain only strips its own).
        let mut log = Vec::new();
        chain(&mut log, vec![pend("web", 1, vec![plain("host", Some("a".into()), Some("b".into()))])], "alice", 1);
        let mut e = log[0].clone();
        e.fields.push(FieldChange {
            field: "password".into(),
            old: Some("OLD-SECRET".into()),
            new: Some("NEW-SECRET".into()),
            secret: true,
        });
        let json = serde_json::to_string(&AuditEntryDto::of(&e)).unwrap();
        assert!(!json.contains("SECRET"), "{json}");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["fields"][1], serde_json::json!({ "field": "password", "old": null, "new": null, "secret": true }));
        assert_eq!(v["fields"][0]["new"], "b", "plain fields keep their values");
    }

    #[test]
    fn csv_quotes_and_never_contains_secret_values() {
        let mut e = pend(
            "Server; \"Prod\"\nzwei",
            1,
            vec![plain("host", Some("a".into()), Some("b".into())), FieldChange::secret("password")],
        );
        // A secret field never carries values; even a forged one is not printed.
        e.fields[1].old = Some("TOPSECRET".into());
        let d = dto_of(e, "alice", 1_700_000_000_000);
        let csv = String::from_utf8(to_csv(std::slice::from_ref(&d), true)).unwrap();
        assert!(csv.starts_with("\u{feff}time_utc;who;action;kind;name;fields;note;seq;hash\r\n"));
        assert!(csv.contains("2023-11-14T22:13:20Z;alice;Changed;Session;"));
        assert!(csv.contains("\"Server; \"\"Prod\"\" zwei\""), "{csv}");
        assert!(csv.contains("host: a → b, password: geändert"), "{csv}");
        assert!(!csv.contains("TOPSECRET"));
        let en = String::from_utf8(to_csv(&[d], false)).unwrap();
        assert!(en.contains("password: changed"));
    }

    #[test]
    fn csv_neutralises_formula_prefixes() {
        for bad in ["=1+1", "+cmd", "-2", "@SUM(A1)"] {
            let d = dto_of(pend(bad, 1, vec![]), "alice", 0);
            let csv = String::from_utf8(to_csv(&[d], false)).unwrap();
            assert!(csv.contains(&format!(";'{bad};")), "{bad:?}: {csv:?}");
        }
        // A leading CR or tab becomes a space: the formula behind it is still found.
        assert_eq!(cell("\rx"), " x");
        assert_eq!(cell("\r=x"), " '=x");
        assert_eq!(cell("\t=x"), " '=x");
        // The author is a name too.
        let d = dto_of(pend("ok", 1, vec![]), "=evil", 0);
        assert!(String::from_utf8(to_csv(&[d], false)).unwrap().contains(";'=evil;"));
        assert_eq!(cell("plain"), "plain");
    }

    /// A spreadsheet may split at commas (Excel with a comma as list separator) and take the
    /// quotes we write as text, so no part of a value may start a cell with a formula.
    #[test]
    fn csv_neutralises_formulas_after_a_separator() {
        for (value, want) in [
            ("x,=1+1", "x,'=1+1"),
            ("x, =1+1", "x, '=1+1"),
            ("x,,@SUM(A1)", "x,,'@SUM(A1)"),
            ("x\n=1+1", "x =1+1"),
            ("x\r\n+1", "x  +1"),
            ("x\t-1", "x -1"),
            (" =1+1", " '=1+1"),
            ("x;=1+1", "\"x;'=1+1\""),
            ("x,\"=1+1\"", "\"x,\"\"'=1+1\"\"\""),
        ] {
            assert_eq!(cell(value), want, "{value:?}");
        }
        // Read back with a comma as separator, no cell starts with a formula.
        let d = dto_of(pend("x,=HYPERLINK(A1)\n=2", 1, vec![plain("host", Some("a".into()), Some("b,+1".into()))]), "a,@b", 0);
        let csv = String::from_utf8(to_csv(&[d], false)).unwrap();
        for line in csv.lines() {
            for part in line.split([',', ';']) {
                assert!(!part.trim_start_matches([' ', '"']).starts_with(['=', '+', '-', '@']), "{part:?} in {csv:?}");
            }
        }
        // LibreOffice drops a NUL and reads the formula behind it, with any separator.
        for (value, want) in [("\0=1+1", " '=1+1"), ("x,\0=1+1", "x, '=1+1"), ("\u{1b}\u{85}@A1", "  '@A1"), ("a\0b", "a b")] {
            assert_eq!(cell(value), want, "{value:?}");
        }
        // Full-width signs: some versions of Excel may take them for the ASCII ones.
        for sign in ['\u{FF1D}', '\u{FF0B}', '\u{FF0D}', '\u{FF20}'] {
            assert_eq!(cell(&format!("{sign}1,{sign}2")), format!("'{sign}1,'{sign}2"));
        }
        for plain in ["10.0.0.1", "a-b", "a = b", "user@pc", "x, y", "a,b-c"] {
            assert_eq!(cell(plain), plain);
        }
    }

    #[test]
    fn json_export_is_array_of_dtos() {
        let log = sample();
        let dtos = list(&log, &AuditFilter { who: Some("alice".into()), ..AuditFilter::default() });
        let v: serde_json::Value = serde_json::from_slice(&to_json(&dtos).unwrap()).unwrap();
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["seq"], 3);
        assert_eq!(arr[0]["atMs"], 3000);
        assert_eq!(arr[0]["action"], "Changed");
        assert_eq!(arr[0]["hash"].as_str().unwrap().len(), 64);
        assert_eq!(arr[0]["prev"], dtos[0].prev);
    }

    #[test]
    fn iso_utc_formats_known_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_764_590_400_000), "2025-12-01T12:00:00Z");
        assert_eq!(iso_utc(-1000), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn minimums_and_would_go() {
        assert!(check_policy(90, 1000).is_ok());
        assert_eq!(check_policy(89, 1000).unwrap_err().code, "input.invalid");
        assert_eq!(check_policy(90, 999).unwrap_err().code, "input.invalid");
        let p = AuditPolicy { max_age_days: 730, max_entries: 2_000, modified_ms: 0, modified_by: None };
        assert_eq!(would_go(&sample(), &p, "alice", 5000), 0, "never below the minimum");
        let mut log = Vec::new();
        chain(&mut log, (0..2_001).map(|i| pend("x", i, vec![])).collect(), "bob", 1000);
        assert_eq!(would_go(&log, &p, "alice", 5000), 201, "down to 90 % of the limit");
        assert_eq!(log.len(), 2_001, "the log itself is untouched");
        let year = 365 * 86_400_000;
        let aged = AuditPolicy { max_age_days: 90, max_entries: 50_000, ..p };
        assert_eq!(would_go(&log, &aged, "alice", 10 * year), 0, "age counts from bob's newest entry");
        assert_eq!(would_go(&log, &aged, "bob", 10 * year), 0);
    }
}
