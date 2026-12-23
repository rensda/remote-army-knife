//! Plan 9 and plan 10 acceptance, run against a real network share (opt-in):
//!
//! ```text
//! $env:RAK_SHARE_DIR = "\\localhost\C$\Claude Code\rak-test\Tresor-Freigabe"
//! cargo test --test shared_vault_share -- --ignored --nocapture --test-threads=1
//! ```
//!
//! macOS (share mounted in the Finder, e.g. via ⌘K `smb://server/share`):
//!
//! ```text
//! RAK_SHARE_DIR="/Volumes/share/rak-test/Tresor-Freigabe" \
//!   cargo test --test shared_vault_share -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Two independent RAK cores ("A" and "B", each with its own data folder, like two PCs)
//! share one vault on the SMB path and go through 11 steps: steps 1 to 8 of
//! `docs/superpowers/spikes/2026-11-29-plan9-acceptance.md` and steps 9 to 11 of plan 10
//! (`docs/superpowers/spikes/2026-11-30-plan10-acceptance.md`): a rollback over the share
//! that both clients refuse (9a) and a write-back repairs (9), a restore from a backup (10),
//! and the target question after a colleague changed a session's host (11). The dialogs
//! themselves are covered by the UI tests; this proves the core over a real share (write
//! lock, rename, change detection by size and modification time). The vault and its side
//! files are removed at the end.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use remote_manager_lib::dto::{AuthInput, AuthKind, PickDto, SessionInput, SessionOptionsDto};
use remote_manager_lib::service::VaultService;
use remote_manager_lib::vault_watch::{tick, Event};
use rm_vault::{FileStamp, KdfParams, Protocol, RecordKind, Side, UnlockedVault};

// Test values for this test only.
const MASTER: &str = "Abnahme-Test-1";
const MASTER_NEW: &str = "Abnahme-Test-2";

fn share_dir() -> PathBuf {
    PathBuf::from(std::env::var("RAK_SHARE_DIR").expect("RAK_SHARE_DIR = folder on the network share"))
}

fn input(name: &str, host: &str) -> SessionInput {
    SessionInput {
        id: None,
        folder_id: None,
        name: name.into(),
        protocol: Protocol::Ssh,
        host: host.into(),
        port: 22,
        username: Some("admin".into()),
        favorite: false,
        notes: String::new(),
        auth: AuthInput { kind: AuthKind::None, password: None, private_key: None, passphrase: None, credential_id: None },
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    }
}

fn edit(svc: &VaultService, id: &str, name: &str) -> SessionInput {
    let d = svc.session_get(id).unwrap();
    let mut i = input(name, &d.summary.host);
    i.id = Some(id.into());
    i
}

fn names(svc: &VaultService) -> Vec<String> {
    let mut n: Vec<String> = svc.tree().unwrap().sessions.into_iter().map(|s| s.name).collect();
    n.sort();
    n
}

fn version(path: &std::path::Path) -> u16 {
    let b = std::fs::read(path).unwrap();
    u16::from_le_bytes([b[8], b[9]])
}

/// Poll like the background thread until it reports something (at most `max`).
fn poll(svc: &Mutex<VaultService>, last_pw: &mut Option<FileStamp>, max: Duration) -> (Option<Event>, Duration) {
    let start = Instant::now();
    while start.elapsed() < max {
        if let Some(e) = tick(svc, last_pw) {
            return (Some(e), start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    (None, start.elapsed())
}

#[test]
#[ignore = "needs RAK_SHARE_DIR on a network share"]
fn acceptance_on_a_network_share() {
    let share = share_dir();
    let run = format!("abnahme-{}", std::process::id());
    let vault = share.join(format!("{run}.rmvault"));
    let local = tempfile::tempdir().unwrap();
    println!("vault: {}", vault.display());

    // A colleague's RAK 1.1 created the vault (format 1, no team id).
    {
        let mut v = UnlockedVault::create(&vault, MASTER, KdfParams::MIN).unwrap();
        v.save().unwrap();
    }
    assert_eq!(version(&vault), 1);

    let a = Mutex::new(VaultService::new(local.path().join("data-a"), Some(KdfParams::MIN)));
    let b = Mutex::new(VaultService::new(local.path().join("data-b"), Some(KdfParams::MIN)));
    let (mut pw_a, mut pw_b) = (None, None);
    a.lock().unwrap().vault_open(&vault, MASTER).unwrap();

    // 1. First save with 1.2 asks once; "Ja" converts to format 3.
    let err = a.lock().unwrap().session_save(input("web01", "web01")).unwrap_err();
    assert_eq!(err.code, "vault.upgrade_question");
    assert_eq!(version(&vault), 1, "nothing written before the answer");
    a.lock().unwrap().vault_team_upgrade(true).unwrap();
    assert_eq!(version(&vault), 3);
    assert_eq!(names(&a.lock().unwrap()), ["web01"]);
    println!("1 ok: upgrade question, file now format 3");

    // B opens the converted vault: no question.
    b.lock().unwrap().vault_open(&vault, MASTER).unwrap();
    let _ = poll(&b, &mut pw_b, Duration::from_millis(300));

    // 2. A new session from A appears at B within the poll interval.
    a.lock().unwrap().session_save(input("db01", "db01")).unwrap();
    let (event, took) = poll(&b, &mut pw_b, Duration::from_secs(10));
    assert!(matches!(event, Some(Event::Refreshed { by: Some(_), .. })), "{event:?}");
    assert_eq!(names(&b.lock().unwrap()), ["db01", "web01"]);
    println!("2 ok: B saw A's session after {took:?} of polling ({event:?})");

    let tree = a.lock().unwrap().tree().unwrap();
    let id_of = |n: &str| tree.sessions.iter().find(|s| s.name == n).unwrap().id.clone();
    let (web, db) = (id_of("web01"), id_of("db01"));

    // 3. Different sessions changed at the same time: both stay.
    let ia = edit(&a.lock().unwrap(), &web, "web01-A");
    let ib = edit(&b.lock().unwrap(), &db, "db01-B");
    a.lock().unwrap().session_save(ia).unwrap();
    b.lock().unwrap().session_save(ib).unwrap(); // B has not polled since: merged, no question
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    assert_eq!(names(&a.lock().unwrap()), ["db01-B", "web01-A"]);
    assert_eq!(names(&b.lock().unwrap()), ["db01-B", "web01-A"]);
    println!("3 ok: both changes kept, no question");

    // 4. Same session changed differently: conflict, resolved with a pick.
    let ia = edit(&a.lock().unwrap(), &web, "web01-von-A");
    let ib = edit(&b.lock().unwrap(), &web, "web01-von-B");
    a.lock().unwrap().session_save(ia).unwrap();
    let err = b.lock().unwrap().session_save(ib).unwrap_err();
    assert_eq!(err.code, "vault.merge_conflict");
    let conflicts = b.lock().unwrap().vault_conflicts();
    assert_eq!(conflicts.len(), 1);
    println!("4 conflict listed: {:?}", conflicts[0]);
    b.lock()
        .unwrap()
        .vault_resolve(vec![PickDto { kind: RecordKind::Session, key: conflicts[0].key.clone(), side: Side::Mine }])
        .unwrap();
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    assert_eq!(names(&a.lock().unwrap()), ["db01-B", "web01-von-B"]);
    println!("4 ok: conflict asked, B's pick saved, A sees it");

    // 5. B's editor shows db01, A changes it meanwhile: B is asked before overwriting.
    let shown = b.lock().unwrap().session_get(&db).unwrap();
    let ia = edit(&a.lock().unwrap(), &db, "db01-neu-A");
    a.lock().unwrap().session_save(ia).unwrap();
    let _ = poll(&b, &mut pw_b, Duration::from_secs(10));
    let form = |overwrite: bool| {
        let mut f = edit(&b.lock().unwrap(), &db, "db01-Formular-B");
        f.base_modified_ms = Some(shown.modified_ms);
        f.overwrite = overwrite;
        f
    };
    let first = form(false);
    let err = b.lock().unwrap().session_save(first).unwrap_err();
    assert_eq!(err.code, "session.changed_elsewhere");
    let second = form(true);
    b.lock().unwrap().session_save(second).unwrap();
    println!("5 ok: open form asked before overwriting ({:?})", err.who);

    // 6. Favorite and zoom are personal: the shared file does not change, B sees nothing.
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    let before = std::fs::read(&vault).unwrap();
    a.lock().unwrap().session_set_favorite(&db, true).unwrap();
    a.lock().unwrap().session_set_font_size(&db, 20).unwrap();
    assert_eq!(std::fs::read(&vault).unwrap(), before, "shared file unchanged");
    let fav_a = a.lock().unwrap().tree().unwrap().sessions.iter().find(|s| s.id == db).unwrap().favorite;
    let fav_b = b.lock().unwrap().tree().unwrap().sessions.iter().find(|s| s.id == db).unwrap().favorite;
    assert!(fav_a && !fav_b);
    assert_eq!(a.lock().unwrap().session_get(&db).unwrap().personal.font_size, Some(20));
    assert_eq!(b.lock().unwrap().session_get(&db).unwrap().personal.font_size, None);
    println!("6 ok: favorite and zoom personal, file untouched");

    // Write lock over the share: while a colleague holds it, B waits and then reports busy.
    {
        let held = rm_vault::writelock::acquire(&vault, "kollege@pc2", Duration::from_secs(5)).unwrap();
        let start = Instant::now();
        let ib = edit(&b.lock().unwrap(), &web, "web01-waehrend-Sperre");
        let err = b.lock().unwrap().session_save(ib).unwrap_err();
        assert_eq!(err.code, "vault.busy");
        assert_eq!(err.who.as_deref(), Some("kollege@pc2"));
        println!("lock ok: busy after {:?}, holder {:?}", start.elapsed(), err.who);
        drop(held);
    }
    b.lock().unwrap().vault_save().unwrap();
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    assert!(names(&a.lock().unwrap()).contains(&"web01-waehrend-Sperre".to_string()));
    println!("lock ok: retry after release saved the kept change");

    // 7. A changes the master password: B is told once and reopens with the new one.
    a.lock().unwrap().vault_change_password(MASTER, MASTER_NEW).unwrap();
    let (event, _) = poll(&b, &mut pw_b, Duration::from_secs(10));
    assert_eq!(event, Some(Event::PasswordChanged));
    let (again, _) = poll(&b, &mut pw_b, Duration::from_secs(2));
    assert_eq!(again, None, "reported once");
    b.lock().unwrap().vault_reopen(MASTER_NEW).unwrap();
    assert_eq!(names(&b.lock().unwrap()), names(&a.lock().unwrap()));
    println!("7 ok: password change reported once, reopen with the new password");

    // 9. Plan 10 (H1): the file is put back to its previous state (here: `.bak` copied over
    // it, as a restored NAS snapshot would). Both clients refuse it; "Meinen Stand
    // zurückschreiben" repairs it and the other client then takes the file.
    a.lock().unwrap().session_save(input("rueck-1", "rueck-1")).unwrap();
    a.lock().unwrap().session_save(input("rueck-2", "rueck-2")).unwrap();
    let (event, _) = poll(&b, &mut pw_b, Duration::from_secs(10));
    assert!(matches!(event, Some(Event::Refreshed { .. })), "B saw the newest state (its mark): {event:?}");
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    let newest = names(&a.lock().unwrap());
    assert_eq!(names(&b.lock().unwrap()), newest);
    std::fs::copy(rm_vault::store::bak_path(&vault), &vault).unwrap();
    let (event, _) = poll(&a, &mut pw_a, Duration::from_secs(10));
    let Some(Event::RolledBack { file, mark }) = event else { panic!("A reports the rollback on refresh: {event:?}") };
    assert!(file < mark, "file {file} below mark {mark}");
    let err = a.lock().unwrap().session_save(input("nicht-speichern", "x")).unwrap_err();
    assert_eq!(err.code, "vault.rolled_back", "A is refused on save too");
    b.lock().unwrap().vault_lock();
    let err = b.lock().unwrap().vault_open(&vault, MASTER_NEW).unwrap_err();
    assert_eq!((err.code.as_str(), err.other_key), ("vault.rolled_back", Some(false)), "B reports it on open");
    println!("9a ok: both clients refuse the old file (file {file}, mark {mark})");
    a.lock().unwrap().vault_write_back().unwrap();
    pw_b = None;
    b.lock().unwrap().vault_open(&vault, MASTER_NEW).unwrap();
    assert!(!a.lock().unwrap().vault_status().unsaved);
    assert!(names(&a.lock().unwrap()).contains(&"nicht-speichern".to_string()), "A's state is written back");
    assert_eq!(names(&b.lock().unwrap()), names(&a.lock().unwrap()), "B accepts the written-back file");
    println!("9 ok: write-back repaired the file, B opens it");

    // 10. Restore from a backup (service level: the pick and the confirmation are the two
    // steps behind the native dialogs). The other client takes it as the newest state.
    let backup = local.path().join("sicherung.rmvault");
    a.lock().unwrap().vault_export(&backup).unwrap();
    let kept = names(&a.lock().unwrap());
    a.lock().unwrap().session_save(input("nach-sicherung", "nach-sicherung")).unwrap();
    let info = a.lock().unwrap().vault_restore_pick(&backup, MASTER_NEW).unwrap();
    assert_eq!(info.sessions, kept.len());
    assert!(names(&a.lock().unwrap()).contains(&"nach-sicherung".to_string()), "nothing changed by the pick");
    let before = revision(&vault);
    a.lock().unwrap().vault_restore_confirm().unwrap();
    assert_eq!(names(&a.lock().unwrap()), kept);
    assert!(revision(&vault) > before, "written above the older revision");
    let (event, _) = poll(&b, &mut pw_b, Duration::from_secs(10));
    assert!(matches!(event, Some(Event::Refreshed { .. })), "B takes the restore, no rollback: {event:?}");
    assert_eq!(names(&b.lock().unwrap()), kept);
    println!("10 ok: restored from the backup, B follows");

    // 11. Plan 10 (M5): B changes the host of a session with a stored password. A's connect
    // is asked about the new target; after A confirmed it, it is not asked again.
    let with_pw = |svc: &VaultService, id: Option<&str>, host: &str| {
        let mut i = id.map(|id| edit(svc, id, "ziel")).unwrap_or_else(|| input("ziel", host));
        i.host = host.into();
        i.auth = AuthInput {
            kind: AuthKind::Password,
            password: id.is_none().then(|| "geheim-1".into()),
            private_key: None,
            passphrase: None,
            credential_id: None,
        };
        i
    };
    let first = with_pw(&a.lock().unwrap(), None, "ziel-alt.example");
    let ziel = a.lock().unwrap().session_save(first).unwrap();
    assert!(a.lock().unwrap().connect_params(&ziel, 80, 24, false).is_ok(), "A's own save confirmed the target");
    let _ = poll(&b, &mut pw_b, Duration::from_secs(10));
    let changed = with_pw(&b.lock().unwrap(), Some(&ziel), "ziel-neu.example");
    b.lock().unwrap().session_save(changed).unwrap();
    let _ = poll(&a, &mut pw_a, Duration::from_secs(10));
    let err = a.lock().unwrap().connect_params(&ziel, 80, 24, false).unwrap_err();
    assert_eq!(err.code, "session.target_unconfirmed");
    let asked = err.target.expect("by, old, new, token");
    assert_eq!(asked.old.as_ref().map(|t| t.host.as_str()), Some("ziel-alt.example"));
    assert_eq!(asked.new.host, "ziel-neu.example");
    println!("11a ok: target question by {:?}: {:?} -> {}", asked.by, asked.old.map(|t| t.host), asked.new.host);
    a.lock().unwrap().session_confirm_target(&ziel, &asked.token).unwrap();
    assert!(a.lock().unwrap().connect_params(&ziel, 80, 24, false).is_ok(), "confirmed: not asked again");
    println!("11 ok: confirmed target is not asked again");

    // 8. RAK 1.1 knows formats up to 2 and refuses this file.
    assert_eq!(version(&vault), 3);
    println!("8 ok: file format 3 (RAK 1.1 reads up to 2)");

    a.lock().unwrap().vault_lock();
    b.lock().unwrap().vault_lock();
    for suffix in ["", ".bak", ".lock", ".writing"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", vault.display()));
    }
    let leftovers: Vec<String> = std::fs::read_dir(&share)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&run))
        .collect();
    assert!(leftovers.is_empty(), "nothing left on the share: {leftovers:?}");
}

/// The revision in the file's header.
fn revision(path: &std::path::Path) -> u64 {
    rm_vault::peek(&std::fs::read(path).unwrap()).unwrap().revision
}
