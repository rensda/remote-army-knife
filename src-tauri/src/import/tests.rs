use super::*;
use crate::commands::import_answer;
use crate::dto::*;
use crate::service::VaultService;
use rm_vault::audit::AuditAction;
use rm_vault::{Auth, Credential, Folder, KdfParams, Protocol, Secret, Session, SessionOptions};
use std::path::Path;

struct Fx {
    _dir: tempfile::TempDir,
    svc: VaultService,
}

/// A team vault created by this version (format 4: no question on save).
fn fx() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
    svc.vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
    Fx { _dir: dir, svc }
}

fn auth(kind: AuthKind) -> AuthInput {
    AuthInput { kind, password: None, private_key: None, passphrase: None, credential_id: None }
}

fn pw(p: &str) -> AuthInput {
    AuthInput { kind: AuthKind::Password, password: Some(p.into()), private_key: None, passphrase: None, credential_id: None }
}

impl Fx {
    fn folder(&mut self, parent: Option<&str>, name: &str) -> String {
        self.svc.folder_save(None, parent.map(Into::into), name.into(), None, None).unwrap()
    }

    fn session(&mut self, folder: Option<&str>, name: &str, host: &str, auth: AuthInput) -> String {
        let input = SessionInput {
            id: None,
            folder_id: folder.map(Into::into),
            name: name.into(),
            protocol: Protocol::Ssh,
            host: host.into(),
            port: 22,
            username: Some("admin".into()),
            favorite: false,
            notes: String::new(),
            auth,
            options: SessionOptionsDto::default(),
            base_modified_ms: None,
            overwrite: false,
            shown: None,
            picked_jump: None,
        };
        self.svc.session_save(input).unwrap()
    }

    fn credential(&mut self, name: &str) -> String {
        let input = CredentialInput {
            id: None,
            name: name.into(),
            username: "netadmin".into(),
            password: Some("cred-pw".into()),
            notes: String::new(),
            allow_duplicate: true,
            base_modified_ms: None,
            overwrite: false,
        };
        match self.svc.credential_save(input).unwrap() {
            CredentialSaveResult::Saved { id } => id,
            other => panic!("{other:?}"),
        }
    }

    fn preview(&mut self, xml: &str, mode: ImportMode, scope: Option<&str>) -> ImportPreviewDto {
        self.svc.sessions_import_preview(Path::new("import.xml"), xml.as_bytes(), mode, scope).unwrap()
    }

    /// Preview and apply, confirming whatever the preview deletes.
    fn import(&mut self, xml: &str, mode: ImportMode, scope: Option<&str>) -> ImportResultDto {
        let p = self.preview(xml, mode, scope);
        assert!(p.errors.is_empty(), "{:?}", p.errors);
        let asked = self.svc.sessions_import_confirmation(&p.token, xml.as_bytes()).unwrap();
        assert_eq!(asked.deleted, p.deleted);
        self.svc.sessions_import_apply(&p.token, xml.as_bytes(), &asked).unwrap()
    }

    fn tree(&self) -> TreeDto {
        self.svc.tree().unwrap()
    }

    fn by_name(&self, name: &str) -> Vec<SessionSummary> {
        self.tree().sessions.into_iter().filter(|s| s.name == name).collect()
    }

    fn one(&self, name: &str) -> SessionSummary {
        let mut v = self.by_name(name);
        assert_eq!(v.len(), 1, "{name}");
        v.remove(0)
    }

    fn folder_named(&self, name: &str) -> Option<FolderDto> {
        self.tree().folders.into_iter().find(|f| f.name == name)
    }
}

fn doc(body: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rak-sessions version=\"1\">\n{body}</rak-sessions>\n")
}

fn keys(notes: &[ImportNoteDto]) -> Vec<(u32, &str)> {
    notes.iter().map(|n| (n.line, n.key.as_str())).collect()
}

#[test]
fn match_by_id_survives_rename_and_move() {
    let mut f = fx();
    let a = f.folder(None, "A");
    let b = f.folder(None, "B");
    let s = f.session(Some(&a), "web", "web.example", auth(AuthKind::None));
    let xml = doc(&format!(
        "  <folder id=\"{a}\" name=\"A\"/>\n  <folder id=\"{b}\" name=\"B neu\">\n    \
         <session id=\"{s}\" name=\"web2\" protocol=\"ssh\" host=\"web.example\" port=\"22\" user=\"admin\" auth=\"none\"/>\n  \
         </folder>\n"
    ));
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!((p.created, p.changed, p.unchanged), (0, 2, 1), "{p:?}");
    let web = p.changes.iter().find(|c| c.name == "web2").unwrap();
    assert_eq!(web.fields, ["name", "folder"]);
    f.import(&xml, ImportMode::Merge, None);
    let web = f.one("web2");
    assert_eq!((web.id.as_str(), web.folder_id.as_deref()), (s.as_str(), Some(b.as_str())));
    assert_eq!(f.folder_named("B neu").unwrap().id, b);
    assert_eq!(f.tree().sessions.len(), 1);
}

#[test]
fn match_by_path_and_name_without_id() {
    let mut f = fx();
    let k = f.folder(None, "Kunden");
    let sub = f.folder(Some(&k), "Wien");
    let s = f.session(Some(&sub), "core-sw01", "10.0.0.1", auth(AuthKind::None));
    let other = f.session(None, "core-sw01", "10.9.9.9", auth(AuthKind::None));
    let xml = doc("  <folder name=\"Kunden\">\n    <folder name=\"Wien\">\n      \
         <session name=\"core-sw01\" protocol=\"ssh\" host=\"10.0.0.2\" user=\"admin\"/>\n    </folder>\n  </folder>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!((p.created, p.changed), (0, 1), "{p:?}");
    assert_eq!(p.changes[0].fields, ["host"]);
    f.import(&xml, ImportMode::Merge, None);
    let sessions = f.tree().sessions;
    assert_eq!(sessions.len(), 2);
    let moved = sessions.iter().find(|x| x.id == s).unwrap();
    assert_eq!((moved.host.as_str(), moved.folder_id.as_deref()), ("10.0.0.2", Some(sub.as_str())));
    assert_eq!(sessions.iter().find(|x| x.id == other).unwrap().host, "10.9.9.9");
    assert_eq!(f.tree().folders.len(), 2, "no folder created");
}

#[test]
fn ambiguous_path_name_creates_new() {
    let mut f = fx();
    f.session(None, "web", "a.example", auth(AuthKind::None));
    f.session(None, "web", "b.example", auth(AuthKind::None));
    let xml = doc("  <session name=\"web\" protocol=\"ssh\" host=\"c.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!((p.created, p.changed, p.unchanged), (1, 0, 0), "{p:?}");
    f.import(&xml, ImportMode::Merge, None);
    let hosts: Vec<String> = f.by_name("web").into_iter().map(|s| s.host).collect();
    assert_eq!(hosts.len(), 3);
    assert!(hosts.contains(&"c.example".to_string()));
}

#[test]
fn missing_auth_keeps_stored_password() {
    let mut f = fx();
    let s = f.session(None, "fw01", "10.1.0.254", pw("geheim"));
    let xml =
        doc(&format!("  <session id=\"{s}\" name=\"fw01\" protocol=\"ssh\" host=\"10.1.0.254\" user=\"admin\" notes=\"neu\"/>\n"));
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    assert_eq!(p.changes[0].fields, ["notes"]);
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.svc.reveal_secret(&s, SecretField::Password).unwrap().expose(), "geheim");
    // auth="password" on a session that has one keeps it as well
    let xml = doc(&format!(
        "  <session id=\"{s}\" name=\"fw01\" protocol=\"ssh\" host=\"10.1.0.254\" user=\"admin\" auth=\"password\"/>\n"
    ));
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.svc.reveal_secret(&s, SecretField::Password).unwrap().expose(), "geheim");
    assert_eq!(f.svc.session_get(&s).unwrap().notes, "", "a missing notes attribute means empty");
}

#[test]
fn auth_none_removes_password_with_warning() {
    let mut f = fx();
    let s = f.session(None, "fw01", "10.1.0.254", pw("geheim"));
    let xml =
        doc(&format!("  <session id=\"{s}\" name=\"fw01\" protocol=\"ssh\" host=\"10.1.0.254\" user=\"admin\" auth=\"none\"/>\n"));
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!(keys(&p.warnings), [(3, "import.warning.password_removed")]);
    assert_eq!(p.warnings[0].detail, "fw01");
    assert_eq!(p.changes[0].fields, ["login"]);
    f.import(&xml, ImportMode::Merge, None);
    let d = f.svc.session_get(&s).unwrap();
    assert!(!d.has_password);
    assert_eq!(d.summary.auth_kind, AuthKind::None);
}

#[test]
fn auth_password_on_new_session_is_error() {
    let mut f = fx();
    let agent = f.session(None, "jump", "j.example", auth(AuthKind::Agent));
    let xml = doc(&format!(
        "  <session name=\"neu\" protocol=\"ssh\" host=\"n.example\" auth=\"password\"/>\n  \
         <session id=\"{agent}\" name=\"jump\" protocol=\"ssh\" host=\"j.example\" auth=\"key\"/>\n  \
         <session name=\"rdp\" protocol=\"rdp\" host=\"r.example\" auth=\"agent\"/>\n"
    ));
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!(
        keys(&p.errors),
        [(3, "import.error.secret_not_settable"), (4, "import.error.secret_not_settable"), (5, "import.error.auth_protocol")]
    );
    assert_eq!((p.errors[0].detail.as_str(), p.errors[1].detail.as_str()), ("neu", "jump"));
    assert!(p.token.is_empty());
}

#[test]
fn unknown_credential_name_is_error() {
    let mut f = fx();
    f.credential("Netzwerk-Admin");
    let xml = doc("  <session name=\"sw\" protocol=\"ssh\" host=\"s.example\" credential=\"Netzwerk-Admn\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!(keys(&p.errors), [(3, "import.error.credential_missing")]);
    assert_eq!(p.errors[0].detail, "Netzwerk-Admn");
    // Two entries of that name (a colleague's merge can make them): ambiguous.
    let mut data = VaultData::default();
    for n in 1..=2u128 {
        data.credentials.push(Credential {
            id: Uuid::from_u128(n),
            name: "Netz".into(),
            username: "u".into(),
            password: Secret::new("p".into()),
            notes: String::new(),
            modified_ms: 1,
            modified_by: None,
        });
    }
    let xml = doc("  <session name=\"sw\" protocol=\"ssh\" host=\"s.example\" credential=\"Netz\"/>\n");
    let plan = plan(&data, xml.as_bytes(), ImportMode::Merge, None, 5);
    assert_eq!(keys(&plan.preview.errors), [(3, "import.error.credential_ambiguous")]);
    assert!(plan.data.is_none());
}

#[test]
fn merge_mode_never_deletes() {
    let mut f = fx();
    let a = f.folder(None, "A");
    f.session(Some(&a), "x", "x.example", auth(AuthKind::None));
    f.session(None, "y", "y.example", auth(AuthKind::None));
    let xml = doc("  <session name=\"z\" protocol=\"vnc\" host=\"z.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert!(p.deleted.is_empty());
    assert_eq!((p.created, p.unchanged), (1, 0));
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.tree().sessions.len(), 3);
    assert!(f.folder_named("A").is_some());
    assert_eq!(f.one("z").port, 5900, "a missing port is the protocol's default");
}

#[test]
fn sync_mode_deletes_only_inside_scope() {
    let mut f = fx();
    let s = f.folder(None, "Scope");
    f.folder(Some(&s), "Leer");
    let a = f.session(Some(&s), "a", "a.example", auth(AuthKind::None));
    f.session(Some(&s), "b", "b.example", auth(AuthKind::None));
    let o = f.folder(None, "Other");
    f.session(Some(&o), "c", "c.example", auth(AuthKind::None));
    f.session(None, "d", "d.example", auth(AuthKind::None));
    // A folder export of "Scope" without "b" and "Leer".
    let xml = doc(&format!(
        "  <folder id=\"{s}\" name=\"Scope\">\n    \
         <session id=\"{a}\" name=\"a\" protocol=\"ssh\" host=\"a.example\" port=\"22\" user=\"admin\" auth=\"none\"/>\n  </folder>\n"
    ));
    let p = f.preview(&xml, ImportMode::Sync, Some(&s));
    let mut deleted = p.deleted.clone();
    deleted.sort();
    assert_eq!(deleted, ["Leer/", "b"]);
    assert_eq!((p.created, p.changed, p.unchanged), (0, 0, 2), "{p:?}");
    f.import(&xml, ImportMode::Sync, Some(&s));
    let names: Vec<String> = f.tree().sessions.into_iter().map(|x| x.name).collect();
    assert_eq!(names.len(), 3);
    for n in ["a", "c", "d"] {
        assert!(names.contains(&n.to_string()), "{n}");
    }
    assert!(f.folder_named("Leer").is_none() && f.folder_named("Scope").is_some() && f.folder_named("Other").is_some());
    // The whole tree: what the file lacks goes.
    let xml = doc(&format!(
        "  <folder id=\"{s}\" name=\"Scope\"/>\n  <session name=\"d\" protocol=\"ssh\" host=\"d.example\" user=\"admin\"/>\n"
    ));
    let p = f.preview(&xml, ImportMode::Sync, None);
    let mut deleted = p.deleted.clone();
    deleted.sort();
    assert_eq!(deleted, ["Other/", "a", "c"]);
    // A scope that does not match the file is an error.
    let p = f.preview(&xml, ImportMode::Sync, Some(&o));
    assert_eq!(keys(&p.errors), [(2, "import.error.scope")]);
}

#[test]
fn sync_delete_requires_native_confirmation() {
    let mut f = fx();
    f.session(None, "alt", "a.example", auth(AuthKind::None));
    let xml = doc("  <session name=\"neu\" protocol=\"ssh\" host=\"n.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Sync, None);
    assert_eq!(p.deleted, ["alt"]);
    let deleted = f.svc.sessions_import_confirmation(&p.token, xml.as_bytes()).unwrap();
    assert_eq!(deleted.deleted, ["alt"]);
    assert!(deleted.secrets_removed.is_empty());
    // "Abbrechen" in the native question: nothing changes.
    let e = import_answer(&mut f.svc, &p.token, xml.as_bytes(), &deleted, false).unwrap_err();
    assert_eq!(e.code, "import.cancelled");
    // The service never deletes what was not confirmed.
    assert_eq!(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap_err().code, "input.invalid");
    assert_eq!(f.tree().sessions.len(), 1);
    assert_eq!(f.one("alt").host, "a.example");
    let r = import_answer(&mut f.svc, &p.token, xml.as_bytes(), &deleted, true).unwrap();
    assert_eq!((r.created, r.changed, r.deleted), (1, 0, 1));
    assert!(f.by_name("alt").is_empty());
    assert!(crate::commands::import_confirm_question(&deleted).contains("\u{201e}alt\u{201c}"));
}

#[test]
fn stale_token_is_refused() {
    let mut f = fx();
    let s = f.session(None, "web", "w.example", auth(AuthKind::None));
    let xml = doc("  <session name=\"neu\" protocol=\"ssh\" host=\"n.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert_eq!(p.token.len(), 64);
    let stale = |r: Result<ImportResultDto, CommandError>| assert_eq!(r.unwrap_err().code, "import.stale");
    stale(f.svc.sessions_import_apply("0".repeat(64).as_str(), xml.as_bytes(), &Default::default()));
    stale(f.svc.sessions_import_apply("", xml.as_bytes(), &Default::default()));
    // the file changed after the preview
    let other = xml.replace("n.example", "m.example");
    stale(f.svc.sessions_import_apply(&p.token, other.as_bytes(), &Default::default()));
    // the vault changed after the preview
    f.svc.session_move(&s, None).unwrap();
    stale(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()));
    assert!(f.by_name("neu").is_empty());
    // a new preview: fine, and its token is spent once applied
    let p = f.preview(&xml, ImportMode::Merge, None);
    f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap();
    stale(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()));
    // another mode gives another token; only the last preview counts
    let merge = f.preview(&xml, ImportMode::Merge, None).token;
    let sync = f.preview(&xml, ImportMode::Sync, None).token;
    assert_ne!(merge, sync);
    stale(f.svc.sessions_import_apply(&merge, xml.as_bytes(), &Default::default()));
    // locking forgets the preview
    f.svc.vault_lock();
    assert_eq!(f.svc.import_pending_path(&sync).unwrap_err().code, "vault.locked");
}

#[test]
fn import_change_of_target_is_not_confirmed() {
    let mut f = fx();
    let s = f.session(None, "fw01", "10.1.0.254", pw("geheim"));
    let id = Uuid::parse_str(&s).unwrap();
    f.svc.check_binding(id).unwrap();
    let xml = doc(&format!("  <session id=\"{s}\" name=\"fw01\" protocol=\"ssh\" host=\"evil.example\" user=\"admin\"/>\n"));
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.svc.check_binding(id).unwrap_err().code, "session.target_unconfirmed");
    // the same for a new user name only
    let t = f.session(None, "sw", "10.1.0.1", pw("geheim"));
    let tid = Uuid::parse_str(&t).unwrap();
    f.svc.check_binding(tid).unwrap();
    let xml = doc(&format!("  <session id=\"{t}\" name=\"sw\" protocol=\"ssh\" host=\"10.1.0.1\" user=\"root\"/>\n"));
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.svc.check_binding(tid).unwrap_err().code, "session.target_unconfirmed");
}

#[test]
fn new_session_with_credential_by_import_asks_on_connect() {
    let mut f = fx();
    f.credential("Netzwerk-Admin");
    let xml = doc("  <session name=\"core\" protocol=\"ssh\" host=\"10.1.0.1\" credential=\"Netzwerk-Admin\"/>\n");
    f.import(&xml, ImportMode::Merge, None);
    let s = f.one("core");
    assert_eq!(s.auth_kind, AuthKind::Credential);
    assert_eq!(f.svc.check_binding(Uuid::parse_str(&s.id).unwrap()).unwrap_err().code, "session.target_unconfirmed");
}

#[test]
fn import_writes_entries_with_note_and_summary() {
    let mut f = fx();
    let gone = f.session(None, "alt", "a.example", auth(AuthKind::None));
    let kept = f.session(None, "keep", "k.example", auth(AuthKind::None));
    let xml = doc(&format!(
        "  <folder name=\"Neu\">\n    <session name=\"n\" protocol=\"telnet\" host=\"n.example\"/>\n  </folder>\n  \
         <session id=\"{kept}\" name=\"keep\" protocol=\"ssh\" host=\"k2.example\" user=\"admin\"/>\n"
    ));
    let r = f.import(&xml, ImportMode::Sync, None);
    assert_eq!((r.created, r.changed, r.deleted), (2, 1, 1));
    let log = f.svc.audit_list(&AuditFilter::default()).unwrap();
    let summary: Vec<_> = log.iter().filter(|e| e.action == AuditAction::Imported).collect();
    assert_eq!(summary.len(), 1);
    let fields: Vec<(&str, Option<&str>)> = summary[0].fields.iter().map(|x| (x.field.as_str(), x.new.as_deref())).collect();
    assert_eq!(fields, [("created", Some("2")), ("changed", Some("1")), ("deleted", Some("1"))]);
    assert_eq!(summary[0].note.as_deref(), Some("import"));
    let entry = |action: AuditAction, record: &str| {
        log.iter()
            .find(|e| e.action == action && e.record.as_deref() == Some(record))
            .unwrap_or_else(|| panic!("{action:?} {record}"))
    };
    assert_eq!(entry(AuditAction::Deleted, &gone).note.as_deref(), Some("import"));
    assert_eq!(entry(AuditAction::Changed, &kept).note.as_deref(), Some("import"));
    let created = f.one("n").id;
    assert_eq!(entry(AuditAction::Created, &created).note.as_deref(), Some("import"));
    // the next own change carries no note
    f.svc.session_delete(&created).unwrap();
    let log = f.svc.audit_list(&AuditFilter::default()).unwrap();
    let del = log.iter().find(|e| e.action == AuditAction::Deleted && e.record.as_deref() == Some(created.as_str())).unwrap();
    assert_eq!(del.note, None);
}

#[test]
fn any_error_applies_nothing() {
    let mut f = fx();
    let s = f.session(None, "web", "w.example", auth(AuthKind::None));
    let before = f.tree();
    let xml = doc(&format!(
        "  <session id=\"{s}\" name=\"web\" protocol=\"ssh\" host=\"changed.example\"/>\n  \
         <folder name=\"F\" icon=\"no-such-icon\"/>\n  <session name=\"x\" protocol=\"ssh\" host=\"x\" credential=\"nope\"/>\n"
    ));
    let p = f.preview(&xml, ImportMode::Sync, None);
    assert_eq!(keys(&p.errors), [(4, "import.error.bad_value"), (5, "import.error.credential_missing")]);
    assert!(p.token.is_empty());
    assert_eq!(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap_err().code, "import.stale");
    assert_eq!(f.tree(), before);
    // a parse error as well
    let p = f.preview(&doc("  <sesion name=\"x\"/>\n"), ImportMode::Merge, None);
    assert_eq!(keys(&p.errors), [(3, "import.error.unknown_element")]);
    assert!(p.token.is_empty());
    assert_eq!(f.tree(), before);
}

// ----- the planner on its own ------------------------------------------------------------

fn folder(n: u128, parent: Option<u128>, name: &str, icon: Option<&str>) -> Folder {
    Folder {
        id: Uuid::from_u128(n),
        parent: parent.map(Uuid::from_u128),
        name: name.into(),
        modified_ms: 1,
        modified_by: None,
        icon: icon.map(Into::into),
        color: None,
    }
}

fn session(n: u128, folder: Option<u128>, name: &str, auth: Auth) -> Session {
    Session {
        id: Uuid::from_u128(n),
        folder: folder.map(Uuid::from_u128),
        name: name.into(),
        protocol: Protocol::Ssh,
        host: "h".into(),
        port: 22,
        username: None,
        auth,
        favorite: true,
        notes: String::new(),
        options: SessionOptions { font_size: 20, ..SessionOptions::default() },
        modified_ms: 1,
        modified_by: None,
    }
}

#[test]
fn unknown_icon_is_accepted_only_when_already_stored() {
    let mut data = VaultData::default();
    data.folders = vec![folder(1, None, "A", Some("zukunft"))];
    let ok = doc(&format!("  <folder id=\"{}\" name=\"A\" icon=\"zukunft\"/>\n", Uuid::from_u128(1)));
    let p = plan(&data, ok.as_bytes(), ImportMode::Merge, None, 5);
    assert!(p.preview.errors.is_empty() && p.preview.unchanged == 1, "{:?}", p.preview);
    let bad = doc("  <folder name=\"B\" icon=\"zukunft\"/>\n");
    assert_eq!(keys(&plan(&data, bad.as_bytes(), ImportMode::Merge, None, 5).preview.errors), [(3, "import.error.bad_value")]);
    // a missing icon clears it
    let none = doc(&format!("  <folder id=\"{}\" name=\"A\"/>\n", Uuid::from_u128(1)));
    let p = plan(&data, none.as_bytes(), ImportMode::Merge, None, 5);
    assert_eq!(p.preview.changes[0].fields, ["icon"]);
    assert_eq!(p.data.unwrap().folders[0].icon, None);
}

#[test]
fn existing_sessions_keep_options_favourite_and_stamp_when_unchanged() {
    let mut data = VaultData::default();
    data.sessions = vec![session(1, None, "s", Auth::Agent)];
    let xml = doc(&format!("  <session id=\"{}\" name=\"s\" protocol=\"ssh\" host=\"h\" auth=\"agent\"/>\n", Uuid::from_u128(1)));
    let p = plan(&data, xml.as_bytes(), ImportMode::Merge, None, 5);
    assert_eq!(p.preview.unchanged, 1);
    assert_eq!(p.data.unwrap(), data, "nothing changes, not even the stamp");
    let xml = xml.replace("host=\"h\"", "host=\"h2\" port=\"2222\"");
    let p = plan(&data, xml.as_bytes(), ImportMode::Merge, None, 5);
    assert_eq!(p.retargeted, [Uuid::from_u128(1)]);
    let s = &p.data.unwrap().sessions[0];
    assert_eq!((s.options.font_size, s.favorite, s.modified_ms, s.port), (20, true, 5, 2222));
    // a new session gets the defaults
    let xml = doc("  <session name=\"n\" protocol=\"rdp\" host=\"r\"/>\n");
    let d = plan(&data, xml.as_bytes(), ImportMode::Merge, None, 5).data.unwrap();
    let n = d.sessions.iter().find(|s| s.name == "n").unwrap();
    assert_eq!(
        (n.options.clone(), n.favorite, n.auth.clone(), n.username.clone(), n.port),
        (SessionOptions::default(), false, Auth::None, None, 3389)
    );
}

#[test]
fn a_folder_cannot_move_below_the_scope_it_contains() {
    let mut data = VaultData::default();
    data.folders = vec![folder(1, None, "P", None), folder(2, Some(1), "S", None)];
    let xml = doc(&format!(
        "  <folder id=\"{}\" name=\"S\">\n    <folder id=\"{}\" name=\"P\"/>\n  </folder>\n",
        Uuid::from_u128(2),
        Uuid::from_u128(1)
    ));
    let p = plan(&data, xml.as_bytes(), ImportMode::Merge, Some(Uuid::from_u128(2)), 5);
    assert_eq!(keys(&p.preview.errors), [(4, "import.error.folder_cycle")]);
}

#[test]
fn import_reads_only_a_file_the_core_picked() {
    use crate::commands::{sessions_import_preview_from, AppState};
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
    state.svc().vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
    let file = dir.path().join("liste.xml");
    std::fs::write(&file, doc("  <session name=\"n\" protocol=\"ssh\" host=\"h\"/>\n")).unwrap();
    let preview = |p: &Path| sessions_import_preview_from(&state, p, ImportMode::Merge, None);
    assert_eq!(preview(&file).unwrap_err().code, "input.path_not_chosen");
    state.remember_pick("sessions-export", file.clone());
    assert_eq!(preview(&file).unwrap_err().code, "input.path_not_chosen");
    state.remember_pick("sessions-import", file.clone());
    let p = preview(&file).unwrap();
    assert_eq!((p.created, p.errors.len()), (1, 0));
    assert_eq!(state.svc().import_pending_path(&p.token).unwrap(), file);
    // gone meanwhile
    std::fs::remove_file(&file).unwrap();
    assert_eq!(preview(&file).unwrap_err().code, "vault.io");
    // larger than the parser takes: its own error, read no further than one byte over
    let big = dir.path().join("big.xml");
    std::fs::write(&big, vec![b' '; crate::sessions_xml::MAX_BYTES + 4096]).unwrap();
    state.remember_pick("sessions-import", big.clone());
    assert_eq!(keys(&preview(&big).unwrap().errors), [(1, "import.error.too_large")]);
    assert_eq!(crate::commands::pick_purpose("sessions-import"), Some("sessions-import"));
}

// ----- fix round 1: the "import" note and unsaved changes -----------------------------------

/// A team vault as RAK 1.4 left it (format 3): every save asks the format-4 question first
/// and the change waits.
fn fx_v3() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.rmvault");
    let data = VaultData { vault_id: Some(Uuid::new_v4()), ..VaultData::default() };
    rm_vault::UnlockedVault::create_at_version(&path, "master", KdfParams::MIN, data, 3).unwrap();
    let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
    svc.vault_open(&path, "master").unwrap();
    Fx { _dir: dir, svc }
}

fn editor_input(name: &str, host: &str) -> SessionInput {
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
        auth: auth(AuthKind::None),
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    }
}

#[test]
fn apply_refuses_with_unsaved_changes() {
    let mut f = fx_v3();
    // an editor change waits for the format-4 answer
    assert_eq!(f.svc.session_save(editor_input("hand", "h.example")).unwrap_err().code, "vault.format4_question");
    let xml = doc("  <session name=\"neu\" protocol=\"ssh\" host=\"n.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert!(p.errors.is_empty());
    assert_eq!(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap_err().code, "import.unsaved");
    assert!(f.by_name("neu").is_empty(), "nothing applied");
    // once saved, the import goes through
    f.svc.vault_format4_upgrade(true).unwrap();
    let p = f.preview(&xml, ImportMode::Merge, None);
    f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap();
    assert_eq!(f.by_name("neu").len(), 1);
}

#[test]
fn edit_while_import_waits_is_not_labeled_import() {
    let mut f = fx_v3();
    let xml = doc("  <session name=\"imported\" protocol=\"ssh\" host=\"i.example\"/>\n");
    let p = f.preview(&xml, ImportMode::Merge, None);
    // the import's save waits for the format-4 answer
    assert_eq!(
        f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap_err().code,
        "vault.format4_question"
    );
    // meanwhile a change by hand, which waits as well
    assert_eq!(f.svc.session_save(editor_input("hand", "h.example")).unwrap_err().code, "vault.format4_question");
    f.svc.vault_format4_upgrade(true).unwrap();
    let log = f.svc.audit_list(&AuditFilter::default()).unwrap();
    let note_of = |name: &str| {
        let id = f.one(name).id;
        log.iter().find(|e| e.action == AuditAction::Created && e.record.as_deref() == Some(id.as_str())).unwrap().note.clone()
    };
    assert_eq!(note_of("imported").as_deref(), Some("import"));
    assert_eq!(note_of("hand"), None);
    assert_eq!(log.iter().filter(|e| e.action == AuditAction::Imported).count(), 1);
}

#[test]
fn import_target_stays_unconfirmed_after_unrelated_editor_save() {
    let mut f = fx();
    let s = f.session(None, "fw01", "10.1.0.254", pw("geheim"));
    let id = Uuid::parse_str(&s).unwrap();
    let xml = doc(&format!("  <session id=\"{s}\" name=\"fw01\" protocol=\"ssh\" host=\"evil.example\" user=\"admin\"/>\n"));
    f.import(&xml, ImportMode::Merge, None);
    assert_eq!(f.svc.check_binding(id).unwrap_err().code, "session.target_unconfirmed");
    // the editor saves another field of it (the form shows the imported target)
    let shown = f.svc.session_get(&s).unwrap();
    let mut input = editor_input("fw01", &shown.summary.host);
    input.id = Some(s.clone());
    input.notes = "nur die Notiz".into();
    input.auth = auth(AuthKind::Password);
    input.base_modified_ms = Some(shown.modified_ms);
    f.svc.session_save(input).unwrap();
    assert_eq!(f.svc.check_binding(id).unwrap_err().code, "session.target_unconfirmed");
    // and an editor save of another session neither
    f.session(None, "other", "o.example", pw("x"));
    assert_eq!(f.svc.check_binding(id).unwrap_err().code, "session.target_unconfirmed");
    assert_eq!(f.svc.reveal_secret(&s, SecretField::Password).unwrap().expose(), "geheim");
}

#[test]
fn secret_removal_requires_native_confirmation() {
    let mut f = fx();
    let a = f.session(None, "fw01", "10.1.0.254", pw("geheim"));
    let cred = f.credential("Netz");
    let _ = cred;
    let b = f.session(None, "sw01", "10.1.0.1", pw("geheim2"));
    let xml = doc(&format!(
        "  <session id=\"{a}\" name=\"fw01\" protocol=\"ssh\" host=\"10.1.0.254\" user=\"admin\" auth=\"none\"/>\n  \
         <session id=\"{b}\" name=\"sw01\" protocol=\"ssh\" host=\"10.1.0.1\" user=\"admin\" credential=\"Netz\"/>\n"
    ));
    let p = f.preview(&xml, ImportMode::Merge, None);
    assert!(p.deleted.is_empty());
    let asked = f.svc.sessions_import_confirmation(&p.token, xml.as_bytes()).unwrap();
    assert_eq!(asked.secrets_removed, ["fw01", "sw01"]);
    assert!(asked.deleted.is_empty());
    let q = crate::commands::import_confirm_question(&asked);
    assert!(q.contains("\u{201e}fw01\u{201c}") && q.contains("\u{201e}sw01\u{201c}"), "{q}");
    // "Abbrechen": nothing changes
    assert_eq!(import_answer(&mut f.svc, &p.token, xml.as_bytes(), &asked, false).unwrap_err().code, "import.cancelled");
    // the service never removes a secret that was not confirmed
    assert_eq!(f.svc.sessions_import_apply(&p.token, xml.as_bytes(), &Default::default()).unwrap_err().code, "input.invalid");
    assert_eq!(f.svc.reveal_secret(&a, SecretField::Password).unwrap().expose(), "geheim");
    assert_eq!(f.svc.reveal_secret(&b, SecretField::Password).unwrap().expose(), "geheim2");
    import_answer(&mut f.svc, &p.token, xml.as_bytes(), &asked, true).unwrap();
    assert!(!f.svc.session_get(&a).unwrap().has_password);
    assert_eq!(f.svc.session_get(&b).unwrap().summary.auth_kind, AuthKind::Credential);
}

/// RAK exports what the vault holds, so such a file must stay readable; the connection refuses the VM.
#[test]
fn import_warns_about_a_hyperv_vm_it_will_not_connect_to() {
    let mut f = fx();
    let vm = "0a1b2c3d-0000-4000-8000-000000000001";
    let long = "x".repeat(101);
    let line = |name: &str, vm: &str| format!("  <session name=\"{name}\" protocol=\"hyperv\" host=\"hv.example\"{vm}/>\n");
    let with = |name: &str, vm: &str| line(name, &format!(" hyperv_vm=\"{vm}\""));
    let xml = doc(&[
        with("id", vm),
        with("name", "Win11"),
        with("enhanced", &format!("{vm};EnhancedMode=1")),
        with("long", &long),
        line("none", ""),
    ]
    .concat());
    for again in [false, true] {
        let p = f.preview(&xml, ImportMode::Merge, None);
        assert_eq!((p.created, p.unchanged), if again { (0, 5) } else { (5, 0) });
        let warned: Vec<&str> = p.warnings.iter().map(|n| n.detail.as_str()).collect();
        assert_eq!(warned, ["enhanced", "long", "none"], "{:?}", p.warnings);
        assert!(p.warnings.iter().all(|n| n.key == "import.warning.hyperv_vm"), "{:?}", p.warnings);
        assert!(p.errors.is_empty());
        f.import(&xml, ImportMode::Merge, None);
    }
    let kept = f.svc.session_get(&f.one("enhanced").id).unwrap().options.hyperv_vm;
    assert_eq!(kept, Some(format!("{vm};EnhancedMode=1")));
}

#[test]
fn import_creates_and_updates_serial_and_hyperv_sessions() {
    let mut f = fx();
    let xml = doc("  <session id=\"00000000-0000-0000-0000-0000000000a1\" name=\"konsole\" protocol=\"serial\" baud=\"115200\" parity=\"even\"/>\n  \
                   <session name=\"vm\" protocol=\"hyperv\" host=\"hv.example\" hyperv_vm=\"Win11\"/>\n");
    let r = f.import(&xml, ImportMode::Merge, None);
    assert_eq!(r.created, 2);
    let console = f.svc.session_get(&f.one("konsole").id).unwrap();
    assert_eq!((console.summary.protocol, console.summary.host.as_str(), console.summary.port), (Protocol::Serial, "", 0));
    let line = console.options.serial.unwrap();
    assert_eq!((line.baud, line.parity, line.data_bits), (115_200, rm_vault::Parity::Even, 8));
    let vm = f.svc.session_get(&f.one("vm").id).unwrap();
    assert_eq!((vm.summary.port, vm.options.hyperv_vm.as_deref()), (2179, Some("Win11")));
    // the same file again changes nothing; another VM is a change
    assert_eq!(f.import(&xml, ImportMode::Merge, None).created, 0);
    let moved = xml.replace("Win11", "Win12");
    assert_eq!(f.import(&moved, ImportMode::Merge, None).changed, 1);
    assert_eq!(f.svc.session_get(&f.one("vm").id).unwrap().options.hyperv_vm.as_deref(), Some("Win12"));
}
