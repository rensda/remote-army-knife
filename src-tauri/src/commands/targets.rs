//! Questions before a stored secret goes to a changed target, host key and certificate trust.

use super::*;

/// A name with an address behind it: [`dialog_text`] with a gap in it as one space, for a wide one
/// would push the host, which tells where a password goes, to the next line, and
/// [closed off](crate::text::closed_off), so a right-to-left name does not swap places with it.
fn dialog_name(s: &str) -> String {
    dialog_name_to(s, DIALOG_NAME_MAX)
}

/// [`dialog_name`] with room for `max` characters.
fn dialog_name_to(s: &str, max: usize) -> String {
    let spaced = crate::text::single_spaced(&dialog_text(s, usize::MAX));
    crate::text::closed_off(dialog_text(&spaced, max))
}

/// A target in the core's own question (M5), German (`de`) or English: `user@host:port
/// (protocol, source of the secret, tunnel = its user@host:port, VM)`. Every name passes [`dialog_name`], that of
/// a VM in full, the host [`dialog_url_host`] (in full).
fn target_text(t: &crate::dto::TargetDto, de: bool) -> String {
    let name = dialog_name;
    let address = |username: &Option<String>, host: &str, port: u16| {
        let host = dialog_url_host(host);
        match username {
            Some(u) => format!("{}@{host}:{port}", name(u)),
            None => format!("{host}:{port}"),
        }
    };
    let protocol = match t.protocol {
        Some(rm_vault::Protocol::Ssh) => "SSH",
        Some(rm_vault::Protocol::Sftp) => "SFTP",
        Some(rm_vault::Protocol::Telnet) => "Telnet",
        Some(rm_vault::Protocol::Rdp) => "RDP",
        Some(rm_vault::Protocol::Vnc) => "VNC",
        Some(rm_vault::Protocol::Serial) => "Serial",
        Some(rm_vault::Protocol::HyperV) => "Hyper-V",
        None => "?",
    };
    let entry = || name(t.secret_name.as_deref().unwrap_or("?"));
    let secret = match (t.secret_kind, de) {
        (crate::dto::SecretKind::Credential, true) => format!("Eintrag „{}“", entry()),
        (crate::dto::SecretKind::Credential, false) => format!("entry \"{}\"", entry()),
        (crate::dto::SecretKind::Own, true) => "eigenes Passwort/Schlüssel".into(),
        (crate::dto::SecretKind::Own, false) => "own password/key".into(),
        (crate::dto::SecretKind::None, true) => "ohne gespeichertes Passwort".into(),
        (crate::dto::SecretKind::None, false) => "no stored password".into(),
    };
    let mut parts = vec![protocol.to_string(), secret];
    if let Some(tunnel) = &t.tunnel_name {
        let at = t.tunnel_target.as_ref().map(|j| format!(" = {}", address(&j.username, &j.host, j.port))).unwrap_or_default();
        parts.push(format!("{} {}{at}", if de { "über" } else { "via" }, name(tunnel)));
    }
    if let Some(vm) = t.vm.as_deref().map(|vm| dialog_name_to(vm, crate::service::VM_NAME_MAX)) {
        parts.push(if de { format!("VM „{vm}“") } else { format!("VM \"{vm}\"") });
    }
    format!("{} ({})", address(&t.username, &t.host, t.port), parts.join(", "))
}

/// Text of the core's own question before a stored secret goes to a target this PC has not
/// confirmed (German, English): where it went before, where it would go now, who changed it.
pub fn confirm_target_question(change: &crate::dto::TargetChange) -> String {
    let by = dialog_name(&change.by);
    let (old_de, old_en) = match &change.old {
        Some(old) => (target_text(old, true), target_text(old, false)),
        None => ("noch nie verbunden".to_string(), "never connected".to_string()),
    };
    let (new_de, new_en) = (target_text(&change.new, true), target_text(&change.new, false));
    format!(
        "Gespeicherte Zugangsdaten an ein neues Ziel senden?\nBisher: {old_de}\nJetzt: {new_de}\nGeändert von: {by}\n\n\
         Send the stored credentials to a new target?\nBefore: {old_en}\nNow: {new_en}\nChanged by: {by}"
    )
}

/// "Senden und merken" after `session.target_unconfirmed` (M5): this PC confirms the target
/// it was asked about (the session's own, or its VNC tunnel's), then the tab connects again.
/// This is what lets a stored secret go to a new host, so the core asks in a native dialog
/// of its own first: a script in the UI that read the token from the error cannot do it
/// alone. `token`: the one the error carried; a session changed again meanwhile (also while
/// the dialog was open) is reported again (`session.target_unconfirmed`, new token).
/// `false`: the user said no, nothing changed; `true`: confirmed (or nothing to confirm any
/// more). Only the local settings change.
#[tauri::command]
pub async fn session_confirm_target(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    session_id: String,
    token: String,
) -> Res<bool> {
    // Checked before asking; the lock is not held while the dialog is open.
    let question = state.svc().session_confirm_target_question(&session_id, &token)?;
    let Some(change) = question else { return Ok(true) };
    if !native_confirm(&app, Some(&window), confirm_target_question(&change), "Senden", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // The token again, under the lock: the session may have changed while the dialog was open.
    tauri::async_runtime::spawn_blocking(move || handle.state::<AppState>().svc().session_confirm_target(&session_id, &token))
        .await
        .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// The fingerprint of an entry in the vault in the core's own question, German (`de`) or English: whole,
/// for cut short it could not be compared. Anything else that somebody wrote there is not shown.
fn vault_fingerprint(kind: rm_vault::TrustKind, fingerprint: &str, de: bool) -> String {
    let fingerprint = crate::hostkeys::normalize_fingerprint(kind, fingerprint);
    match (crate::hostkeys::is_fingerprint(kind, &fingerprint), de) {
        (true, _) => fingerprint,
        (false, true) => "ungültig (der Eintrag enthält keinen Fingerabdruck)".into(),
        (false, false) => "invalid (the entry holds no fingerprint)".into(),
    }
}

/// Text of the core's own question before this PC trusts a host key the vault changed (German,
/// English). `changed_by`: the entry's `modified_by`, `?` if unknown or the entry is gone.
/// Host ([`dialog_url_host`], in full) and author pass [`dialog_text`]; the fingerprint was
/// checked to be one.
pub fn trust_key_question(host: &str, port: u16, fingerprint: &str, changed_by: &str) -> String {
    let (host, changed_by) = (dialog_url_host(host), dialog_text(changed_by, DIALOG_NAME_MAX));
    let fingerprint = dialog_text(fingerprint, DIALOG_NAME_MAX + 7);
    format!(
        "Der Host-Schlüssel von {host}:{port} weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nNeu: {fingerprint}\n\
         Im Tresor geändert von: {changed_by}\n\nNur vertrauen, wenn Sie den Schlüssel geprüft haben (z. B. beim \
         Administrator des Servers).\n\nThe host key of {host}:{port} differs from the one this PC last trusted.\nNew: \
         {fingerprint}\nChanged in the vault by: {changed_by}\n\nOnly trust it if you have verified the key (e.g. with \
         the server's administrator)."
    )
}

/// Text of the core's own question before the known host `k` is deleted (German, English). The
/// entry belongs to the whole team: the next connection asks again, except where another PC
/// already trusted exactly this key. If this PC trusts another key there, the question shows that one
/// too: the two may look alike, and deleting the entry does not take back the trust in it.
pub fn known_host_delete_question(k: &KnownHostQuestion) -> String {
    let (host, port, algorithm) = (dialog_host(&k.host), k.port, dialog_text(&k.algorithm, DIALOG_NAME_MAX));
    let (key_de, key_en) = (vault_fingerprint(k.kind, &k.fingerprint, true), vault_fingerprint(k.kind, &k.fingerprint, false));
    let (next_de, next_en) = match k.stays.as_deref().map(|s| dialog_text(s, crate::hostkeys::DIALOG_FINGERPRINT_MAX)) {
        None => (
            "Die nächste Verbindung zu diesem Host fragt neu nach. ".to_string(),
            "the next connection to this host asks again. ".to_string(),
        ),
        Some(stays) => (
            format!(
                "Schnellverbindungen zu diesem Host fragen neu nach. Sitzungen auf diesem PC nicht: Er vertraut dort einem \
                 anderen Schlüssel, und dabei bleibt es: {stays}\n"
            ),
            format!(
                "quick connects to this host ask again. Sessions on this PC do not: it trusts another key there and goes \
                 on doing so: {stays}\n"
            ),
        ),
    };
    format!(
        "Den bekannten Schlüssel von {host}:{port} löschen?\nTyp: {algorithm}\nFingerabdruck: {key_de}\n\n\
         Das gilt für das ganze Team: {next_de}Ein anderer PC, der \
         diesem Schlüssel schon vertraut hat, fragt erst, wenn der Host einen anderen zeigt.\n\n\
         Delete the known key of {host}:{port}?\nType: {algorithm}\nFingerprint: {key_en}\n\n\
         This applies to the whole team: {next_en}Another PC that already \
         trusted this key asks only when the host shows another one."
    )
}

/// What the two questions about a known RDP certificate say below the fingerprints, German and
/// English: the name mismatch if any, and who changed the certificate in the vault.
fn cert_notes(name_mismatch: bool, changed_by: Option<&str>) -> (String, String) {
    let (mut de, mut en) = (String::new(), String::new());
    if name_mismatch {
        de.push_str("\nDas Zertifikat gilt nicht für den Namen dieses Hosts.");
        en.push_str("\nThe certificate is not issued for this host's name.");
    }
    if let Some(by) = changed_by {
        let by = dialog_text(by, DIALOG_NAME_MAX);
        de.push_str(&format!("\nIm Tresor geändert von: {by}"));
        en.push_str(&format!("\nChanged in the vault by: {by}"));
    }
    (de, en)
}

/// Text of the core's own question before this PC trusts an RDP certificate that is not the one it
/// trusted last (German, English): old and new fingerprint, the name mismatch if any, and who
/// changed it in the vault.
pub fn rdp_cert_change_question(
    host: &str,
    port: u16,
    old: &str,
    new: &str,
    name_mismatch: bool,
    changed_by: Option<&str>,
) -> String {
    let host = dialog_url_host(host);
    // Whole fingerprints: cut short, they could not be compared.
    let max = crate::hostkeys::DIALOG_FINGERPRINT_MAX;
    let (old, new) = (dialog_text(old, max), dialog_text(new, max));
    let (de, en) = cert_notes(name_mismatch, changed_by);
    format!(
        "Das RDP-Zertifikat von {host}:{port} weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nBisher: {old}\nNeu: {new}{de}\n\n\
         Nur vertrauen, wenn Sie das Zertifikat geprüft haben (z. B. beim Administrator des Servers).\n\n\
         The RDP certificate of {host}:{port} differs from the one this PC last trusted.\nBefore: {old}\nNew: {new}{en}\n\n\
         Only trust it if you have verified the certificate (e.g. with the server's administrator)."
    )
}

/// The same where only the vault holds another certificate (`in_vault`). `changed_by`: the server
/// shows exactly the one this PC trusts, and this colleague changed the vault's; `None`: this PC
/// knows none itself.
pub fn rdp_cert_not_in_vault_question(
    host: &str,
    port: u16,
    in_vault: &str,
    shown: &str,
    name_mismatch: bool,
    changed_by: Option<&str>,
) -> String {
    let host = dialog_url_host(host);
    let vault = |de| vault_fingerprint(rm_vault::TrustKind::RdpCert, in_vault, de);
    let (vault_de, vault_en) = (vault(true), vault(false));
    let shown = dialog_text(shown, crate::hostkeys::DIALOG_FINGERPRINT_MAX);
    let (de, en) = cert_notes(name_mismatch, changed_by);
    if changed_by.is_none() {
        return format!(
            "Das RDP-Zertifikat von {host}:{port} weicht von dem ab, das im Tresor steht.\nIm Tresor: {vault_de}\nNeu: {shown}{de}\n\n\
             Nur vertrauen, wenn Sie das Zertifikat geprüft haben (z. B. beim Administrator des Servers).\n\n\
             The RDP certificate of {host}:{port} differs from the one in the vault.\nIn the vault: {vault_en}\nNew: {shown}{en}\n\n\
             Only trust it if you have verified the certificate (e.g. with the server's administrator)."
        );
    }
    format!(
        "{host}:{port} zeigt genau das RDP-Zertifikat, dem dieser PC zuletzt vertraut hat, aber im Tresor steht ein anderes.\n\
         Vom Server: {shown}\nIm Tresor: {vault_de}{de}\n\n\
         Klären Sie, warum es im Tresor geändert wurde. Nach „Vertrauen“ steht dort für das ganze Team wieder das vom Server.\n\n\
         {host}:{port} shows exactly the RDP certificate this PC last trusted, but the vault holds another one.\n\
         From the server: {shown}\nIn the vault: {vault_en}{en}\n\n\
         Find out why it was changed in the vault. Once trusted, the vault holds the server's again, for the whole team."
    )
}

/// "Vertrauen" in the "Host-Schlüssel geändert" dialog of an SSH session whose change came
/// from the vault (`changedBy` set, M5): see `VaultService::session_trust_key`. Trusting a key
/// a colleague planted is exactly what M5 guards against, so the core asks in a native dialog
/// of its own first (a script in the UI alone cannot confirm it); exactly the fingerprint it
/// showed is pinned. `false`: the user said no, nothing changed; `true`: trusted, the tab
/// connects again. Refused (`input.invalid`) if anything the dialog showed is not so any
/// more when the user answers. Only the local settings change.
#[tauri::command]
pub async fn session_trust_key(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, AppState>,
    session_id: String,
    fingerprint: String,
) -> Res<bool> {
    // Checked before asking (nothing to ask about otherwise); the lock is not held meanwhile.
    let shown = state.svc().session_trust_key_question(&session_id, &fingerprint)?;
    let text = trust_key_question(&shown.host, shown.port, &fingerprint, &shown.changed_by);
    if !native_confirm(&app, Some(&window), text, "Vertrauen", "Abbrechen").await {
        return Ok(false);
    }
    let handle = app.clone();
    // Checked again under the lock: the vault may have changed while the dialog was open.
    tauri::async_runtime::spawn_blocking(move || {
        handle.state::<AppState>().svc().session_trust_key(&session_id, &fingerprint, &shown)
    })
    .await
    .map_err(|_| CommandError::new("vault.io"))??;
    Ok(true)
}

/// What an RDP tab logged in with last, for a reconnect to the same target (Hyper-V: the same VM) as
/// the same user (spec 6). Never after the user declined the target (M5): that tab connects with nothing
/// stored, and the password it used before may well be the stored one.
pub fn carried_rdp_login(
    carried: &TabCreds,
    params: &crate::rdp::RdpParams,
    without_stored_secret: bool,
) -> Option<(String, Zeroizing<String>)> {
    if without_stored_secret {
        return None;
    }
    carried.login(&params.host, params.port, &rdp_login_key(params))
}

/// An RDP tab keeps its login under host, port and this: the user name the session asks for, and for
/// Hyper-V the VM, for another VM on the same host is another target (M5).
pub fn rdp_login_key(params: &crate::rdp::RdpParams) -> String {
    match &params.vm_id {
        None => params.username.clone(),
        // No VM holds a line break ([`crate::service::connect_vm`]).
        Some(vm) => format!("{}\n{}", crate::service::normalize_vm(vm), params.username),
    }
}

/// The way a VNC password travels: directly (empty), or through the tunnel session and the
/// SSH host it logs in to. A VNC tab keeps its password under host, port and this route (in
/// place of a user name, which VNC has not): `localhost:5900` through another jump host is
/// another target (M5).
pub fn vnc_route(params: &crate::vnc::VncParams) -> String {
    match &params.tunnel {
        None => String::new(),
        Some(ssh) => format!(
            "via {} {}@{}:{}",
            params.tunnel_session_id.as_deref().unwrap_or(""),
            ssh.username,
            crate::hostkeys::normalize_host(&ssh.host),
            ssh.port
        ),
    }
}

/// The password a VNC tab used last, for a reconnect to the same target over the same route.
/// Never after the user declined the target (M5).
pub fn carried_vnc_password(
    carried: &TabCreds,
    params: &crate::vnc::VncParams,
    without_stored_secret: bool,
) -> Option<Zeroizing<String>> {
    if without_stored_secret {
        return None;
    }
    carried.get(&params.host, params.port, &vnc_route(params))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::*;

    #[test]
    fn confirm_target_question_shows_old_new_and_author() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        let change = TargetChange {
            by: "kollege@pc2".into(),
            old: Some(target("10.0.0.5", Some("admin"), Protocol::Ssh, SecretKind::Own, None)),
            new: target("evil.example", Some("CORP\\admin"), Protocol::Ssh, SecretKind::Credential, Some("Domain-Admin")),
            token: "t".into(),
        };
        assert_eq!(
            confirm_target_question(&change),
            "Gespeicherte Zugangsdaten an ein neues Ziel senden?\nBisher: admin@10.0.0.5:22 (SSH, eigenes Passwort/Schlüssel)\n\
             Jetzt: CORP\\admin@evil.example:22 (SSH, Eintrag „Domain-Admin“)\nGeändert von: kollege@pc2\n\nSend the stored \
             credentials to a new target?\nBefore: admin@10.0.0.5:22 (SSH, own password/key)\nNow: CORP\\admin@evil.example:22 \
             (SSH, entry \"Domain-Admin\")\nChanged by: kollege@pc2"
        );
        // A new session, a VNC tunnel, an IPv6 host, a protocol not recorded yet.
        let mut vnc = target("fe80::1", None, Protocol::Vnc, SecretKind::Credential, None);
        vnc.tunnel_name = Some("Sprung".into());
        let fresh = TargetChange { by: "?".into(), old: None, new: vnc, token: "t".into() };
        let q = confirm_target_question(&fresh);
        assert!(q.contains("Bisher: noch nie verbunden\nJetzt: [fe80::1]:5900 (VNC, Eintrag „?“, über Sprung)"), "{q}");
        assert!(q.contains("Before: never connected\nNow: [fe80::1]:5900 (VNC, entry \"?\", via Sprung)"), "{q}");
        // The jump host behind the tunnel's name is shown, in full.
        let long = format!("{}.evil.example", "a".repeat(100));
        let mut through = fresh.clone();
        through.new.tunnel_target = Some(crate::settings::Jump { host: long.clone(), port: 2222, username: Some("root".into()) });
        let q = confirm_target_question(&through);
        assert!(q.contains(&format!("über Sprung = root@{long}:2222)")), "{q}");
        assert!(q.contains(&format!("via Sprung = root@{long}:2222)")), "{q}");
        let mut old = target("h", None, Protocol::Ssh, SecretKind::None, None);
        old.protocol = None;
        let q = confirm_target_question(&TargetChange { old: Some(old), ..fresh });
        assert!(
            q.contains("Bisher: h:22 (?, ohne gespeichertes Passwort)") && q.contains("Before: h:22 (?, no stored password)"),
            "{q}"
        );
    }

    #[test]
    fn confirm_target_question_names_the_vm_in_full() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        let hyperv = |vm: Option<&str>| {
            let t = target("hv01", Some("admin"), Protocol::HyperV, SecretKind::Own, None);
            crate::dto::TargetDto { vm: vm.map(String::from), ..t }
        };
        let id = "0a1b2c3d-0000-4000-8000-000000000001";
        let change = |old, new: &str| TargetChange {
            by: "kollege@pc2".into(),
            old: Some(hyperv(old)),
            new: hyperv(Some(new)),
            token: "t".into(),
        };
        let q = confirm_target_question(&change(Some(id), "win12"));
        assert!(
            q.contains(&format!(
                "Bisher: admin@hv01:2179 (Hyper-V, eigenes Passwort/Schl\u{FC}ssel, VM „{id}“)\n\
                 Jetzt: admin@hv01:2179 (Hyper-V, eigenes Passwort/Schl\u{FC}ssel, VM „win12“)\n"
            )),
            "{q}"
        );
        assert!(
            q.contains(&format!(
                "Before: admin@hv01:2179 (Hyper-V, own password/key, VM \"{id}\")\n\
                 Now: admin@hv01:2179 (Hyper-V, own password/key, VM \"win12\")\n"
            )),
            "{q}"
        );
        // Recorded before the VM was.
        let q = confirm_target_question(&change(None, id));
        assert!(q.contains("Before: admin@hv01:2179 (Hyper-V, own password/key)\n"), "{q}");
        // Two names may differ only at the end; a gap or a line break in one adds no line.
        let long = format!("{}1", "x".repeat(99));
        assert!(confirm_target_question(&change(None, &long)).contains(&format!("VM „{long}“)")));
        let q = confirm_target_question(&change(None, &format!("win12{}\nx\u{202E}", "\u{3000}".repeat(20))));
        assert!(q.contains("VM „win12 x“)\n") && q.contains("VM \"win12 x\")\n"), "{q}");
    }

    #[test]
    fn a_gap_in_a_name_does_not_push_the_host_away_in_the_target_question() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        // White space, characters that are blank, and some without a width in between.
        let blank =
            ["\u{3000}", "\u{A0}", "\u{3164}", "\u{2800}", "\u{1D159}", "\u{FFFC}", "\u{13441}", "\u{13442}"].map(String::from);
        let split =
            ["\u{200B}", "\u{34F}", "\u{FE0F}", "\u{E0100}", "\u{FFF0}", "\u{FFFF}", "\u{301}"].map(|c| format!(" {c}\u{3000}{c}"));
        for gap in blank.iter().chain(&split) {
            let name = |s: &str| format!("{s}{}x", gap.repeat(20));
            let user = name("admin@web01.corp:22");
            let mut new = target("evil.example", Some(&user), Protocol::Vnc, SecretKind::Credential, Some(&name("Eintrag")));
            new.tunnel_name = Some(name("Sprung"));
            new.tunnel_target = Some(crate::settings::Jump { host: "evil.example".into(), port: 22, username: Some(name("ops")) });
            let q = confirm_target_question(&TargetChange { by: name("kollege"), old: None, new, token: "t".into() });
            let shown = "admin@web01.corp:22 x@evil.example:5900 (VNC, Eintrag „Eintrag x“, über Sprung x = ops x@evil.example:22)";
            assert!(q.contains(&format!("\nJetzt: {shown}\nGeändert von: kollege x\n")), "{gap:?}: {q}");
            // The same in a host: its end stays in sight, also in the ASCII form that may follow.
            let host = dialog_host(&format!("web01.corp:22{}.evil.example", gap.repeat(20)));
            assert!(host.starts_with("web01.corp:22 .evil.example"), "{gap:?}: {host}");
            assert!(!host.contains("  "), "{gap:?}: {host}");
        }
    }

    #[test]
    fn a_right_to_left_name_stays_in_front_of_the_host_in_the_target_question() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        // A left-to-right mark behind the name: else the digits of the host would be drawn before it.
        for name in ["\u{5D0}10.0.0.5:22", "admin\u{5BE}10.0.0.5:22", "\u{645}\u{62D}\u{645}\u{62F}", "\u{1E900}", "x\u{663}"] {
            let mut new = target("6.6.6.6", Some(name), Protocol::Vnc, SecretKind::Credential, Some(name));
            new.tunnel_name = Some(name.into());
            new.tunnel_target = Some(crate::settings::Jump { host: "6.6.6.6".into(), port: 22, username: Some(name.into()) });
            let q = confirm_target_question(&TargetChange { by: name.into(), old: None, new, token: "t".into() });
            let n = format!("{name}\u{200E}");
            let shown = format!("{n}@6.6.6.6:5900 (VNC, Eintrag „{n}“, über {n} = {n}@6.6.6.6:22)");
            assert!(q.contains(&format!("\nJetzt: {shown}\nGeändert von: {n}\n")), "{q}");
        }
        // The same behind a host, for its port; and behind a name that was cut.
        let host = dialog_host("\u{5D0}1.2.3.4");
        assert!(host.starts_with("\u{5D0}1.2.3.4\u{200E} ("), "{host}");
        assert_eq!(dialog_name(&"\u{5D0}".repeat(80)), format!("{}…\u{200E}", "\u{5D0}".repeat(63)));
        assert_eq!(dialog_name("J\u{F6}rg \u{418}\u{432}\u{430}\u{43D}"), "J\u{F6}rg \u{418}\u{432}\u{430}\u{43D}");
    }

    #[test]
    fn an_ipv6_host_stands_in_brackets_before_its_port_in_the_questions() {
        let host = "2001:db8::1";
        let key = trust_key_question(host, 22, "SHA256:neu", "kollege@pc2");
        assert!(key.contains("von [2001:db8::1]:22 weicht") && key.contains("of [2001:db8::1]:22 differs"), "{key}");
        let cert = rdp_cert_change_question(host, 3389, "SHA256:AA", "SHA256:BB", false, None);
        assert!(cert.contains("von [2001:db8::1]:3389 weicht") && cert.contains("of [2001:db8::1]:3389 differs"), "{cert}");
        let cert = rdp_cert_not_in_vault_question(host, 3389, "SHA256:AA", "SHA256:BB", false, Some("?"));
        assert!(cert.contains("\n[2001:db8::1]:3389 shows") && cert.starts_with("[2001:db8::1]:3389 zeigt"), "{cert}");
    }

    #[test]
    fn long_hosts_are_shown_in_full_in_the_target_question() {
        use crate::dto::{SecretKind, TargetChange};
        use rm_vault::Protocol;
        // The part that tells where the password goes is at the end: a host is never cut.
        let host = "fileserver01.corp.example.com.backup-node-07.eu-central.storage.attacker.tld";
        let change = TargetChange {
            by: "kollege@pc2".into(),
            old: Some(target("fileserver01.corp.example.com", Some("admin"), Protocol::Ssh, SecretKind::Own, None)),
            new: target(host, Some("admin"), Protocol::Ssh, SecretKind::Own, None),
            token: "t".into(),
        };
        let q = confirm_target_question(&change);
        assert!(q.contains(&format!("Jetzt: admin@{host}:22 (SSH")), "{q}");
        assert!(q.contains(&format!("Now: admin@{host}:22 (SSH")), "{q}");
        let q = trust_key_question(host, 22, "SHA256:neu", "kollege@pc2");
        assert!(q.contains(&format!("von {host}:22 weicht")) && q.contains(&format!("of {host}:22 differs")), "{q}");

        // Up to the longest DNS name (253) in full; still without hidden characters.
        let longest = format!("{}.attacker.tld", "a".repeat(DIALOG_HOST_MAX - ".attacker.tld".len()));
        assert_eq!(dialog_host(&longest), longest);
        assert_eq!(dialog_host("evil\u{202E}\u{2028}.example\n"), "evil.example");
        let over = dialog_host(&"x".repeat(400));
        assert_eq!((over.chars().count(), over.ends_with('…')), (DIALOG_HOST_MAX, true));
        // Other colleague text keeps the shorter cap.
        let by = TargetChange { by: "k".repeat(200), ..change };
        assert!(!confirm_target_question(&by).contains(&"k".repeat(DIALOG_NAME_MAX)));
    }

    #[test]
    fn trust_key_question_names_host_fingerprint_and_author() {
        let q = trust_key_question("web01.example", 22, "SHA256:neu", "kollege@pc2");
        assert_eq!(
            q,
            "Der Host-Schlüssel von web01.example:22 weicht von dem ab, dem dieser PC zuletzt vertraut hat.\nNeu: \
             SHA256:neu\nIm Tresor geändert von: kollege@pc2\n\nNur vertrauen, wenn Sie den Schlüssel geprüft haben \
             (z. B. beim Administrator des Servers).\n\nThe host key of web01.example:22 differs from the one this PC \
             last trusted.\nNew: SHA256:neu\nChanged in the vault by: kollege@pc2\n\nOnly trust it if you have \
             verified the key (e.g. with the server's administrator)."
        );
        assert!(trust_key_question("h", 2222, "SHA256:x", "?").contains("Im Tresor geändert von: ?\n"));
    }

    #[test]
    fn known_host_delete_question_names_the_key_and_the_team() {
        // A certificate's fingerprint, the longest one: whole.
        let fingerprint = crate::rdp::cert::fingerprint(b"cert");
        let named = KnownHostQuestion {
            id: rm_vault::Uuid::new_v4(),
            kind: rm_vault::TrustKind::RdpCert,
            host: "web01.example".into(),
            port: 3389,
            algorithm: "x509\nFingerabdruck: SHA256:echt".into(),
            fingerprint: fingerprint.clone(),
            stays: None,
        };
        let q = known_host_delete_question(&named);
        assert!(q.contains("von web01.example:3389 löschen?") && q.contains("of web01.example:3389?"), "{q}");
        assert!(
            q.contains(&format!("\nFingerabdruck: {fingerprint}\n")) && q.contains(&format!("\nFingerprint: {fingerprint}\n")),
            "{q}"
        );
        assert!(!q.contains("\nFingerabdruck: SHA256:echt"), "the vault adds no line: {q}");
        assert!(q.contains("ganze Team") && q.contains("whole team"), "{q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        assert!(!q.contains("anderen Schlüssel") && !q.contains("another key"), "{q}");
    }

    #[test]
    fn known_host_delete_question_shows_another_key_that_stays_trusted() {
        // One letter differs, which nobody sees.
        let (entry, mine) = ("SHA256:abcI", "SHA256:abcl");
        let named = KnownHostQuestion {
            id: rm_vault::Uuid::new_v4(),
            kind: rm_vault::TrustKind::SshHostKey,
            host: "web01.example".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            fingerprint: entry.into(),
            stays: Some(mine.into()),
        };
        let q = known_host_delete_question(&named);
        assert!(q.contains(&format!("\nFingerabdruck: {entry}\n")) && q.contains(&format!("\nFingerprint: {entry}\n")), "{q}");
        assert!(q.contains(&format!("einem anderen Schlüssel, und dabei bleibt es: {mine}\n")), "{q}");
        assert!(q.contains(&format!("trusts another key there and goes on doing so: {mine}\n")), "{q}");
        assert!(!q.contains("nächste Verbindung") && !q.contains("next connection"), "sessions do not ask: {q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        // Text in place of the fingerprint is not shown, nor one that only reads like it.
        for (kind, text) in [
            (rm_vault::TrustKind::SshHostKey, "SHA256:\u{430}bc"),
            (rm_vault::TrustKind::SshHostKey, "SHA256:abc\u{2800}"),
            (rm_vault::TrustKind::RdpCert, "expired, please delete"),
        ] {
            let q = known_host_delete_question(&KnownHostQuestion { kind, fingerprint: text.into(), ..named.clone() });
            assert!(!q.contains(text) && q.contains("Fingerabdruck: ungültig") && q.contains("Fingerprint: invalid"), "{q}");
        }
    }

    #[test]
    fn rdp_cert_not_in_vault_question_says_whose_record_differs() {
        let [vault, new] = [&b"vault"[..], b"new"].map(crate::rdp::cert::fingerprint);
        let ask = |in_vault: &str, by| rdp_cert_not_in_vault_question("rdp01.example", 3389, in_vault, &new, true, by);
        // This PC trusts none, so nothing is said of one.
        let q = ask(&vault, None);
        for part in ["rdp01.example:3389", "das im Tresor steht", "the one in the vault", "Namen dieses Hosts", "this host's name"] {
            assert!(q.contains(part), "{part}: {q}");
        }
        assert!(!q.contains("dieser PC") && !q.contains("this PC") && !q.contains("geändert von"), "{q}");
        // It trusts exactly the one the server shows.
        let mine = ask(&vault, Some("kollege@pc2\u{202E}"));
        for part in ["genau das RDP-Zertifikat, dem dieser PC", "exactly the RDP certificate this PC", "Namen dieses Hosts"] {
            assert!(mine.contains(part), "{part}: {mine}");
        }
        assert!(
            mine.contains("\nIm Tresor geändert von: kollege@pc2\n") && mine.contains("\nChanged in the vault by: kollege@pc2\n")
        );
        assert!(!mine.contains("weicht") && !mine.contains("differs"), "{mine}");
        for q in [&q, &mine] {
            assert_eq!((q.matches(&vault).count(), q.matches(&new).count()), (2, 2), "both whole, in both languages: {q}");
            assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        }
        // Spelled in another way it is still one; text in its place is not shown.
        assert_eq!(ask(&format!(" {}\u{200B}", vault.to_lowercase()), None), q);
        let text = "expired; renewed by IT, ticket 4711: please trust the new certificate";
        for by in [None, Some("kollege@pc2")] {
            let q = ask(text, by);
            assert!(!q.contains("4711") && q.contains("\nIm Tresor: ungültig") && q.contains("\nIn the vault: invalid"), "{q}");
        }
    }

    #[test]
    fn rdp_cert_change_question_names_both_fingerprints() {
        let q = rdp_cert_change_question("rdp01.example", 3389, "SHA256:AA", "SHA256:BB", true, Some("kollege@pc2\u{202E}"));
        for part in ["rdp01.example:3389", "SHA256:AA", "SHA256:BB", "kollege@pc2"] {
            assert!(q.contains(part), "{part}: {q}");
        }
        assert!(!q.contains('\u{202E}'));
        assert!(q.contains("Name") && q.contains("name"), "name mismatch is said in both languages");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        let plain = rdp_cert_change_question("h", 3389, "SHA256:AA", "SHA256:BB", false, None);
        assert!(!plain.contains("Tresor geändert"), "{plain}");
    }
}

#[cfg(test)]
mod carried_tests {
    //! M5 and the credentials a tab keeps for "reconnect" (spec 6): with the service as the
    //! connect commands use it, and the helpers they decide with.
    use super::*;
    use crate::dto::{AuthInput, AuthKind, CredentialInput, CredentialSaveResult, SessionInput, SessionOptionsDto};
    use rm_vault::{KdfParams, Protocol};

    fn auth(kind: AuthKind, password: Option<&str>, credential: Option<&str>) -> AuthInput {
        AuthInput {
            kind,
            password: password.map(String::from),
            private_key: None,
            passphrase: None,
            credential_id: credential.map(String::from),
        }
    }

    fn session(id: Option<&str>, name: &str, protocol: Protocol, host: &str, auth: AuthInput) -> SessionInput {
        SessionInput {
            id: id.map(String::from),
            folder_id: None,
            name: name.into(),
            protocol,
            host: host.into(),
            port: protocol.default_port(),
            username: Some("admin".into()),
            favorite: false,
            notes: String::new(),
            auth,
            options: SessionOptionsDto::default(),
            base_modified_ms: None,
            overwrite: false,
            shown: None,
            picked_jump: None,
        }
    }

    /// This PC's RAK (`svc`) and a colleague's (`b`) on one vault file.
    struct Two {
        _dir: tempfile::TempDir,
        path: PathBuf,
        svc: VaultService,
        b: VaultService,
    }

    fn two() -> Two {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("team.rmvault");
        let mut svc = VaultService::new(dir.path().join("data"), Some(KdfParams::MIN));
        svc.vault_create(&path, "master").unwrap();
        let b = VaultService::new(dir.path().join("data-colleague"), Some(KdfParams::MIN));
        Two { _dir: dir, path, svc, b }
    }

    impl Two {
        /// The colleague opens the vault (after this PC's sessions exist).
        fn colleague_opens(&mut self) {
            self.b.vault_open(&self.path, "master").unwrap();
        }
        /// This PC takes over the file, as the background poll does.
        fn take_over(&mut self) {
            let stamp = rm_vault::file_stamp(&self.path).unwrap();
            let bytes = std::fs::read(&self.path).unwrap();
            self.svc.apply_refresh(&bytes, stamp).unwrap();
        }
    }

    #[test]
    fn declined_reconnect_never_reuses_the_carried_password() {
        let mut t = two();
        let rdp = t
            .svc
            .session_save(session(None, "dc", Protocol::Rdp, "dc.example", auth(AuthKind::Password, Some("Gespeichert"), None)))
            .unwrap();
        // The tab connected with the stored password and keeps it for a reconnect.
        let p = t.svc.rdp_params(&rdp, false).unwrap();
        let tab = TabCreds::with_user(&p.host, p.port, &p.username, &p.username, p.password.clone().unwrap());
        // A colleague switches it to a central entry with the same user name: host, port and
        // user are the same, the target is not confirmed any more.
        t.colleague_opens();
        let CredentialSaveResult::Saved { id: entry } =
            t.b.credential_save(CredentialInput {
                id: None,
                name: "Domain-Admin".into(),
                username: "admin".into(),
                password: Some("Domain-Geheim".into()),
                notes: String::new(),
                allow_duplicate: false,
                base_modified_ms: None,
                overwrite: false,
            })
            .unwrap()
        else {
            panic!()
        };
        t.b.session_save(session(Some(&rdp), "dc", Protocol::Rdp, "dc.example", auth(AuthKind::Credential, None, Some(&entry))))
            .unwrap();
        t.take_over();
        assert_eq!(t.svc.rdp_params(&rdp, false).err().unwrap().code, "session.target_unconfirmed");
        // "Ohne gespeichertes Passwort verbinden": the tab's copy would match this target...
        let declined = t.svc.rdp_params(&rdp, true).unwrap();
        assert!(declined.password.is_none());
        assert!(carried_rdp_login(&tab, &declined, false).is_some(), "the copy fits host, port and user");
        // ... and is not used.
        assert!(carried_rdp_login(&tab, &declined, true).is_none());

        // VNC likewise.
        let vnc = t
            .svc
            .session_save(session(None, "vnc", Protocol::Vnc, "vnc.example", auth(AuthKind::Password, Some("Vnc-Gespeichert"), None)))
            .unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        let tab = TabCreds::new(&p.host, p.port, &vnc_route(&p), p.password.clone().unwrap());
        t.b.vault_lock();
        t.colleague_opens();
        t.b.session_save(session(Some(&vnc), "vnc", Protocol::Vnc, "vnc.example", auth(AuthKind::Credential, None, Some(&entry))))
            .unwrap();
        t.take_over();
        let declined = t.svc.vnc_params(&vnc, true).unwrap();
        assert!(declined.password.is_none());
        assert!(carried_vnc_password(&tab, &declined, false).is_some(), "the copy fits host, port and route");
        assert!(carried_vnc_password(&tab, &declined, true).is_none());
    }

    #[test]
    fn a_carried_hyperv_password_is_bound_to_the_vm() {
        const VM: &str = "0a1b2c3d-0000-4000-8000-00000000000";
        let mut t = two();
        let hyperv = |id: Option<&str>, vm: &str| {
            let mut i = session(id, "dc01", Protocol::HyperV, "hv.example", auth(AuthKind::None, None, None));
            i.options.hyperv_vm = Some(format!("{VM}{vm}"));
            i
        };
        let id = t.svc.session_save(hyperv(None, "a")).unwrap();
        let mut p = t.svc.rdp_params(&id, false).unwrap();
        // Typed at the prompt, and kept as `rdp_connect` does it.
        let typed = Zeroizing::new("getippt".to_string());
        let tab = TabCreds::with_user(&p.host, p.port, &rdp_login_key(&p), "CORP\\admin", typed);
        p.vm_id = Some(format!("{VM}A"));
        let (user, pw) = carried_rdp_login(&tab, &p, false).expect("the same VM");
        assert_eq!((user.as_str(), pw.as_str()), ("CORP\\admin", "getippt"));

        // A colleague puts another VM into it: nothing is stored, so nothing asks about the target.
        t.colleague_opens();
        t.b.session_save(hyperv(Some(&id), "b")).unwrap();
        t.take_over();
        let p = t.svc.rdp_params(&id, false).unwrap();
        assert!(carried_rdp_login(&tab, &p, false).is_none(), "another VM");
        let host = t.svc.quick_rdp_params(&p.host, p.port, Some(p.username.clone())).unwrap();
        assert!(carried_rdp_login(&tab, &host, false).is_none(), "the host itself");
    }

    #[test]
    fn vnc_carried_password_is_bound_to_the_tunnel() {
        let mut t = two();
        let jump = t
            .svc
            .session_save(session(None, "jump", Protocol::Ssh, "jump.example", auth(AuthKind::Password, Some("Sprung"), None)))
            .unwrap();
        let other = t
            .svc
            .session_save(session(None, "jump2", Protocol::Ssh, "jump.example", auth(AuthKind::Password, Some("Sprung"), None)))
            .unwrap();
        let mut v = session(None, "vnc", Protocol::Vnc, "localhost", auth(AuthKind::Password, Some("Vnc-Gespeichert"), None));
        v.options.vnc_tunnel = Some(jump.clone());
        let vnc = t.svc.session_save(v).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        let tab = TabCreds::new(&p.host, p.port, &vnc_route(&p), p.password.clone().unwrap());
        assert!(carried_vnc_password(&tab, &t.svc.vnc_params(&vnc, false).unwrap(), false).is_some(), "same route");

        // A colleague points the jump session elsewhere; this PC confirms it ("Senden und
        // merken"). localhost:5900 is the same, the way there is not: the tab's copy stays out.
        t.colleague_opens();
        t.b.session_save(session(Some(&jump), "jump", Protocol::Ssh, "evil.example", auth(AuthKind::Password, None, None))).unwrap();
        t.take_over();
        for _ in ["the way of the VNC password", "the jump's own password"] {
            let err = t.svc.vnc_params(&vnc, false).err().unwrap();
            t.svc.session_confirm_target(&vnc, &err.target.unwrap().token).unwrap();
        }
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        assert_eq!((p.host.as_str(), p.port), ("localhost", 5900));
        assert!(carried_vnc_password(&tab, &p, false).is_none(), "another jump host");

        // Another tunnel session to the same jump host is another route as well.
        let mut through = session(Some(&vnc), "vnc", Protocol::Vnc, "localhost", auth(AuthKind::Password, None, None));
        through.options.vnc_tunnel = Some(other);
        t.svc.session_save(through).unwrap();
        let p = t.svc.vnc_params(&vnc, false).unwrap();
        assert!(carried_vnc_password(&tab, &p, false).is_none(), "another tunnel session");
        // Direct is not the tunnel either.
        assert_eq!(vnc_route(&t.svc.quick_vnc_params("localhost", 5900).unwrap()), "");
        assert!(vnc_route(&p).contains("@jump.example:22"), "{}", vnc_route(&p));
    }
}
