//! Trust-on-first-use for SSH host keys. Known keys live in the vault.

use rm_vault::{KnownHost, Protocol, TrustKind};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum HostKeyStatus {
    Trusted,
    #[serde(rename_all = "camelCase")]
    Unknown {
        other_algorithms_known: bool,
    },
    /// `changed_by`: the vault trusts the key, but a colleague (`modified_by` of the entry)
    /// put it there in place of the one this PC trusted (`old_fingerprint`).
    #[serde(rename_all = "camelCase")]
    Changed {
        old_fingerprint: String,
        changed_by: Option<String>,
    },
}

/// The host RAK connects to: as [`clean_name`](crate::text::clean_name) leaves it, without the
/// brackets an IPv6 address may stand in. They are no part of any other name either. The numbers of an
/// IPv4 address are decimal, as a person reads them: the system takes `010` for 8. One it reads the
/// same way (`001`) keeps its zeros, for keys and confirmed targets are kept under that spelling.
pub fn connect_host(host: &str) -> String {
    let clean = crate::text::clean_name(host);
    let mut h = clean.as_str();
    // Until none is left: the same name again when it is taken through here twice.
    while let Some(inner) = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        h = inner.trim();
    }
    let digits = h.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let another_in_octal = |n: &str| {
        let decimal = n.trim_start_matches('0');
        decimal.len() < n.len() && (decimal.len() > 1 || decimal > "7")
    };
    // A number alone can be the name of a PC.
    if !digits || !h.trim_end_matches('.').contains('.') || !h.split('.').any(another_in_octal) {
        return h.to_string();
    }
    let numbers = h.split('.').map(|n| match n.trim_start_matches('0') {
        "" if !n.is_empty() => "0",
        rest => rest,
    });
    numbers.collect::<Vec<_>>().join(".")
}

/// [`connect_host`] in lowercase: one spelling per host. Letter by letter, for a whole word would get
/// the Greek final sigma, which makes another name. The Kelvin sign stays: its lowercase is the letter
/// `k`, but RAK connects to the name as it is, and that is another one too.
pub fn normalize_host(host: &str) -> String {
    let lower = |part: &str| part.chars().flat_map(char::to_lowercase).collect::<String>();
    connect_host(host).split('\u{212A}').map(lower).collect::<Vec<_>>().join("\u{212A}")
}

/// What a server of `protocol` proves its identity with; `None`: nothing RAK could check.
pub fn trust_kind(protocol: Protocol) -> Option<TrustKind> {
    match protocol {
        Protocol::Ssh | Protocol::Sftp => Some(TrustKind::SshHostKey),
        Protocol::Rdp | Protocol::HyperV => Some(TrustKind::RdpCert),
        Protocol::Telnet | Protocol::Vnc | Protocol::Serial => None,
    }
}

/// OpenSSH style `SHA256:<base64 without padding>`.
pub fn fingerprint(key: &russh::keys::PublicKey) -> String {
    key.fingerprint(russh::keys::HashAlg::Sha256).to_string()
}

/// Compare a presented host key with what we know. A known host presenting a different
/// key — of the same type or of a type we have not seen from it — is `Changed` and
/// blocked: we ask the server for the known types first, so a legitimate server presents
/// the stored key, and anything else is an attack until proven otherwise.
pub fn check(known: &[KnownHost], host: &str, port: u16, algorithm: &str, fingerprint: &str) -> HostKeyStatus {
    check_confirmed(known, host, port, algorithm, fingerprint, None)
}

/// Is `s` shaped like [`fingerprint`]'s output: `SHA256:` and base64 (no spaces, no
/// control characters)? Fingerprints from the vault or the UI are checked before a dialog
/// shows them or this PC pins one.
pub fn is_ssh_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        (1..=64).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
    })
}

/// `changed_by` when the vault's entry for a target is gone, or names nobody.
pub const UNKNOWN_CHANGER: &str = "?";

/// [`check`], plus the key this PC trusted at this target last (`confirmed`, M5). The
/// known-hosts list is shared: a colleague may have replaced or deleted its entry. Then a
/// key that is not the one this PC trusted is `Changed` as well, with `changed_by` set (the
/// entry's `modified_by`, [`UNKNOWN_CHANGER`] if none or the entry is gone): that is how
/// it differs from a key the server itself changed. Exactly the key this PC trusted is
/// fine even without an entry. Only without `confirmed` (first contact) the list decides
/// alone.
pub fn check_confirmed(
    known: &[KnownHost],
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint: &str,
    confirmed: Option<&str>,
) -> HostKeyStatus {
    let host = normalize_host(host);
    let entries: Vec<&KnownHost> =
        known.iter().filter(|k| k.kind == TrustKind::SshHostKey && k.port == port && k.host == host).collect();
    let drifted = |mine: &str, by: Option<&String>| HostKeyStatus::Changed {
        old_fingerprint: mine.to_string(),
        changed_by: Some(by.cloned().unwrap_or_else(|| UNKNOWN_CHANGER.to_string())),
    };
    match (entries.iter().find(|k| k.algorithm == algorithm), confirmed) {
        (Some(k), _) if k.fingerprint_sha256 != fingerprint => {
            HostKeyStatus::Changed { old_fingerprint: k.fingerprint_sha256.clone(), changed_by: None }
        }
        (Some(k), Some(mine)) if mine != fingerprint => drifted(mine, k.modified_by.as_ref()),
        (Some(_), _) => HostKeyStatus::Trusted,
        // No entry for this key type (deleted, or never there): this PC's own record decides.
        (None, Some(mine)) if mine == fingerprint => HostKeyStatus::Trusted,
        (None, Some(mine)) => drifted(mine, None),
        (None, None) => match entries.first() {
            Some(other) => HostKeyStatus::Changed { old_fingerprint: other.fingerprint_sha256.clone(), changed_by: None },
            None => HostKeyStatus::Unknown { other_algorithms_known: false },
        },
    }
}

/// [`check_confirmed`] where this PC may have to ask again (`ask_again`): the user deleted the
/// known key on this PC and has trusted none since, or this PC knows the keys with these
/// fingerprints there, but not which it trusted last. Then the vault's list vouches for nothing: a
/// key it trusts is `Unknown`, one that differs from it stays `Changed`, and so is one that is none
/// of those this PC knows, as if it trusted one of them.
pub fn check_again(
    known: &[KnownHost],
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint: &str,
    confirmed: Option<&str>,
    ask_again: Option<&[String]>,
) -> HostKeyStatus {
    let mine = confirmed.or(ask_again.and_then(|kept| nearest(kept, fingerprint)));
    match (check_confirmed(known, host, port, algorithm, fingerprint, mine), ask_again) {
        (HostKeyStatus::Trusted, Some(_)) => match check(known, host, port, algorithm, fingerprint) {
            HostKeyStatus::Trusted => HostKeyStatus::Unknown { other_algorithms_known: false },
            by_the_list => by_the_list,
        },
        (status, _) => status,
    }
}

/// Of the keys this PC knows at a server, the one to compare `fingerprint` with: itself, else the first.
fn nearest<'a>(kept: &'a [String], fingerprint: &str) -> Option<&'a str> {
    kept.iter().find(|k| *k == fingerprint).or(kept.first()).map(String::as_str)
}

/// Trust state of an RDP server certificate that the system CAs did not vouch for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum CertStatus {
    Trusted,
    Unknown,
    /// `changed_by`: as in [`HostKeyStatus::Changed`].
    #[serde(rename_all = "camelCase")]
    Changed {
        old_fingerprint: String,
        changed_by: Option<String>,
    },
}

/// What is known about the certificate of an RDP host:port: the vault's entry and this
/// PC's own record for the session (M5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownCert {
    /// The fingerprint the vault remembers.
    pub shared: Option<String>,
    /// Who added or changed that entry last.
    pub shared_by: Option<String>,
    /// The fingerprint this PC trusted at this target last.
    pub confirmed: Option<String>,
    /// The fingerprint of the certificate a CA of the system last vouched for there on this PC.
    pub by_ca: Option<String>,
    /// As in [`check_again`].
    pub ask_again: Option<Vec<String>>,
}

impl KnownCert {
    /// Compare a presented certificate fingerprint. Unlike SSH, a change is not blocked; the
    /// caller asks the user (spec 7). As in [`check_confirmed`]: a certificate that is not the
    /// one this PC trusted is `Changed` with `changed_by` set also when the vault trusts it or
    /// has no entry any more; exactly the one this PC trusted is fine without an entry. Where a CA
    /// vouched for the server before (`by_ca`), this is no first contact: another certificate that
    /// only the vault trusts is `Changed` too. `by_ca` itself makes none trusted. Where this PC asks
    /// again (`ask_again`), one that would be trusted is `Unknown`, as in [`check_again`].
    pub fn status(&self, fingerprint: &str) -> CertStatus {
        let drifted = |mine: &str, by: Option<&String>| CertStatus::Changed {
            old_fingerprint: mine.to_string(),
            changed_by: Some(by.cloned().unwrap_or_else(|| UNKNOWN_CHANGER.to_string())),
        };
        let trusted = if self.ask_again.is_some() { CertStatus::Unknown } else { CertStatus::Trusted };
        let kept = self.ask_again.as_deref().and_then(|kept| nearest(kept, fingerprint));
        let confirmed = self.confirmed.as_deref().or(kept);
        // What this PC knows besides the vault's entry.
        let own = confirmed.or(self.by_ca.as_deref());
        match (&self.shared, confirmed) {
            (Some(k), _) if k != fingerprint => CertStatus::Changed { old_fingerprint: k.clone(), changed_by: None },
            (Some(_), _) => match own.filter(|own| *own != fingerprint) {
                Some(own) => drifted(own, self.shared_by.as_ref()),
                None => trusted,
            },
            (None, Some(mine)) if mine == fingerprint => trusted,
            (None, Some(mine)) => drifted(mine, None),
            (None, None) => CertStatus::Unknown,
        }
    }
}

/// The vault's entry for the certificate of host:port, with `confirmed` (this PC's own).
pub fn known_cert(known: &[KnownHost], host: &str, port: u16, confirmed: Option<String>) -> KnownCert {
    let host = normalize_host(host);
    let entry = known.iter().find(|k| k.kind == TrustKind::RdpCert && k.port == port && k.host == host);
    KnownCert {
        shared: entry.map(|k| k.fingerprint_sha256.clone()),
        shared_by: entry.and_then(|k| k.modified_by.clone()),
        confirmed,
        by_ca: None,
        ask_again: None,
    }
}

/// Compare a presented RDP certificate fingerprint with the one remembered for host:port.
pub fn check_cert(known: &[KnownHost], host: &str, port: u16, fingerprint: &str) -> CertStatus {
    known_cert(known, host, port, None).status(fingerprint)
}

// ----- the core's own trust question ---------------------------------------------------------

/// Room for a fingerprint in a native dialog: an RDP one (`SHA256:` and 32 hex bytes with
/// colons) is 102 characters and must be shown whole, or it cannot be compared.
pub const DIALOG_FINGERPRINT_MAX: usize = 110;

/// Where a trust question is shown: a native dialog of the core. The page has no part in it,
/// so a script in the page can neither answer it nor trust a key on its own.
#[async_trait::async_trait]
pub trait TrustDialog: Send + Sync {
    /// Is a vault open? A locked RAK trusts nothing: the answer could not be remembered, and
    /// whoever sits at a locked PC must not let a connection through.
    fn unlocked(&self) -> bool;
    /// Show `text` in the core's own dialog; `true`: "Vertrauen".
    async fn confirm(&self, text: String) -> bool;
}

/// One trust question at a time: tabs connecting to several new hosts at once do not stack
/// dialogs; the next one opens when the previous one is answered.
pub static TRUST_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Ask `dialog` whether to trust a host key or certificate (`text` names host, port and
/// fingerprint). `false` without a dialog while RAK is locked or once `cancelled` resolves
/// (the tab was closed), and `false` when RAK was locked while the dialog was open. `turn`:
/// [`TRUST_TURN`].
pub async fn ask_trust(
    dialog: &dyn TrustDialog,
    turn: &tokio::sync::Mutex<()>,
    text: String,
    cancelled: impl std::future::Future<Output = ()>,
) -> bool {
    let asked = async {
        let _turn = turn.lock().await;
        dialog.unlocked() && dialog.confirm(text).await && dialog.unlocked()
    };
    tokio::select! {
        biased;
        trusted = asked => trusted,
        () = cancelled => false,
    }
}

/// Text of the core's question before this PC trusts an SSH host key it has never seen at
/// `host:port` (German, English), or one there after all (`ask_again`, [`check_again`]). The answer
/// goes to the vault, for the whole team.
pub fn first_key_question(
    host: &str,
    port: u16,
    algorithm: &str,
    fingerprint: &str,
    other_algorithms_known: bool,
    ask_again: bool,
) -> String {
    use crate::commands::{dialog_text, dialog_url_host, DIALOG_NAME_MAX};
    let host = dialog_url_host(host);
    let algorithm = dialog_text(algorithm, DIALOG_NAME_MAX);
    let fingerprint = dialog_text(fingerprint, DIALOG_FINGERPRINT_MAX);
    let (other_de, other_en) = match other_algorithms_known {
        true => (
            "\nFür diesen Server ist bereits ein Schlüssel eines anderen Typs bekannt.",
            "\nA key of another type is already known for this server.",
        ),
        false => ("", ""),
    };
    let (why_de, why_en) = match ask_again {
        true => (
            format!(
                "Sie haben den bekannten Schlüssel von {host}:{port} gelöscht, oder dieser PC kennt dort mehrere und \
                 weiß nicht, welcher zuletzt galt. Die Identität des Servers kann nicht bestätigt werden."
            ),
            format!(
                "You deleted the known key of {host}:{port}, or this PC knows several there and cannot tell which one \
                 was valid last. The server's identity cannot be verified."
            ),
        ),
        false => (
            format!("Erste Verbindung zu {host}:{port}. Seine Identität kann noch nicht bestätigt werden."),
            format!("First connection to {host}:{port}. Its identity cannot be verified yet."),
        ),
    };
    format!(
        "{why_de}\nTyp: {algorithm}\n\
         Fingerabdruck: {fingerprint}{other_de}\n\nVergleichen Sie den Fingerabdruck mit dem des Server-Administrators. \
         Nach „Vertrauen“ merkt sich der Tresor den Schlüssel für das ganze Team.\n\n\
         {why_en}\nType: {algorithm}\n\
         Fingerprint: {fingerprint}{other_en}\n\nCompare the fingerprint with the one from the server's administrator. \
         Once trusted, the vault remembers the key for the whole team."
    )
}

/// Text of the core's question before this PC trusts an RDP (or Hyper-V console) certificate
/// that no trusted authority confirms and that it has never seen at `host:port` (German,
/// English). `name_mismatch`: the certificate is issued for another name. `ask_again`: as in
/// [`first_key_question`].
pub fn first_cert_question(host: &str, port: u16, fingerprint: &str, name_mismatch: bool, ask_again: bool) -> String {
    use crate::commands::{dialog_text, dialog_url_host};
    let host = dialog_url_host(host);
    let fingerprint = dialog_text(fingerprint, DIALOG_FINGERPRINT_MAX);
    let (name_de, name_en) = match name_mismatch {
        true => ("\nDas Zertifikat gilt nicht für den Namen dieses Hosts.", "\nThe certificate is not issued for this host's name."),
        false => ("", ""),
    };
    let (why_de, why_en) = match ask_again {
        true => (
            format!(
                "Sie haben das bekannte RDP-Zertifikat von {host}:{port} gelöscht, oder dieser PC kennt dort mehrere und \
                 weiß nicht, welches zuletzt galt. Keine vertrauenswürdige Stelle bestätigt dieses."
            ),
            format!(
                "You deleted the known RDP certificate of {host}:{port}, or this PC knows several there and cannot tell \
                 which one was valid last. No trusted authority confirms this one."
            ),
        ),
        false => (
            format!("Das RDP-Zertifikat von {host}:{port} ist diesem PC neu, und keine vertrauenswürdige Stelle bestätigt es."),
            format!("The RDP certificate of {host}:{port} is new to this PC, and no trusted authority confirms it."),
        ),
    };
    format!(
        "{why_de}\n\
         Fingerabdruck (SHA-256): {fingerprint}{name_de}\n\nVergleichen Sie den Fingerabdruck mit dem des \
         Server-Administrators. Nach „Vertrauen“ merkt sich der Tresor das Zertifikat für das ganze Team.\n\n\
         {why_en}\n\
         Fingerprint (SHA-256): {fingerprint}{name_en}\n\nCompare the fingerprint with the one from the server's \
         administrator. Once trusted, the vault remembers the certificate for the whole team."
    )
}

/// [`TrustDialog`] of the running app: the core's native dialog, attached to the window the
/// tab's connect came from.
pub struct CoreTrustDialog<'a> {
    pub app: &'a tauri::AppHandle,
    /// Label of that window.
    pub window: &'a str,
}

#[async_trait::async_trait]
impl TrustDialog for CoreTrustDialog<'_> {
    fn unlocked(&self) -> bool {
        use tauri::Manager;
        self.app.state::<crate::commands::AppState>().svc().vault_status().unlocked
    }

    async fn confirm(&self, text: String) -> bool {
        use tauri::Manager;
        // `get_window` is behind tauri's `unstable` feature; the webview window holds the window.
        let window = self.app.get_webview_window(self.window).map(|w| w.as_ref().window());
        crate::commands::native_confirm(self.app, window.as_ref(), text, "Vertrauen", "Abbrechen").await
    }
}

/// Ask in the core's own dialog (see [`ask_trust`]) for the tab `tab`. The question is
/// registered with `prompts` only so that closing the tab withdraws it; the page is not told
/// about it and cannot answer it.
pub async fn ask_trust_in_core(
    app: &tauri::AppHandle,
    window: &str,
    prompts: &crate::prompts::Prompts,
    tab: &str,
    text: String,
) -> bool {
    let (id, rx) = prompts.ask(tab);
    let dialog = CoreTrustDialog { app, window };
    let trusted = ask_trust(&dialog, &TRUST_TURN, text, async {
        let _ = rx.await;
    })
    .await;
    prompts.forget(id);
    trusted
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_vault::Uuid;

    const TEST_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ/9QOeGVFhSWwJZ4o+0bA/hsRrUDw33xjJpl/XKkEfm remote-manager-test";

    fn known(host: &str, port: u16, alg: &str, fp: &str) -> KnownHost {
        KnownHost {
            id: Uuid::new_v4(),
            host: host.into(),
            port,
            kind: TrustKind::SshHostKey,
            algorithm: alg.into(),
            fingerprint_sha256: fp.into(),
            added_ms: 0,
            modified_by: None,
        }
    }

    fn rdp(host: &str, port: u16, fp: &str) -> KnownHost {
        KnownHost { kind: TrustKind::RdpCert, ..known(host, port, "x509", fp) }
    }

    #[test]
    fn cert_unknown_then_trusted() {
        assert_eq!(check_cert(&[], "dc", 3389, "SHA256:AA"), CertStatus::Unknown);
        assert_eq!(check_cert(&[rdp("dc", 3389, "SHA256:AA")], "DC", 3389, "SHA256:AA"), CertStatus::Trusted);
    }

    #[test]
    fn cert_changed_reports_old_fingerprint() {
        assert_eq!(
            check_cert(&[rdp("dc", 3389, "SHA256:AA")], "dc", 3389, "SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: None }
        );
        assert_eq!(check_cert(&[rdp("dc", 3390, "SHA256:AA")], "dc", 3389, "SHA256:BB"), CertStatus::Unknown);
    }

    #[test]
    fn ssh_entries_do_not_count_for_rdp() {
        assert_eq!(check_cert(&[known("dc", 3389, "x509", "SHA256:AA")], "dc", 3389, "SHA256:AA"), CertStatus::Unknown);
    }

    #[test]
    fn ssh_fingerprint_shape() {
        let key = russh::keys::PublicKey::from_openssh(TEST_PUB).unwrap();
        assert!(is_ssh_fingerprint(&fingerprint(&key)));
        for bad in [
            "",
            "SHA256:",
            "MD5:aa",
            "SHA256:ab cd",
            "SHA256:ab\ncd",
            "SHA256:\u{202E}ab",
            "sha256:ab",
            &format!("SHA256:{}", "a".repeat(65)),
        ] {
            assert!(!is_ssh_fingerprint(bad), "{bad:?}");
        }
    }

    #[test]
    fn fingerprint_matches_openssh() {
        let key = russh::keys::PublicKey::from_openssh(TEST_PUB).unwrap();
        // `ssh-keygen -lf id_ed25519.pub`
        assert_eq!(fingerprint(&key), "SHA256:2LQ3wyx5tQhhfXPR42zw2LCeV8OrlZpVdwhGIjojtnI");
    }

    #[test]
    fn normalize() {
        assert_eq!(normalize_host(" Web01.Example "), "web01.example");
        assert_eq!(normalize_host("[fe80::1]"), "fe80::1");
        assert_eq!(normalize_host("\u{200B}[Fe80\u{1}::1]\u{FEFF} "), "fe80::1", "hidden characters");
        // Brackets are no part of any host, however many. Normalized twice it is the same name.
        for host in ["[Web01]", "[[Web01]]", " [ [Web01\u{3000}]\u{200B}] "] {
            assert_eq!(normalize_host(host), "web01", "{host:?}");
            assert_eq!(connect_host(host), "Web01", "{host:?}");
        }
        assert_eq!((connect_host("[web01").as_str(), connect_host("[ ]").as_str()), ("[web01", ""));
        // The numbers of an IPv4 address are decimal, as a person reads them.
        for (host, read) in
            [("192.168.1.010", "192.168.1.10"), ("[010.000.0.0005]", "10.0.0.5"), ("10.010.", "10.10."), ("10.0.0.08", "10.0.0.8")]
        {
            assert_eq!((connect_host(host).as_str(), normalize_host(host).as_str()), (read, read), "{host:?}");
        }
        // Any other name keeps its zeros, also a PC that is called by a number alone, and an address the
        // system reads the same way.
        for host in ["10.0.0.0", "192.168.001.100", "10.007.00.1", "0815", "0815.", "010.example", "web.010", "2001:0db8::0010", "."]
        {
            assert_eq!(connect_host(host), host);
        }
        // Unicode lowers the Kelvin sign to `k`: no other character passes for an ASCII one.
        let not_ascii = |c: &char| !c.is_ascii() && !crate::text::hidden_char(*c) && !c.is_whitespace();
        assert_eq!(('\u{80}'..=char::MAX).filter(not_ascii).find(|c| normalize_host(&c.to_string()).is_ascii()), None);
        assert_eq!(normalize_host("B\u{DC}CHER\u{212A}K.example"), "b\u{FC}cher\u{212A}k.example");
        assert_eq!(normalize_host("\u{39F}\u{3A3}-1.example"), "\u{3BF}\u{3C3}-1.example", "no final sigma");
    }

    #[test]
    fn unknown_trusted_changed() {
        assert_eq!(check(&[], "h", 22, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Unknown { other_algorithms_known: false });
        let k = [known("h", 22, "ssh-ed25519", "SHA256:a")];
        assert_eq!(check(&k, "H", 22, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Trusted);
        assert_eq!(
            check(&k, "h", 22, "ssh-ed25519", "SHA256:b"),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into(), changed_by: None }
        );
        // A known host suddenly presenting a key of another type is blocked like a changed key.
        assert_eq!(
            check(&k, "h", 22, "rsa-sha2-512", "SHA256:c"),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into(), changed_by: None }
        );
    }

    #[test]
    fn port_matters() {
        let k = [known("h", 22, "ssh-ed25519", "SHA256:a")];
        assert_eq!(check(&k, "h", 2222, "ssh-ed25519", "SHA256:a"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }

    #[test]
    fn a_key_the_vault_trusts_but_this_pc_did_not_is_changed() {
        let mut k = known("h", 22, "ssh-ed25519", "SHA256:neu");
        k.modified_by = Some("kollege@pc2".into());
        let k = [k];
        assert_eq!(
            check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:neu")), HostKeyStatus::Trusted);
        assert_eq!(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", None), HostKeyStatus::Trusted, "first contact");
        // A key the vault does not trust stays the plain change (or question) it was.
        assert_eq!(
            check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:neu".into(), changed_by: None }
        );
        let json = serde_json::to_value(check_confirmed(&k, "h", 22, "ssh-ed25519", "SHA256:neu", Some("x"))).unwrap();
        assert_eq!(json["changedBy"], "kollege@pc2");
    }

    #[test]
    fn a_key_only_the_vault_trusts_is_asked_about_where_the_known_one_was_deleted() {
        let vault = [known("h", 22, "ssh-ed25519", "SHA256:a"), rdp("dc", 3389, "SHA256:AA")];
        let ssh = |alg: &str, fp: &str, ask_again| check_again(&vault, "h", 22, alg, fp, None, ask_again);
        assert_eq!(ssh("ssh-ed25519", "SHA256:a", None), HostKeyStatus::Trusted);
        assert_eq!(ssh("ssh-ed25519", "SHA256:a", Some(&[])), HostKeyStatus::Unknown { other_algorithms_known: false });
        // One that differs from the list stays refused, which names the entry that is still there.
        for (alg, fp) in [("ssh-ed25519", "SHA256:b"), ("rsa-sha2-512", "SHA256:c")] {
            let changed = HostKeyStatus::Changed { old_fingerprint: "SHA256:a".into(), changed_by: None };
            assert_eq!(ssh(alg, fp, Some(&[])), changed);
        }
        let cert = |by_ca: Option<&str>| KnownCert {
            ask_again: Some(Vec::new()),
            by_ca: by_ca.map(str::to_string),
            ..known_cert(&vault, "dc", 3389, None)
        };
        assert_eq!(cert(None).status("SHA256:AA"), CertStatus::Unknown);
        assert_eq!(cert(Some("SHA256:AA")).status("SHA256:AA"), CertStatus::Unknown, "a CA vouched for it once");
        for by_ca in [None, Some("SHA256:CA")] {
            assert!(matches!(cert(by_ca).status("SHA256:BB"), CertStatus::Changed { .. }));
        }
        assert!(matches!(cert(Some("SHA256:CA")).status("SHA256:AA"), CertStatus::Changed { .. }));
    }

    #[test]
    fn where_this_pc_knows_several_keys_only_those_are_asked_about() {
        let kept = ["SHA256:a".to_string(), "SHA256:b".to_string()];
        let changed = |old: &str, by: Option<&str>| (Some(old.to_string()), by.map(str::to_string));
        let asked = (None, None);
        let ssh = |vault: &[KnownHost], alg: &str, fp: &str| match check_again(vault, "h", 22, alg, fp, None, Some(&kept)) {
            HostKeyStatus::Trusted => panic!("{alg} {fp} is trusted"),
            HostKeyStatus::Unknown { .. } => (None, None),
            HostKeyStatus::Changed { old_fingerprint, changed_by } => (Some(old_fingerprint), changed_by),
        };
        let cert = |vault: &[KnownHost], fp: &str| {
            let known = KnownCert { ask_again: Some(kept.to_vec()), ..known_cert(vault, "dc", 3389, None) };
            match known.status(fp) {
                CertStatus::Trusted => panic!("{fp} is trusted"),
                CertStatus::Unknown => (None, None),
                CertStatus::Changed { old_fingerprint, changed_by } => (Some(old_fingerprint), changed_by),
            }
        };
        for (fp, status) in [("SHA256:a", &asked), ("SHA256:b", &asked), ("SHA256:evil", &changed("SHA256:a", Some("kollege@pc2")))] {
            let by = Some("kollege@pc2".to_string());
            assert_eq!(
                ssh(&[KnownHost { modified_by: by.clone(), ..known("h", 22, "ssh-ed25519", fp) }], "ssh-ed25519", fp),
                *status
            );
            assert_eq!(cert(&[KnownHost { modified_by: by, ..rdp("dc", 3389, fp) }], fp), *status);
        }
        // Without an entry in the vault.
        for (fp, status) in [("SHA256:a", &asked), ("SHA256:b", &asked), ("SHA256:evil", &changed("SHA256:a", Some(UNKNOWN_CHANGER)))]
        {
            assert_eq!((ssh(&[], "ssh-ed25519", fp), cert(&[], fp)), (status.clone(), status.clone()), "{fp}");
        }
        // One of them that differs from the vault's entry stays refused, of whatever type.
        let vault = [known("h", 22, "ssh-ed25519", "SHA256:b"), rdp("dc", 3389, "SHA256:b")];
        for algorithm in ["ssh-ed25519", "ssh-rsa"] {
            assert_eq!(ssh(&vault, algorithm, "SHA256:a"), changed("SHA256:b", None), "{algorithm}");
        }
        assert_eq!(cert(&vault, "SHA256:a"), changed("SHA256:b", None));
    }

    #[test]
    fn a_cert_the_vault_trusts_but_this_pc_did_not_is_changed() {
        let mut e = rdp("dc", 3389, "SHA256:BB");
        e.modified_by = Some("kollege@pc2".into());
        let mine = known_cert(&[e.clone()], "DC", 3389, Some("SHA256:AA".into()));
        assert_eq!(
            mine.status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(mine.status("SHA256:CC"), CertStatus::Changed { old_fingerprint: "SHA256:BB".into(), changed_by: None });
        assert_eq!(known_cert(&[e.clone()], "dc", 3389, Some("SHA256:BB".into())).status("SHA256:BB"), CertStatus::Trusted);
        assert_eq!(known_cert(&[e], "dc", 3389, None).status("SHA256:BB"), CertStatus::Trusted, "first contact");
    }

    #[test]
    fn a_cert_only_the_vault_trusts_is_changed_where_a_ca_vouched_for_another_one() {
        let mut e = rdp("dc", 3389, "SHA256:BB");
        e.modified_by = Some("kollege@pc2".into());
        let after_ca = |known: &[KnownHost], confirmed: Option<&str>| KnownCert {
            by_ca: Some("SHA256:CA".into()),
            ..known_cert(known, "dc", 3389, confirmed.map(str::to_string))
        };
        let vault = [e];
        assert_eq!(
            after_ca(&vault, None).status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:CA".into(), changed_by: Some("kollege@pc2".into()) }
        );
        assert_eq!(after_ca(&vault, Some("SHA256:BB")).status("SHA256:BB"), CertStatus::Trusted, "trusted here: asked once");
        // The CA's certificate itself, once the check fails: as without the CA.
        assert_eq!(after_ca(&[], None).status("SHA256:CA"), CertStatus::Unknown);
        assert_eq!(after_ca(&[], None).status("SHA256:BB"), CertStatus::Unknown);
        assert_eq!(after_ca(&[rdp("dc", 3389, "SHA256:CA")], None).status("SHA256:CA"), CertStatus::Trusted);
    }

    #[test]
    fn deleted_entry_with_confirmed_fingerprint_is_a_changed_key_ssh() {
        // The vault forgot the key (a colleague deleted the entry); this PC still knows its own.
        let unknown = Some(UNKNOWN_CHANGER.to_string());
        assert_eq!(
            check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: unknown.clone() }
        );
        // Only an entry for another key type is left: the same.
        let other = [known("h", 22, "rsa-sha2-512", "SHA256:rsa")];
        assert_eq!(
            check_confirmed(&other, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: unknown }
        );
        // An entry naming nobody still marks the change as the vault's.
        let replaced = [known("h", 22, "ssh-ed25519", "SHA256:neu")];
        assert_eq!(
            check_confirmed(&replaced, "h", 22, "ssh-ed25519", "SHA256:neu", Some("SHA256:alt")),
            HostKeyStatus::Changed { old_fingerprint: "SHA256:alt".into(), changed_by: Some("?".into()) }
        );
        // First contact (nothing confirmed here): asked as before.
        assert_eq!(
            check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:neu", None),
            HostKeyStatus::Unknown { other_algorithms_known: false }
        );
    }

    #[test]
    fn deleted_entry_with_confirmed_fingerprint_is_a_changed_key_rdp() {
        assert_eq!(
            known_cert(&[], "dc", 3389, Some("SHA256:AA".into())).status("SHA256:BB"),
            CertStatus::Changed { old_fingerprint: "SHA256:AA".into(), changed_by: Some(UNKNOWN_CHANGER.into()) }
        );
        assert_eq!(known_cert(&[], "dc", 3389, None).status("SHA256:BB"), CertStatus::Unknown, "first contact");
    }

    #[test]
    fn deleted_entry_but_same_key_is_fine() {
        assert_eq!(check_confirmed(&[], "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")), HostKeyStatus::Trusted);
        let other = [known("h", 22, "rsa-sha2-512", "SHA256:rsa")];
        assert_eq!(check_confirmed(&other, "h", 22, "ssh-ed25519", "SHA256:alt", Some("SHA256:alt")), HostKeyStatus::Trusted);
        assert_eq!(known_cert(&[], "dc", 3389, Some("SHA256:AA".into())).status("SHA256:AA"), CertStatus::Trusted);
    }

    /// The core's dialog in tests: records what it showed and answers `answer`. `lock_on_answer`:
    /// RAK locks while the dialog is open.
    struct FakeDialog {
        answer: bool,
        unlocked: std::sync::atomic::AtomicBool,
        lock_on_answer: bool,
        texts: std::sync::Mutex<Vec<String>>,
        open: std::sync::atomic::AtomicUsize,
        most_open: std::sync::atomic::AtomicUsize,
    }

    impl FakeDialog {
        fn new(answer: bool) -> Self {
            FakeDialog {
                answer,
                unlocked: true.into(),
                lock_on_answer: false,
                texts: Default::default(),
                open: Default::default(),
                most_open: Default::default(),
            }
        }

        fn texts(&self) -> Vec<String> {
            self.texts.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl TrustDialog for FakeDialog {
        fn unlocked(&self) -> bool {
            self.unlocked.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn confirm(&self, text: String) -> bool {
            use std::sync::atomic::Ordering::SeqCst;
            let open = self.open.fetch_add(1, SeqCst) + 1;
            self.most_open.fetch_max(open, SeqCst);
            self.texts.lock().unwrap().push(text);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            if self.lock_on_answer {
                self.unlocked.store(false, SeqCst);
            }
            self.open.fetch_sub(1, SeqCst);
            self.answer
        }
    }

    fn never() -> std::future::Pending<()> {
        std::future::pending()
    }

    #[tokio::test]
    async fn first_contact_is_trusted_only_by_the_native_answer() {
        let turn = tokio::sync::Mutex::new(());
        let yes = FakeDialog::new(true);
        let text = first_key_question("web01.example", 22, "ssh-ed25519", "SHA256:abc", false, false);
        assert!(ask_trust(&yes, &turn, text.clone(), never()).await);
        assert_eq!(yes.texts(), std::slice::from_ref(&text), "asked exactly once, with the shown text");
        let no = FakeDialog::new(false);
        assert!(!ask_trust(&no, &turn, text, never()).await, "Abbrechen trusts nothing");
    }

    #[tokio::test]
    async fn a_locked_rak_trusts_nothing() {
        let turn = tokio::sync::Mutex::new(());
        let locked = FakeDialog::new(true);
        locked.unlocked.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!ask_trust(&locked, &turn, "q".into(), never()).await);
        assert!(locked.texts().is_empty(), "no dialog over the lock screen");
        // Locked while the dialog was open: "Vertrauen" counts for nothing.
        let mut late = FakeDialog::new(true);
        late.lock_on_answer = true;
        assert!(!ask_trust(&late, &turn, "q".into(), never()).await);
        assert_eq!(late.texts().len(), 1);
    }

    #[tokio::test]
    async fn closing_the_tab_withdraws_the_question() {
        let turn = tokio::sync::Mutex::new(());
        let yes = FakeDialog::new(true);
        // Another question holds the turn: this one waits and the tab is closed meanwhile.
        let held = turn.lock().await;
        let prompts = crate::prompts::Prompts::default();
        let (_, rx) = prompts.ask("t1");
        let asked = ask_trust(&yes, &turn, "q".into(), async {
            let _ = rx.await;
        });
        let close = async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            prompts.cancel_tab("t1");
        };
        let (trusted, ()) = tokio::join!(asked, close);
        drop(held);
        assert!(!trusted);
        assert!(yes.texts().is_empty(), "no dialog for a closed tab");
    }

    #[tokio::test]
    async fn one_trust_question_at_a_time() {
        let turn = tokio::sync::Mutex::new(());
        let dialog = FakeDialog::new(true);
        let (a, b) = tokio::join!(ask_trust(&dialog, &turn, "a".into(), never()), ask_trust(&dialog, &turn, "b".into(), never()));
        assert!(a && b);
        assert_eq!(dialog.texts().len(), 2);
        assert_eq!(dialog.most_open.load(std::sync::atomic::Ordering::SeqCst), 1, "dialogs do not stack");
    }

    #[test]
    fn first_key_question_shows_host_type_and_whole_fingerprint() {
        let key = russh::keys::PublicKey::from_openssh(TEST_PUB).unwrap();
        let fp = fingerprint(&key);
        let q = first_key_question("web01.example\u{202E}", 2222, "ssh-ed25519", &fp, false, false);
        for part in ["web01.example:2222", "ssh-ed25519", fp.as_str(), "Fingerabdruck", "Fingerprint", "ganze Team", "whole team"] {
            assert!(q.contains(part), "{part}: {q}");
        }
        assert!(!q.contains('\u{202E}'), "hidden characters are left out");
        assert!(!q.contains("anderen Typs"), "{q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        let other = first_key_question("h", 22, "rsa-sha2-512", &fp, true, false);
        assert!(other.contains("anderen Typs") && other.contains("another type"), "{other}");
        // A look-alike name shows its ASCII form.
        assert!(first_key_question("bänk.example", 22, "ssh-ed25519", &fp, false, false).contains("xn--"));
        let v6 = first_key_question("2001:db8::1", 22, "ssh-ed25519", &fp, false, false);
        assert!(v6.contains("zu [2001:db8::1]:22.") && v6.contains("to [2001:db8::1]:22."), "{v6}");
    }

    #[test]
    fn where_a_known_key_was_deleted_or_is_unclear_the_question_does_not_speak_of_a_first_contact() {
        let fp = "SHA256:abc";
        let key = |ask_again| first_key_question("web01.example", 22, "ssh-ed25519", fp, false, ask_again);
        let cert = |ask_again| first_cert_question("web01.example", 3389, fp, false, ask_again);
        for (first, again, port) in [(key(false), key(true), 22), (cert(false), cert(true), 3389)] {
            for new in ["Erste Verbindung", "First connection", "diesem PC neu", "new to this PC"] {
                assert!(!again.contains(new), "{new}: {again}");
            }
            assert!(!first.contains("gelöscht") && !first.contains("deleted"), "{first}");
            for part in ["gelöscht", "kennt dort mehrere", "You deleted", "knows several", fp, "ganze Team", "whole team"] {
                assert!(again.contains(part), "{part}: {again}");
            }
            assert_eq!(again.matches(&format!("web01.example:{port}")).count(), 2, "in both languages: {again}");
            assert!(again.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {again}");
        }
    }

    #[test]
    fn first_cert_question_shows_host_and_whole_fingerprint() {
        let fp = crate::rdp::cert::fingerprint(b"certificate");
        assert_eq!(fp.len(), 102);
        let q = first_cert_question("hv01.example", 2179, &fp, false, false);
        for part in ["hv01.example:2179", fp.as_str(), "ganze Team", "whole team"] {
            assert!(q.contains(part), "{part}: {q}");
        }
        assert!(!q.contains('…'), "not cut short: {q}");
        assert!(!q.contains("Namen dieses Hosts"), "{q}");
        assert!(q.lines().all(|l| !l.starts_with(' ')), "no indentation in the dialog: {q}");
        let mismatch = first_cert_question("10.0.0.5", 3389, &fp, true, false);
        assert!(mismatch.contains("Namen dieses Hosts") && mismatch.contains("this host's name"), "{mismatch}");
        let v6 = first_cert_question("2001:db8::1", 3389, &fp, false, false);
        assert!(v6.contains("von [2001:db8::1]:3389 ist") && v6.contains("of [2001:db8::1]:3389 is"), "{v6}");
    }

    #[test]
    fn rdp_entries_are_ignored() {
        let mut k = known("h", 22, "ssh-ed25519", "SHA256:a");
        k.kind = TrustKind::RdpCert;
        assert_eq!(check(&[k], "h", 22, "ssh-ed25519", "SHA256:b"), HostKeyStatus::Unknown { other_algorithms_known: false });
    }
}
