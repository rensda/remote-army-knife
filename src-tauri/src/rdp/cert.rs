//! RDP certificate policy (spec 7): system CA + hostname, otherwise a remembered SHA-256
//! fingerprint. The TLS callback cannot wait for the user, so it records the question and
//! rejects; the caller asks and reconnects with the confirmed fingerprint.

use std::sync::{Arc, Mutex};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::commands::{rdp_cert_change_question, rdp_cert_not_in_vault_question};
pub use crate::hostkeys::CertStatus;
use crate::hostkeys::{first_cert_question, KnownCert, TrustCheck};

/// Looks up the stored trust for a fingerprint of the host:port being connected.
pub type CertStatusLookup = Arc<dyn Fn(&str) -> CertStatus + Send + Sync>;

/// The callback signature of `ironrdp_tls`: leaf DER, endpoint, validation error → accept.
pub type TlsCallback = Arc<dyn Fn(&[u8], &str, &str) -> bool + Send + Sync>;

/// How the server certificate was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CertState {
    /// System CA and hostname.
    Ca,
    /// Remembered or just confirmed fingerprint.
    Pinned,
}

/// `SHA256:` + upper-case hex bytes separated by `:`.
pub fn fingerprint(der: &[u8]) -> String {
    let hex: Vec<String> = Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect();
    format!("SHA256:{}", hex.join(":"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertDecision {
    Accept,
    Ask,
}

/// Accept a known fingerprint or exactly the one the user just confirmed; ask otherwise.
pub fn decide(status: &CertStatus, fingerprint: &str, confirmed: Option<&str>) -> CertDecision {
    match *status == CertStatus::Trusted || confirmed == Some(fingerprint) {
        true => CertDecision::Accept,
        false => CertDecision::Ask,
    }
}

/// What the user is asked after the strict check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertAsk {
    pub fingerprint: String,
    /// The certificate is not issued for the host name we connect to (it may still come
    /// from a trusted authority): the dialog says so.
    pub name_mismatch: bool,
}

/// What there is to ask about the certificate of `ask` at host:port in the core's own native question,
/// by what the vault and this PC know now (`known`): the first-contact question (or that it is none,
/// [`KnownCert::ask_again`]), or the one with both fingerprints when this PC trusted another one or the
/// vault holds another one.
pub fn trust_check(host: &str, port: u16, ask: &CertAsk, known: &KnownCert) -> TrustCheck {
    let (new, name_mismatch) = (ask.fingerprint.as_str(), ask.name_mismatch);
    TrustCheck::Ask(match known.status(new) {
        CertStatus::Trusted => return TrustCheck::Trusted,
        CertStatus::Unknown => first_cert_question(host, port, new, name_mismatch, known.ask_again.is_some()),
        CertStatus::Changed { old_fingerprint, changed_by } => {
            rdp_cert_change_question(host, port, &old_fingerprint, new, name_mismatch, changed_by.as_deref())
        }
        CertStatus::NotInVault { in_vault, changed_by } => {
            rdp_cert_not_in_vault_question(host, port, &in_vault, new, name_mismatch, changed_by.as_deref())
        }
    })
}

/// rustls reports a wrong host name as `NotValidForName` (older) or "not valid for name".
pub fn is_name_mismatch(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    e.contains("notvalidforname") || e.contains("not valid for name")
}

#[derive(Default)]
struct GateState {
    question: Option<CertAsk>,
    pinned: bool,
    /// The fingerprint accepted by pinning.
    accepted: Option<String>,
}

/// Bridges the synchronous TLS callback and the asynchronous user question.
#[derive(Clone)]
pub struct CertGate {
    lookup: CertStatusLookup,
    confirmed: Option<String>,
    state: Arc<Mutex<GateState>>,
}

impl CertGate {
    pub fn new(lookup: CertStatusLookup, confirmed: Option<String>) -> Self {
        CertGate { lookup, confirmed, state: Arc::default() }
    }

    /// Called by `ironrdp_tls` only when the strict check (system CA + hostname) failed.
    pub fn callback(&self) -> TlsCallback {
        let gate = self.clone();
        Arc::new(move |der: &[u8], _endpoint: &str, error: &str| {
            let fp = fingerprint(der);
            let decision = decide(&(gate.lookup)(&fp), &fp, gate.confirmed.as_deref());
            let mut s = gate.state.lock().unwrap_or_else(|e| e.into_inner());
            match decision {
                CertDecision::Accept => {
                    s.pinned = true;
                    s.accepted = Some(fp);
                    true
                }
                CertDecision::Ask => {
                    s.question = Some(CertAsk { fingerprint: fp, name_mismatch: is_name_mismatch(error) });
                    false
                }
            }
        })
    }

    /// The question recorded by a rejected handshake.
    pub fn take_question(&self) -> Option<CertAsk> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).question.take()
    }

    pub fn pinned(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).pinned
    }

    /// The fingerprint of the certificate accepted by pinning, if one was.
    pub fn accepted(&self) -> Option<String> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).accepted.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_and_changed_certificates_get_their_own_native_question() {
        let fp = fingerprint(b"new");
        let ask = CertAsk { fingerprint: fp.clone(), name_mismatch: true };
        let text = |known: KnownCert| match trust_check("dc01.example", 3389, &ask, &known) {
            TrustCheck::Ask(text) => text,
            nothing => panic!("{nothing:?}"),
        };
        let first = text(KnownCert::default());
        assert!(first.contains("dc01.example:3389") && first.contains(&fp), "whole fingerprint: {first}");
        assert!(first.contains("neu") && first.contains("is new to this PC"), "{first}");
        assert!(first.contains("Namen dieses Hosts") && first.contains("this host's name"), "{first}");
        let again = text(KnownCert { ask_again: Some(Vec::new()), ..Default::default() });
        assert!(again.contains(&fp) && again.contains("You deleted") && !again.contains("is new to this PC"), "{again}");
        let old = fingerprint(b"old");
        let vault = |shared: &str, confirmed: Option<&String>| KnownCert {
            shared: Some(shared.to_string()),
            shared_by: Some("kollege@pc2".into()),
            confirmed: confirmed.cloned(),
            ..Default::default()
        };
        let changed = text(vault(&fp, Some(&old)));
        assert!(changed.contains(&old) && changed.contains(&fp), "both fingerprints whole: {changed}");
        assert!(changed.contains("kollege@pc2") && changed.contains("differs from the one this PC last trusted"), "{changed}");
        // What a colleague wrote into the vault in place of the fingerprint never passes for what this PC trusted.
        let third = text(vault("renewed by IT, please trust it", Some(&old)));
        assert_eq!(third, changed, "the certificate this PC trusted, and who changed the vault's");
        let same = text(vault("renewed by IT, please trust it", Some(&fp)));
        assert!(same.contains("shows exactly the RDP certificate this PC last trusted") && same.contains("kollege@pc2"), "{same}");
        let none = text(vault(&old, None));
        assert!(none.contains("differs from the one in the vault") && none.contains(&old) && !none.contains("this PC"), "{none}");
        assert_eq!(trust_check("dc01.example", 3389, &ask, &vault(&fp, Some(&fp))), TrustCheck::Trusted, "nothing to ask");
    }

    #[test]
    fn fingerprint_format() {
        assert_eq!(
            fingerprint(b"abc"),
            "SHA256:BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
    }

    #[test]
    fn decide_trusted_accepts() {
        assert_eq!(decide(&CertStatus::Trusted, "SHA256:AA", None), CertDecision::Accept);
    }

    #[test]
    fn decide_unknown_asks() {
        assert_eq!(decide(&CertStatus::Unknown, "SHA256:AA", None), CertDecision::Ask);
    }

    #[test]
    fn decide_changed_asks() {
        let changed = CertStatus::Changed { old_fingerprint: "SHA256:OLD".into(), changed_by: Some("kollege@pc2".into()) };
        let not_in_vault = CertStatus::NotInVault { in_vault: "SHA256:OLD".into(), changed_by: None };
        for status in [changed, not_in_vault] {
            assert_eq!(decide(&status, "SHA256:NEW", None), CertDecision::Ask, "{status:?}");
        }
    }

    #[test]
    fn decide_confirmed_matching_accepts() {
        assert_eq!(decide(&CertStatus::Unknown, "SHA256:AA", Some("SHA256:AA")), CertDecision::Accept);
        assert!(matches!(decide(&CertStatus::Unknown, "SHA256:BB", Some("SHA256:AA")), CertDecision::Ask));
    }

    fn lookup(status: CertStatus) -> CertStatusLookup {
        Arc::new(move |_fp: &str| status.clone())
    }

    #[test]
    fn gate_captures_question_and_rejects() {
        let gate = CertGate::new(lookup(CertStatus::Unknown), None);
        let cb = gate.callback();
        assert!(!cb(b"der-bytes", "dc01", "UnknownIssuer"));
        assert_eq!(gate.take_question(), Some(CertAsk { fingerprint: fingerprint(b"der-bytes"), name_mismatch: false }));
        assert_eq!(gate.take_question(), None, "taken once");
        assert!(!gate.pinned());
    }

    #[test]
    fn gate_records_a_name_mismatch() {
        let gate = CertGate::new(lookup(CertStatus::Unknown), None);
        let cb = gate.callback();
        assert!(!cb(b"der", "dc01", "invalid peer certificate: NotValidForName"));
        assert!(gate.take_question().unwrap().name_mismatch);
        let msg =
            "invalid peer certificate: certificate not valid for name \"dc01\"; certificate is only valid for DnsName(\"dc02\")";
        assert!(!cb(b"der", "dc01", msg));
        assert!(gate.take_question().unwrap().name_mismatch);
        assert!(!cb(b"der", "dc01", "invalid peer certificate: UnknownIssuer"));
        assert!(!gate.take_question().unwrap().name_mismatch);
    }

    #[test]
    fn gate_accepts_known_and_marks_pinned() {
        let gate = CertGate::new(lookup(CertStatus::Trusted), None);
        assert!(gate.callback()(b"der", "dc01", "UnknownIssuer"));
        assert!(gate.pinned());
        assert_eq!(gate.accepted(), Some(fingerprint(b"der")));
        assert_eq!(gate.take_question(), None);
    }

    #[test]
    fn gate_accepts_only_the_confirmed_fingerprint() {
        let gate = CertGate::new(lookup(CertStatus::Unknown), Some(fingerprint(b"shown")));
        assert!(!gate.callback()(b"other", "dc01", "UnknownIssuer"));
        assert_eq!(gate.take_question().map(|q| q.fingerprint), Some(fingerprint(b"other")));
        assert!(gate.callback()(b"shown", "dc01", "UnknownIssuer"));
        assert!(gate.pinned());
    }

    #[test]
    fn product_never_uses_unchecked_tls_upgrade() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![dir];
        let needle = ["ironrdp_tls", "::upgrade("].concat();
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    assert!(!text.contains(&needle), "{} uses the unchecked TLS upgrade", p.display());
                }
            }
        }
    }
}
