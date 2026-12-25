//! RDP certificate policy (spec 7): system CA + hostname, otherwise a remembered SHA-256
//! fingerprint. The TLS callback cannot wait for the user, so it records the question and
//! rejects; the caller asks and reconnects with the confirmed fingerprint.

use std::sync::{Arc, Mutex};

use serde::Serialize;
use sha2::{Digest, Sha256};

pub use crate::hostkeys::CertStatus;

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
    Ask { fingerprint: String, old_fingerprint: Option<String>, changed_by: Option<String> },
}

/// Accept a known fingerprint or exactly the one the user just confirmed; ask otherwise.
pub fn decide(status: &CertStatus, fingerprint: &str, confirmed: Option<&str>) -> CertDecision {
    if *status == CertStatus::Trusted || confirmed == Some(fingerprint) {
        return CertDecision::Accept;
    }
    let (old_fingerprint, changed_by) = match status {
        CertStatus::Changed { old_fingerprint, changed_by } => (Some(old_fingerprint.clone()), changed_by.clone()),
        _ => (None, None),
    };
    CertDecision::Ask { fingerprint: fingerprint.to_string(), old_fingerprint, changed_by }
}

/// What the user is asked after the strict check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertAsk {
    pub fingerprint: String,
    /// Set when the certificate changed since it was remembered.
    pub old_fingerprint: Option<String>,
    /// The certificate is not issued for the host name we connect to (it may still come
    /// from a trusted authority): the dialog says so.
    pub name_mismatch: bool,
    /// The vault trusts this certificate: this colleague put it there in place of the one this
    /// PC trusted (M5).
    pub changed_by: Option<String>,
}

/// Text of the core's own native question for `ask` at host:port: the first-contact question
/// (`ask_again`: it is none, [`crate::hostkeys::KnownCert::ask_again`]), or the one with both
/// fingerprints when the certificate changed.
pub fn trust_question(host: &str, port: u16, ask: &CertAsk, ask_again: bool) -> String {
    match &ask.old_fingerprint {
        None => crate::hostkeys::first_cert_question(host, port, &ask.fingerprint, ask.name_mismatch, ask_again),
        Some(old) => {
            crate::commands::rdp_cert_change_question(host, port, old, &ask.fingerprint, ask.name_mismatch, ask.changed_by.as_deref())
        }
    }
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
                CertDecision::Ask { fingerprint, old_fingerprint, changed_by } => {
                    let name_mismatch = is_name_mismatch(error);
                    s.question = Some(CertAsk { fingerprint, old_fingerprint, name_mismatch, changed_by });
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
        let mut ask = CertAsk { fingerprint: fp.clone(), old_fingerprint: None, name_mismatch: true, changed_by: None };
        let first = trust_question("dc01.example", 3389, &ask, false);
        assert!(first.contains("dc01.example:3389") && first.contains(&fp), "whole fingerprint: {first}");
        assert!(first.contains("neu") && first.contains("is new to this PC"), "{first}");
        assert!(first.contains("Namen dieses Hosts") && first.contains("this host's name"), "{first}");
        let again = trust_question("dc01.example", 3389, &ask, true);
        assert!(again.contains(&fp) && again.contains("You deleted") && !again.contains("is new to this PC"), "{again}");
        let old = fingerprint(b"old");
        ask.old_fingerprint = Some(old.clone());
        ask.changed_by = Some("kollege@pc2".into());
        let changed = trust_question("dc01.example", 3389, &ask, false);
        assert!(changed.contains(&old) && changed.contains(&fp), "both fingerprints whole: {changed}");
        assert!(changed.contains("kollege@pc2") && changed.contains("differs from the one this PC last trusted"), "{changed}");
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
    fn decide_unknown_asks_without_old() {
        assert_eq!(
            decide(&CertStatus::Unknown, "SHA256:AA", None),
            CertDecision::Ask { fingerprint: "SHA256:AA".into(), old_fingerprint: None, changed_by: None }
        );
    }

    #[test]
    fn decide_changed_asks_with_old() {
        assert_eq!(
            decide(
                &CertStatus::Changed { old_fingerprint: "SHA256:OLD".into(), changed_by: Some("kollege@pc2".into()) },
                "SHA256:NEW",
                None
            ),
            CertDecision::Ask {
                fingerprint: "SHA256:NEW".into(),
                old_fingerprint: Some("SHA256:OLD".into()),
                changed_by: Some("kollege@pc2".into())
            }
        );
    }

    #[test]
    fn decide_confirmed_matching_accepts() {
        assert_eq!(decide(&CertStatus::Unknown, "SHA256:AA", Some("SHA256:AA")), CertDecision::Accept);
        assert!(matches!(decide(&CertStatus::Unknown, "SHA256:BB", Some("SHA256:AA")), CertDecision::Ask { .. }));
    }

    fn lookup(status: CertStatus) -> CertStatusLookup {
        Arc::new(move |_fp: &str| status.clone())
    }

    #[test]
    fn gate_captures_question_and_rejects() {
        let gate = CertGate::new(lookup(CertStatus::Unknown), None);
        let cb = gate.callback();
        assert!(!cb(b"der-bytes", "dc01", "UnknownIssuer"));
        assert_eq!(
            gate.take_question(),
            Some(CertAsk { fingerprint: fingerprint(b"der-bytes"), old_fingerprint: None, name_mismatch: false, changed_by: None })
        );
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
