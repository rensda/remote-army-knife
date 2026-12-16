//! Unlock the vault with Windows Hello or Touch ID (spec 21).
//!
//! What is kept: the vault key's [`rm_vault::UnlockKey`] (the Argon2id output of the master
//! password, never the password), wrapped with XChaCha20-Poly1305 in a small file next to
//! the settings ([`blob`]). The wrapping key comes from HKDF-SHA256 over a secret only the
//! platform hands out after the user proved presence:
//! - Windows: the signature of a Windows Hello key credential (TPM-backed RSA, PKCS#1 v1.5,
//!   deterministic) over a random challenge kept in the blob. Without Windows Hello there is
//!   no signature and no key.
//! - macOS: 32 random bytes in the login keychain, read only after a Touch ID prompt
//!   (`LAContext`). A gate, not a binding: an ad-hoc signed RAK cannot use keychain items
//!   bound to Touch ID.
//!
//! Unlocking then goes through the same open path as the master password
//! ([`crate::service::VaultService::vault_open_with_key`]). Enrolments are per PC and per
//! vault file ([`Enrollment`] in the settings, by mark key). A changed master password (also
//! by a colleague) changes the vault key: the enrolment no longer fits, is removed, and the
//! user is told so.

pub mod blob;
pub mod flow;
#[cfg(any(windows, test))]
mod rsa_check;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(test)]
pub mod fake;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// How this PC proves the user's presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Method {
    WindowsHello,
    TouchId,
}

impl Method {
    /// Byte in the blob header.
    pub(crate) fn tag(self) -> u8 {
        match self {
            Method::WindowsHello => 1,
            Method::TouchId => 2,
        }
    }

    pub(crate) fn from_tag(t: u8) -> Option<Method> {
        match t {
            1 => Some(Method::WindowsHello),
            2 => Some(Method::TouchId),
            _ => None,
        }
    }
}

/// Whether biometric unlock can be turned on here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Availability {
    Available,
    /// The hardware or the feature exists, but the user has not set it up (no Windows Hello
    /// PIN, no fingerprint enrolled).
    NotSetUp,
    /// Not on this system (Linux, an older Windows, a Mac without Touch ID).
    Unsupported,
}

/// One vault file this PC unlocks biometrically, kept in the settings by mark key. Nothing
/// secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Enrollment {
    /// 32 hex digits: names the platform credential and the blob file.
    pub id: String,
    pub method: Method,
    /// [`rm_vault::key_fingerprint`] of the vault key it was made for, hex.
    pub key: String,
    /// When it was turned on (ms since 1970, UTC).
    pub created_ms: i64,
}

/// What a provider fails with. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BioError {
    /// The user cancelled the prompt or chose the password instead: the enrolment stays.
    Canceled,
    /// Too many failed attempts; the system unlocks it again (PIN, password): stays.
    Locked,
    /// The platform credential is gone (Windows Hello reset, keychain item deleted): the
    /// enrolment can never work again.
    Gone,
    /// The platform cannot do what this needs (no Windows Hello, a signature that is not
    /// deterministic).
    Unsupported,
    /// Anything else; the text is for the log only.
    Failed(String),
}

/// A platform secret handed out after the user proved presence: the input of the HKDF that
/// makes the wrapping key ([`blob::wrapping_key`]).
pub type PlatformSecret = Zeroizing<Vec<u8>>;

/// What an enrolment yields: the secret, and what the provider needs back at unlock (kept
/// in the blob, authenticated, not secret: the Windows challenge, a hash of the enrolled
/// fingerprints on macOS).
pub struct Enrolled {
    pub secret: PlatformSecret,
    pub data: Vec<u8>,
}

/// Windows Hello, Touch ID, or nothing. All calls may block (prompts): never on the UI
/// thread, never holding the service lock.
pub trait BiometricProvider: Send + Sync {
    /// The method this platform offers at all; `None` = never (the option is hidden).
    fn method(&self) -> Option<Method>;

    /// Whether it can be used now. May take a moment (asks the system).
    fn availability(&self) -> Availability;

    /// Create the platform credential `name` (replacing one of that name) and prompt the user
    /// once. `reason` is shown where the platform shows one.
    fn enroll(&self, name: &str, reason: &str) -> Result<Enrolled, BioError>;

    /// Prompt the user and hand out the secret of `name`; `data` is what [`Self::enroll`]
    /// returned with it.
    fn unlock(&self, name: &str, data: &[u8], reason: &str) -> Result<PlatformSecret, BioError>;

    /// Delete the platform credential `name`. One that is not there is no error.
    fn remove(&self, name: &str) -> Result<(), BioError>;
}

/// No biometric unlock on this system (Linux, other targets).
pub struct Unsupported;

impl BiometricProvider for Unsupported {
    fn method(&self) -> Option<Method> {
        None
    }
    fn availability(&self) -> Availability {
        Availability::Unsupported
    }
    fn enroll(&self, _: &str, _: &str) -> Result<Enrolled, BioError> {
        Err(BioError::Unsupported)
    }
    fn unlock(&self, _: &str, _: &[u8], _: &str) -> Result<PlatformSecret, BioError> {
        Err(BioError::Unsupported)
    }
    fn remove(&self, _: &str) -> Result<(), BioError> {
        Ok(())
    }
}

/// The provider of this platform, kept as Tauri state.
pub struct Biometric {
    pub provider: Box<dyn BiometricProvider>,
}

impl Biometric {
    pub fn platform() -> Biometric {
        #[cfg(windows)]
        let provider: Box<dyn BiometricProvider> = Box::new(windows::WindowsHello);
        #[cfg(target_os = "macos")]
        let provider: Box<dyn BiometricProvider> = Box::new(macos::TouchId);
        #[cfg(not(any(windows, target_os = "macos")))]
        let provider: Box<dyn BiometricProvider> = Box::new(Unsupported);
        Biometric { provider }
    }
}

/// The platform credential's name for enrolment `id` (Windows Hello key name, keychain
/// account).
pub fn credential_name(id: &str) -> String {
    format!("RAK-vault-unlock-{id}")
}

/// The prompt text for vault `name` (Touch ID shows it after "RAK is trying to"; Windows
/// Hello shows its own). Fixed texts in the UI languages; `lang` only picks one.
pub fn reason(lang: &str, enrolling: bool, name: &str) -> String {
    let name = crate::commands::dialog_text(name, crate::commands::DIALOG_NAME_MAX);
    match (lang.get(..2).unwrap_or(""), enrolling) {
        ("de", false) => format!("den Tresor „{name}“ entsperren"),
        ("de", true) => format!("das Entsperren des Tresors „{name}“ einrichten"),
        ("fr", false) => format!("déverrouiller le coffre « {name} »"),
        ("fr", true) => format!("configurer le déverrouillage du coffre « {name} »"),
        ("es", false) => format!("desbloquear la bóveda «{name}»"),
        ("es", true) => format!("configurar el desbloqueo de la bóveda «{name}»"),
        ("it", false) => format!("sbloccare la cassaforte «{name}»"),
        ("it", true) => format!("configurare lo sblocco della cassaforte «{name}»"),
        (_, false) => format!("unlock the vault “{name}”"),
        (_, true) => format!("set up unlocking the vault “{name}”"),
    }
}
