//! Touch ID as a gate in front of the login keychain (spec 21).
//!
//! The platform secret is 32 random bytes, kept as a generic password (service
//! "RAK vault unlock", account `RAK-vault-unlock-<id>`) in the login keychain. RAK reads it
//! only after `LAContext` confirmed the user with Touch ID. The item itself is not bound to
//! Touch ID: keychain items with biometric access control need the data-protection keychain,
//! which needs a keychain-access-groups entitlement, which an ad-hoc signed app cannot have
//! (`errSecMissingEntitlement`). The item carries the keychain's default access list: RAK,
//! the app that created it. Any other app, and RAK after an update (a new ad-hoc signature),
//! is asked for the login password by macOS before it can read it; if the user refuses,
//! RAK falls back to the master password.
//!
//! Touch ID only: no "Enter Password" button in the system prompt (that would be the Mac's
//! login password, a weaker way in than the vault's master password). RAK's own master
//! password field is the fallback.

use std::sync::mpsc;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAError, LAPolicy};
use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};
use zeroize::Zeroizing;

use super::{Availability, BioError, BiometricProvider, Enrolled, Method, PlatformSecret};

/// Keychain service of the items.
const SERVICE: &str = "RAK vault unlock";
const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthenticationWithBiometrics;

/// Security framework result codes (SecBase.h).
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_AUTH_FAILED: i32 = -25293;

pub struct TouchId;

fn context() -> Retained<LAContext> {
    // SAFETY: a fresh LAContext; an empty fallback title hides the "Enter Password" button.
    unsafe {
        let ctx = LAContext::new();
        ctx.setLocalizedFallbackTitle(Some(&NSString::from_str("")));
        ctx
    }
}

fn la_error(code: isize) -> BioError {
    match LAError(code) {
        LAError::UserCancel | LAError::UserFallback | LAError::SystemCancel | LAError::AppCancel => BioError::Canceled,
        // Three wrong fingers: not confirmed; the user can try again or type the password.
        LAError::AuthenticationFailed => BioError::Canceled,
        LAError::BiometryLockout => BioError::Locked,
        LAError::BiometryNotAvailable | LAError::BiometryNotEnrolled | LAError::PasscodeNotSet => BioError::Unsupported,
        other => BioError::Failed(format!("LAError {}", other.0)),
    }
}

/// The Touch ID prompt; blocks until the user answered. Never on the main thread.
fn confirm(reason: &str) -> Result<(), BioError> {
    let ctx = context();
    let (tx, rx) = mpsc::channel::<Result<(), isize>>();
    let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
        // SAFETY: LocalAuthentication passes nil or a valid NSError for the duration of the call.
        let r = if ok.as_bool() { Ok(()) } else { Err(unsafe { err.as_ref() }.map_or(0, |e| e.code())) };
        let _ = tx.send(r);
    });
    // SAFETY: a non-empty reason (an empty one raises); the block only holds a Sender, which
    // is Send, so it may run on LocalAuthentication's private queue. `ctx` lives until the
    // reply came (dropping it would cancel the prompt).
    unsafe {
        ctx.evaluatePolicy_localizedReason_reply(POLICY, &NSString::from_str(if reason.is_empty() { "RAK" } else { reason }), &reply);
    }
    let answer = rx.recv().map_err(|_| BioError::Failed("LocalAuthentication gave no reply".into()))?;
    drop(ctx);
    answer.map_err(la_error)
}

fn keychain_error(e: security_framework::base::Error) -> BioError {
    match e.code() {
        ERR_SEC_ITEM_NOT_FOUND => BioError::Gone,
        // The keychain asked for the login password (RAK updated: new signature) and the user
        // said no. The item stays; the next try may be allowed.
        ERR_SEC_USER_CANCELED | ERR_SEC_AUTH_FAILED => BioError::Canceled,
        code => BioError::Failed(format!("OSStatus {code}")),
    }
}

impl BiometricProvider for TouchId {
    fn method(&self) -> Option<Method> {
        Some(Method::TouchId)
    }

    fn availability(&self) -> Availability {
        let ctx = context();
        // SAFETY: a preflight check on a fresh context; no prompt.
        match unsafe { ctx.canEvaluatePolicy_error(POLICY) } {
            Ok(()) => Availability::Available,
            Err(e) => match LAError(e.code()) {
                // Set up, only locked for now (the login password unlocks it again).
                LAError::BiometryLockout => Availability::Available,
                LAError::BiometryNotEnrolled | LAError::PasscodeNotSet => Availability::NotSetUp,
                // No sensor, or the lid is closed.
                _ => Availability::Unsupported,
            },
        }
    }

    fn enroll(&self, name: &str, reason: &str) -> Result<Enrolled, BioError> {
        confirm(reason)?;
        let mut secret = Zeroizing::new(vec![0u8; 32]);
        getrandom::fill(&mut secret).map_err(|_| BioError::Failed("no random numbers".into()))?;
        set_generic_password(SERVICE, name, &secret).map_err(keychain_error)?;
        Ok(Enrolled { secret, data: Vec::new() })
    }

    fn unlock(&self, name: &str, _data: &[u8], reason: &str) -> Result<PlatformSecret, BioError> {
        confirm(reason)?;
        let secret = Zeroizing::new(get_generic_password(SERVICE, name).map_err(keychain_error)?);
        if secret.len() != 32 {
            return Err(BioError::Gone);
        }
        Ok(secret)
    }

    fn remove(&self, name: &str) -> Result<(), BioError> {
        match delete_generic_password(SERVICE, name) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(e) => Err(keychain_error(e)),
        }
    }
}
