//! A provider for tests: credentials in memory, answers set by the test.

use std::collections::HashMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use super::{Availability, BioError, BiometricProvider, Enrolled, Method, PlatformSecret};

#[derive(Default)]
pub struct Fake {
    /// name → secret, like the platform keeps them.
    pub credentials: Mutex<HashMap<String, Vec<u8>>>,
    /// The next prompt fails with this.
    pub next_error: Mutex<Option<BioError>>,
    /// Prompts shown so far, with their reasons.
    pub prompts: Mutex<Vec<String>>,
}

impl Fake {
    pub fn fail_next(&self, e: BioError) {
        *self.next_error.lock().unwrap() = Some(e);
    }

    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.credentials.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    fn prompt(&self, reason: &str) -> Result<(), BioError> {
        self.prompts.lock().unwrap().push(reason.to_string());
        match self.next_error.lock().unwrap().take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl BiometricProvider for Fake {
    fn method(&self) -> Option<Method> {
        Some(Method::WindowsHello)
    }

    fn availability(&self) -> Availability {
        Availability::Available
    }

    fn enroll(&self, name: &str, reason: &str) -> Result<Enrolled, BioError> {
        self.prompt(reason)?;
        let mut secret = vec![0u8; 32];
        getrandom::fill(&mut secret).unwrap();
        self.credentials.lock().unwrap().insert(name.to_string(), secret.clone());
        Ok(Enrolled { secret: Zeroizing::new(secret), data: b"challenge".to_vec() })
    }

    fn unlock(&self, name: &str, data: &[u8], reason: &str) -> Result<PlatformSecret, BioError> {
        assert_eq!(data, b"challenge", "the provider gets its data back");
        self.prompt(reason)?;
        let creds = self.credentials.lock().unwrap();
        creds.get(name).map(|s| Zeroizing::new(s.clone())).ok_or(BioError::Gone)
    }

    fn remove(&self, name: &str) -> Result<(), BioError> {
        self.credentials.lock().unwrap().remove(name);
        Ok(())
    }
}

impl BiometricProvider for std::sync::Arc<Fake> {
    fn method(&self) -> Option<Method> {
        (**self).method()
    }
    fn availability(&self) -> Availability {
        (**self).availability()
    }
    fn enroll(&self, name: &str, reason: &str) -> Result<Enrolled, BioError> {
        (**self).enroll(name, reason)
    }
    fn unlock(&self, name: &str, data: &[u8], reason: &str) -> Result<PlatformSecret, BioError> {
        (**self).unlock(name, data, reason)
    }
    fn remove(&self, name: &str) -> Result<(), BioError> {
        (**self).remove(name)
    }
}
