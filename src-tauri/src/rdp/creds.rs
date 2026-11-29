//! The copy of the credentials an open RDP tab keeps for "reconnect" without asking again
//! (spec 6). It lives in the tab's connection entry, so closing the tab drops it; locking
//! the vault clears it in every tab.

use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

#[derive(Clone)]
struct Entry {
    host: String,
    port: u16,
    /// The user name the session (or quick connect) asked for; may be empty.
    requested: String,
    /// The user name actually used (typed at the prompt if `requested` was empty).
    actual: String,
    password: Zeroizing<String>,
}

/// No `Debug`: holds a password.
#[derive(Default)]
pub struct TabCreds {
    inner: Mutex<Option<Entry>>,
}

impl TabCreds {
    fn lock(&self) -> MutexGuard<'_, Option<Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn new(host: &str, port: u16, username: &str, password: Zeroizing<String>) -> Self {
        TabCreds::with_user(host, port, username, username, password)
    }

    pub fn with_user(host: &str, port: u16, requested: &str, actual: &str, password: Zeroizing<String>) -> Self {
        let c = TabCreds::default();
        *c.lock() = Some(Entry {
            host: host.to_string(),
            port,
            requested: requested.to_string(),
            actual: actual.to_string(),
            password,
        });
        c
    }

    /// The password, only for exactly the target it was used for.
    pub fn get(&self, host: &str, port: u16, username: &str) -> Option<Zeroizing<String>> {
        self.login(host, port, username).map(|(_, p)| p)
    }

    /// User name and password used last time, if the target (host, port, requested user
    /// name) is still the same.
    pub fn login(&self, host: &str, port: u16, requested: &str) -> Option<(String, Zeroizing<String>)> {
        self.lock()
            .as_ref()
            .filter(|e| e.host == host && e.port == port && e.requested == requested)
            .map(|e| (e.actual.clone(), e.password.clone()))
    }

    /// An independent copy (carried into a reconnect attempt).
    pub fn snapshot(&self) -> TabCreds {
        TabCreds { inner: Mutex::new(self.lock().clone()) }
    }

    pub fn clear(&self) {
        *self.lock() = None;
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_none()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creds_are_used_only_for_the_same_target() {
        let c = TabCreds::new("dc", 3389, "alice", Zeroizing::new("s3cret".into()));
        assert_eq!(c.get("dc", 3389, "alice").as_deref().map(|s| s.as_str()), Some("s3cret"));
        assert!(c.get("dc", 3390, "alice").is_none(), "other port");
        assert!(c.get("other", 3389, "alice").is_none(), "other host");
        assert!(c.get("dc", 3389, "bob").is_none(), "other user");
    }

    #[test]
    fn clear_forgets() {
        let c = TabCreds::new("dc", 3389, "alice", Zeroizing::new("1".into()));
        c.clear();
        assert!(c.is_empty());
        assert!(c.get("dc", 3389, "alice").is_none());
        assert!(TabCreds::default().is_empty());
    }
}

#[cfg(test)]
mod typed_user_tests {
    use super::*;

    #[test]
    fn typed_username_is_kept_for_reconnect() {
        let c = TabCreds::with_user("dc", 3389, "", "bob", Zeroizing::new("pw".into()));
        let (user, pw) = c.login("dc", 3389, "").unwrap();
        assert_eq!((user.as_str(), pw.as_str()), ("bob", "pw"));
        assert!(c.login("dc", 3389, "alice").is_none(), "session now names another user");
    }

    #[test]
    fn snapshot_is_an_independent_copy() {
        let c = TabCreds::with_user("dc", 3389, "a", "a", Zeroizing::new("pw".into()));
        let s = c.snapshot();
        c.clear();
        assert!(c.is_empty());
        assert!(s.login("dc", 3389, "a").is_some());
    }
}
