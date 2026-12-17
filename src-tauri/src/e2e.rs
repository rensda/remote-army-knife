//! Hooks for the end-to-end smoke test (`e2e/`, `.github/workflows/e2e.yml`). Debug builds
//! only: a release build (no `debug_assertions`) does not contain them, so it ignores the
//! variables below whatever the environment says.
//!
//! - `RAK_E2E=1` switches the hooks on. It keeps the `WEBVIEW2_*` variables that
//!   `scrub_environment` removes otherwise: the test opens WebView2's remote debugging port
//!   for Edge WebDriver through `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`.
//! - `RAK_E2E_DEBUG_PORT=<port>` (with `RAK_E2E=1`, Windows) opens WebView2's remote
//!   debugging port for Edge WebDriver, through the WebView2 API: WebView2 ignores
//!   `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` in an elevated process, and CI runners are.
//! - `RAK_E2E_VAULT_PATH=<absolute path>` (with `RAK_E2E=1`) answers the save dialog for a new
//!   vault with that path: WebDriver cannot drive native file dialogs.

use std::path::PathBuf;

/// `RAK_E2E=1` in a debug build.
pub fn active() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var_os("RAK_E2E").is_some_and(|v| v == "1")
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// WebView2 browser arguments for every RAK window, or `None` to keep wry's default. With
/// `RAK_E2E_DEBUG_PORT`: wry's default plus the remote debugging port. All windows get the
/// same, because WebView2 refuses windows with other arguments on the same data folder.
pub fn browser_args() -> Option<String> {
    #[cfg(debug_assertions)]
    {
        if !active() {
            return None;
        }
        let port: u16 = std::env::var("RAK_E2E_DEBUG_PORT").ok()?.parse().ok().filter(|p| *p != 0)?;
        // wry's default, which an explicit value replaces.
        Some(format!("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={port}"))
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

/// The path the "create" save dialog answers with, without showing it.
pub fn vault_path(purpose: &str) -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    {
        if !active() || purpose != "create" {
            return None;
        }
        let p = PathBuf::from(std::env::var_os("RAK_E2E_VAULT_PATH")?);
        p.is_absolute().then_some(p)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = purpose;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs() -> PathBuf {
        std::env::temp_dir().join("e2e.rmvault")
    }

    /// One test changes the variables, so no other test sees them half set.
    #[test]
    fn hooks_follow_the_build_and_the_switch() {
        std::env::set_var("RAK_E2E_VAULT_PATH", abs());
        std::env::set_var("RAK_E2E_DEBUG_PORT", "9333");
        std::env::remove_var("RAK_E2E");
        assert!(!active());
        assert_eq!(vault_path("create"), None, "only with RAK_E2E=1");
        assert_eq!(browser_args(), None, "only with RAK_E2E=1");

        std::env::set_var("RAK_E2E", "1");
        if cfg!(debug_assertions) {
            assert!(active());
            assert_eq!(vault_path("create"), Some(abs()));
            assert_eq!(vault_path("export"), None, "only the new-vault dialog");
            std::env::set_var("RAK_E2E_VAULT_PATH", "relative.rmvault");
            assert_eq!(vault_path("create"), None, "absolute paths only");
            let args = browser_args().expect("port set");
            assert!(args.ends_with(" --remote-debugging-port=9333"), "{args}");
            assert!(args.starts_with("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection "), "keeps wry's default");
            for bad in ["0", "x", "70000", ""] {
                std::env::set_var("RAK_E2E_DEBUG_PORT", bad);
                assert_eq!(browser_args(), None, "port {bad:?}");
            }
        } else {
            assert!(!active(), "a release build never honours RAK_E2E");
            assert_eq!(vault_path("create"), None);
            assert_eq!(browser_args(), None);
        }
        std::env::remove_var("RAK_E2E");
        std::env::remove_var("RAK_E2E_VAULT_PATH");
        std::env::remove_var("RAK_E2E_DEBUG_PORT");
    }
}
