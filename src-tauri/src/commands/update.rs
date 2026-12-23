//! Update check and install, links and build info.

use super::*;

/// Ask GitHub for a newer, signed release and remember the verified result for the
/// installation. `manual == false` (start check) reports failures as "up to date". Never
/// fails: errors are a status of the result.
#[tauri::command]
pub async fn update_check(state: State<'_, AppState>, manual: bool) -> Res<crate::update::UpdateCheck> {
    let result = match crate::update::net::HttpFetch::new() {
        Ok(fetch) => crate::update::run_check(&state, &fetch, manual).await,
        Err(_) => crate::update::for_caller(
            crate::update::UpdateCheck {
                status: crate::update::CheckStatus::Error,
                current: crate::update::running_version().to_string(),
                version: None,
                released: None,
                notes: None,
                action: None,
                file: None,
            },
            manual,
        ),
    };
    Ok(result)
}

/// The app side of [`crate::update::install::run_install`].
struct TauriInstallHost {
    app: AppHandle,
    /// Bytes at the last `update-progress` event (events at most every 256 KiB).
    reported: std::sync::atomic::AtomicU64,
}

#[derive(Clone, Serialize)]
struct UpdateProgress {
    received: u64,
    total: u64,
}

#[async_trait::async_trait]
impl crate::update::install::InstallHost for TauriInstallHost {
    async fn confirm(&self, text: String) -> bool {
        use crate::update::install::{BUTTON_CANCEL, BUTTON_INSTALL};
        native_confirm(&self.app, None, text, BUTTON_INSTALL, BUTTON_CANCEL).await
    }

    fn progress(&self, received: u64, total: u64) {
        use std::sync::atomic::Ordering;
        const STEP: u64 = 256 * 1024;
        let last = self.reported.load(Ordering::Relaxed);
        if received == total || received >= last + STEP {
            self.reported.store(received, Ordering::Relaxed);
            let _ = self.app.emit(crate::update::install::EVENT_PROGRESS, UpdateProgress { received, total });
        }
    }

    fn exit(&self) {
        // `RunEvent::Exit` closes every connection and locks the vault (again).
        self.app.exit(0);
    }
}

/// Install the verified release remembered by `update_check`: native question, download
/// and check, start the installer, lock the vault, quit. No arguments: the UI names no URL
/// and no path.
#[tauri::command]
pub async fn update_install(app: AppHandle, state: State<'_, AppState>) -> Res<()> {
    let fetch = crate::update::net::HttpFetch::new().map_err(|_| CommandError::new("update.download_failed"))?;
    let host = TauriInstallHost { app, reported: Default::default() };
    let launch = crate::update::install::SystemLaunch;
    crate::update::install::run_install(&state, &fetch, &launch, &host, &std::env::temp_dir()).await?;
    Ok(())
}

/// Stop a running update download; the partial file is deleted.
#[tauri::command]
pub fn update_cancel(state: State<'_, AppState>) -> Res<()> {
    crate::update::install::cancel(&state);
    Ok(())
}

/// Open the remembered release page (only on `https://github.com`).
#[tauri::command]
pub fn update_open_page(state: State<'_, AppState>) -> Res<()> {
    let checked = state.update.lock().unwrap_or_else(|e| e.into_inner()).checked.clone();
    crate::update::install::open_page(checked.as_ref(), &crate::update::install::SystemLaunch)?;
    Ok(())
}

/// Open a link for the page, which has no opener permission of its own (plan 16). `true`: opened.
/// An OSC 8 link from the terminal is always asked about first, natively; a plain one if its
/// address can read like another one.
#[tauri::command]
pub async fn link_open(app: AppHandle, window: tauri::Window, kind: crate::links::LinkKind, url: Option<String>) -> Res<bool> {
    use crate::links::{check_terminal_url, feature_request_mailto, osc8_link_question, LinkKind, SUPPORT_URL};
    let target = match kind {
        LinkKind::Support => SUPPORT_URL.to_string(),
        LinkKind::FeatureRequest => feature_request_mailto(env!("CARGO_PKG_VERSION")),
        LinkKind::Terminal | LinkKind::TerminalOsc8 => {
            let raw = url.ok_or_else(CommandError::invalid)?;
            let checked = check_terminal_url(&raw)?;
            if kind.asks_first(&raw)
                && !native_confirm(&app, Some(&window), osc8_link_question(&checked), "Öffnen", "Abbrechen").await
            {
                return Ok(false);
            }
            checked.to_string()
        }
    };
    tauri_plugin_opener::open_url(target, None::<&str>).map_err(|_| CommandError::new("unknown"))?;
    Ok(true)
}

/// Build facts for the UI.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildInfo {
    /// A test build (`update-test`: local update server, test keys).
    pub test_build: bool,
}

#[tauri::command]
pub fn build_info() -> Res<BuildInfo> {
    Ok(BuildInfo { test_build: cfg!(feature = "update-test") })
}
