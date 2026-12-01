//! Update check: ask GitHub for the latest release, load its signed
//! `update-manifest.json`, verify it against the embedded keys and remember the verified
//! result in [`AppState`]. The UI passes no URL and no path.

pub mod install;
pub mod net;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use rm_update::{Asset, Manifest, Platform};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use crate::commands::AppState;
use net::{Fetch, NetError};

/// The repository's API base. Test builds read `RAK_UPDATE_TEST_URL` instead.
pub const REPO_API: &str = "https://api.github.com/repos/rensda/remote-army-knife";
#[cfg(feature = "update-test")]
pub const TEST_API_DEFAULT: &str = "http://127.0.0.1:8787/repos/rensda/remote-army-knife";
pub const MANIFEST_NAME: &str = "update-manifest.json";
pub const SIG_NAME: &str = "update-manifest.json.sig";
/// The start check runs this long after the start, in the background.
pub const START_DELAY: Duration = Duration::from_secs(10);
/// At most one start check per 12 hours (GitHub allows 60 anonymous API calls per hour and IP).
pub const START_INTERVAL_MS: i64 = 12 * 60 * 60 * 1000;
/// Event the start check emits when a newer, verified release exists (payload [`UpdateCheck`]).
pub const EVENT_AVAILABLE: &str = "update-available";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckStatus {
    UpToDate,
    Available,
    /// A newer release exists, but its manifest is missing or does not verify.
    Invalid,
    /// GitHub could not be asked (network, status, unreadable answer).
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UpdateAction {
    /// The core can download and install the release on this PC.
    Install,
    /// Only the release page can be opened (portable build, or no file for this PC).
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheck {
    pub status: CheckStatus,
    pub current: String,
    pub version: Option<String>,
    pub released: Option<String>,
    /// From the signed manifest, never from the (unsigned) GitHub release text.
    pub notes: Option<String>,
    pub action: Option<UpdateAction>,
}

/// A verified newer release; the installation uses exactly this.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub manifest: Manifest,
    /// The file to install on this PC; `None` = link only.
    pub asset: Option<Asset>,
    pub asset_url: Option<String>,
    pub page_url: String,
}

#[derive(Debug, Default)]
pub struct UpdateState {
    pub checked: Option<Checked>,
    /// An installation is running.
    pub busy: bool,
    pub cancel: Arc<AtomicBool>,
}

/// The API base: [`REPO_API`], or in test builds `RAK_UPDATE_TEST_URL`.
pub fn api_base() -> String {
    #[cfg(feature = "update-test")]
    return std::env::var("RAK_UPDATE_TEST_URL").unwrap_or_else(|_| TEST_API_DEFAULT.to_string());
    #[cfg(not(feature = "update-test"))]
    REPO_API.to_string()
}

/// Release JSON fields RAK reads; everything else (also the unsigned release text) is ignored.
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
}

/// Release JSON is small (a few KiB); a generous cap keeps a hostile answer bounded.
const MAX_RELEASE_JSON: usize = 1024 * 1024;

fn url_ok(s: &str) -> bool {
    reqwest::Url::parse(s).is_ok_and(|u| net::allowed(&u))
}

/// Manifest or signature listed in the release but refused, oversized or not served: a
/// release we cannot verify. No connection: an error.
fn asset_status(e: NetError) -> CheckStatus {
    match e {
        NetError::Refused | NetError::TooLarge | NetError::Status(_) => CheckStatus::Invalid,
        NetError::Network | NetError::Stopped => CheckStatus::Error,
    }
}

/// The verified newer release, or the status to report instead.
async fn find(
    fetch: &dyn Fetch,
    keys: &[[u8; 32]],
    running: &semver::Version,
    platform: Platform,
    ui_lang: &str,
) -> Result<Checked, CheckStatus> {
    let body = fetch
        .get(&format!("{}/releases/latest", api_base()), MAX_RELEASE_JSON)
        .await
        .map_err(|_| CheckStatus::Error)?;
    let release: Release = serde_json::from_slice(&body).map_err(|_| CheckStatus::Error)?;
    let tag = rm_update::parse_tag(&release.tag_name).ok_or(CheckStatus::Invalid)?;
    if tag <= *running {
        return Err(CheckStatus::UpToDate);
    }
    // Every link of the release must lead to the allowed hosts, over HTTPS.
    if !url_ok(&release.html_url) || !release.assets.iter().all(|a| url_ok(&a.browser_download_url)) {
        return Err(CheckStatus::Invalid);
    }
    let url_of = |name: &str| release.assets.iter().find(|a| a.name == name).map(|a| a.browser_download_url.clone());
    let (Some(manifest_url), Some(sig_url)) = (url_of(MANIFEST_NAME), url_of(SIG_NAME)) else {
        return Err(CheckStatus::Invalid);
    };
    let bytes = fetch.get(&manifest_url, rm_update::MAX_MANIFEST_BYTES).await.map_err(asset_status)?;
    let sig = fetch.get(&sig_url, rm_update::MAX_SIG_BYTES).await.map_err(asset_status)?;
    let manifest = rm_update::verify_manifest(&bytes, &sig, keys, &release.tag_name, running)
        .map_err(|_| CheckStatus::Invalid)?;
    // Install only when the manifest names a file for this PC and the release has it.
    let asset = rm_update::select_asset(&manifest, platform, ui_lang).cloned();
    let asset_url = asset.as_ref().and_then(|a| url_of(&a.name));
    let asset = asset.filter(|_| asset_url.is_some());
    Ok(Checked { manifest, asset, asset_url, page_url: release.html_url })
}

/// Ask GitHub and verify against the embedded keys.
pub async fn check(fetch: &dyn Fetch, running: &semver::Version, platform: Platform, ui_lang: &str) -> (UpdateCheck, Option<Checked>) {
    check_with(fetch, &rm_update::keys::embedded(), running, platform, ui_lang).await
}

async fn check_with(
    fetch: &dyn Fetch,
    keys: &[[u8; 32]],
    running: &semver::Version,
    platform: Platform,
    ui_lang: &str,
) -> (UpdateCheck, Option<Checked>) {
    let current = running.to_string();
    match find(fetch, keys, running, platform, ui_lang).await {
        Ok(c) => {
            let action = if c.asset.is_some() { UpdateAction::Install } else { UpdateAction::Link };
            let result = UpdateCheck {
                status: CheckStatus::Available,
                current,
                version: Some(c.manifest.version.clone()),
                released: Some(c.manifest.released.clone()),
                notes: Some(c.manifest.notes.clone()),
                action: Some(action),
            };
            (result, Some(c))
        }
        Err(status) => (UpdateCheck { status, current, version: None, released: None, notes: None, action: None }, None),
    }
}

/// The start check stays silent: a failed or unverifiable check reads as "up to date".
pub fn for_caller(c: UpdateCheck, manual: bool) -> UpdateCheck {
    match c.status {
        CheckStatus::Invalid | CheckStatus::Error if !manual => UpdateCheck { status: CheckStatus::UpToDate, ..c },
        _ => c,
    }
}

/// Is a start check due? Only when switched on and the last check is 12 hours ago or more.
/// A last check in the future (clock set back) counts as due.
pub fn start_check_due(on: bool, last_ms: Option<i64>, now_ms: i64) -> bool {
    on && last_ms.is_none_or(|last| last > now_ms || now_ms - last >= START_INTERVAL_MS)
}

/// Which build runs here.
pub fn platform(portable: bool) -> Platform {
    if cfg!(target_os = "macos") {
        Platform::Macos
    } else if portable {
        Platform::WindowsPortable
    } else {
        Platform::WindowsInstalled
    }
}

/// The UI language: the saved choice, else the OS language (as the UI resolves it).
pub fn ui_language(saved: Option<&str>) -> String {
    match saved.map(str::trim) {
        Some(l) if !l.is_empty() => l.to_string(),
        _ => crate::platform::os_language().to_string(),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The version of this build.
pub fn running_version() -> semver::Version {
    semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("the package version is SemVer")
}

/// Check, remember the verified result and the time of the check. `manual == false`
/// (start check) maps `Invalid`/`Error` to `UpToDate`.
pub async fn run_check(state: &AppState, fetch: &dyn Fetch, manual: bool) -> UpdateCheck {
    run_check_with(state, fetch, &rm_update::keys::embedded(), manual).await
}

async fn run_check_with(state: &AppState, fetch: &dyn Fetch, keys: &[[u8; 32]], manual: bool) -> UpdateCheck {
    let portable = state.portable.load(std::sync::atomic::Ordering::Relaxed);
    let lang = ui_language(state.svc().settings_get().language.as_deref());
    let (result, checked) = check_with(fetch, keys, &running_version(), platform(portable), &lang).await;
    {
        let mut u = state.update.lock().unwrap_or_else(|e| e.into_inner());
        // A running installation keeps the release it was started for.
        if !u.busy {
            u.checked = checked;
        }
    }
    state.svc().note_update_check(now_ms());
    for_caller(result, manual)
}

/// The start check: after [`START_DELAY`], if switched on and due, check and emit
/// [`EVENT_AVAILABLE`] only for a verified newer release. Never blocks the start; errors
/// stay silent.
pub fn spawn_start_check(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(START_DELAY).await;
        let state = app.state::<AppState>();
        let s = state.svc().settings_get();
        if !start_check_due(s.update_check_on_start, s.update_last_check_ms, now_ms()) {
            return;
        }
        let Ok(fetch) = net::HttpFetch::new() else { return };
        let result = run_check(&state, &fetch, false).await;
        if result.status == CheckStatus::Available {
            let _ = app.emit(EVENT_AVAILABLE, result);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::net::NetError;
    use super::*;
    use async_trait::async_trait;
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// URL → answer; every request is recorded. Unknown URLs answer 404.
    #[derive(Default)]
    struct FakeFetch {
        map: HashMap<String, Result<Vec<u8>, NetError>>,
        log: Mutex<Vec<String>>,
    }

    impl FakeFetch {
        fn with(mut self, url: &str, answer: Result<Vec<u8>, NetError>) -> Self {
            self.map.insert(url.to_string(), answer);
            self
        }
        fn requested(&self, url: &str) -> bool {
            self.log.lock().unwrap().iter().any(|u| u == url)
        }
    }

    #[async_trait]
    impl Fetch for FakeFetch {
        async fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>, NetError> {
            self.log.lock().unwrap().push(url.to_string());
            let answer = self.map.get(url).cloned().unwrap_or(Err(NetError::Status(404)))?;
            if answer.len() > limit {
                return Err(NetError::TooLarge);
            }
            Ok(answer)
        }
        async fn download(&self, _: &str, _: u64, _: &AtomicBool, _: &mut net::Sink<'_>) -> Result<(), NetError> {
            Err(NetError::Status(404))
        }
    }

    fn test_keys() -> [[u8; 32]; 2] {
        [SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes(), SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes()]
    }

    fn running() -> semver::Version {
        semver::Version::new(1, 3, 0)
    }

    fn latest() -> String {
        format!("{}/releases/latest", api_base())
    }

    const PAGE: &str = "https://github.com/rensda/remote-army-knife/releases/tag/v1.4.0";

    fn dl(name: &str) -> String {
        format!("https://github.com/rensda/remote-army-knife/releases/download/v1.4.0/{name}")
    }

    fn manifest(version: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "format": 1,
            "product": rm_update::PRODUCT,
            "version": version,
            "released": "2026-12-15",
            "notes": "## 1.4.0\n- Updater",
            "assets": [
                { "name": "RAK_1.4.0_x64_de-DE.msi", "kind": "windows-msi", "lang": "de-DE", "size": 10, "sha256": "aa" },
                { "name": "RAK_1.4.0_x64_en-US.msi", "kind": "windows-msi", "lang": "en-US", "size": 10, "sha256": "bb" },
                { "name": "RAK_1.4.0_x64_portable.zip", "kind": "windows-portable", "size": 10, "sha256": "cc" },
                { "name": "RAK_1.4.0_universal.dmg", "kind": "macos-dmg", "size": 10, "sha256": "dd" }
            ]
        }))
        .unwrap()
    }

    fn sign(bytes: &[u8], seed: u8) -> Vec<u8> {
        rm_update::sign_manifest(bytes, &SigningKey::from_bytes(&[seed; 32])).into_bytes()
    }

    /// Release JSON as GitHub sends it (only the fields RAK reads, plus one it ignores).
    fn release(tag: &str, assets: &[(&str, String)]) -> Vec<u8> {
        let assets: Vec<_> = assets
            .iter()
            .map(|(name, url)| serde_json::json!({ "name": name, "browser_download_url": url, "size": 10 }))
            .collect();
        serde_json::to_vec(&serde_json::json!({ "tag_name": tag, "html_url": PAGE, "body": "unsigned", "assets": assets })).unwrap()
    }

    fn all_assets() -> Vec<(&'static str, String)> {
        ["RAK_1.4.0_x64_de-DE.msi", "RAK_1.4.0_x64_en-US.msi", "RAK_1.4.0_x64_portable.zip", "RAK_1.4.0_universal.dmg", MANIFEST_NAME, SIG_NAME]
            .into_iter()
            .map(|n| (n, dl(n)))
            .collect()
    }

    /// A newer release with a correctly signed manifest.
    fn good_fetch() -> FakeFetch {
        let m = manifest("1.4.0");
        FakeFetch::default()
            .with(&latest(), Ok(release("v1.4.0", &all_assets())))
            .with(&dl(MANIFEST_NAME), Ok(m.clone()))
            .with(&dl(SIG_NAME), Ok(sign(&m, 0x11)))
    }

    #[tokio::test]
    async fn newer_signed_release_is_available_with_install_action() {
        let f = good_fetch();
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "de").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.current, "1.3.0");
        assert_eq!(c.version.as_deref(), Some("1.4.0"));
        assert_eq!(c.released.as_deref(), Some("2026-12-15"));
        assert_eq!(c.notes.as_deref(), Some("## 1.4.0\n- Updater"), "notes from the signed manifest");
        assert_eq!(c.action, Some(UpdateAction::Install));
        let checked = checked.unwrap();
        assert_eq!(checked.asset_url.as_deref(), Some(dl("RAK_1.4.0_x64_de-DE.msi").as_str()));
        assert_eq!(checked.asset.as_ref().unwrap().name, "RAK_1.4.0_x64_de-DE.msi");
        assert_eq!(checked.page_url, PAGE);
        assert_eq!(checked.manifest.version, "1.4.0");

        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsPortable, "de").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.action, Some(UpdateAction::Link));
        let checked = checked.unwrap();
        assert!(checked.asset.is_none() && checked.asset_url.is_none());

        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::Macos, "en").await;
        assert_eq!(c.action, Some(UpdateAction::Install));
        assert_eq!(checked.unwrap().asset_url.as_deref(), Some(dl("RAK_1.4.0_universal.dmg").as_str()));

        // The reserve key is accepted too.
        let m = manifest("1.4.0");
        let f = good_fetch().with(&dl(SIG_NAME), Ok(sign(&m, 0x22)));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "fr").await;
        assert_eq!(c.status, CheckStatus::Available);
    }

    #[tokio::test]
    async fn mac_without_dmg_in_the_release_is_link_only() {
        let assets: Vec<_> = all_assets().into_iter().filter(|(n, _)| !n.ends_with(".dmg")).collect();
        let f = good_fetch().with(&latest(), Ok(release("v1.4.0", &assets)));
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::Macos, "en").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.action, Some(UpdateAction::Link));
        assert!(checked.unwrap().asset.is_none());
    }

    #[tokio::test]
    async fn same_or_older_tag_is_up_to_date_without_loading_the_manifest() {
        for tag in ["v1.3.0", "v1.2.9"] {
            let f = good_fetch().with(&latest(), Ok(release(tag, &all_assets())));
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
            assert_eq!(c.status, CheckStatus::UpToDate, "{tag}");
            assert!(checked.is_none());
            assert!(f.requested(&latest()));
            assert!(!f.requested(&dl(MANIFEST_NAME)), "{tag}: no manifest request");
            assert!(!f.requested(&dl(SIG_NAME)));
        }
    }

    #[tokio::test]
    async fn release_without_manifest_is_not_offered() {
        let assets: Vec<_> = all_assets().into_iter().filter(|(n, _)| *n != MANIFEST_NAME).collect();
        let f = good_fetch().with(&latest(), Ok(release("v1.4.0", &assets)));
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
        assert_eq!(c.status, CheckStatus::Invalid);
        assert!(checked.is_none());
        assert_eq!(for_caller(c.clone(), true).status, CheckStatus::Invalid);
        assert_eq!(for_caller(c, false).status, CheckStatus::UpToDate);

        // Through the command path: nothing is remembered, the start check stays silent.
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let c = run_check_with(&state, &f, &test_keys(), false).await;
        assert_eq!(c.status, CheckStatus::UpToDate);
        assert!(state.update.lock().unwrap().checked.is_none());
    }

    #[tokio::test]
    async fn bad_signature_or_tag_mismatch_is_invalid() {
        let m = manifest("1.4.0");
        let cases = [
            ("unknown key", good_fetch().with(&dl(SIG_NAME), Ok(sign(&m, 0x33)))),
            ("signature of other bytes", good_fetch().with(&dl(SIG_NAME), Ok(sign(b"other", 0x11)))),
            ("garbage signature", good_fetch().with(&dl(SIG_NAME), Ok(b"not base64".to_vec()))),
            ("missing signature", good_fetch().with(&dl(SIG_NAME), Err(NetError::Status(404)))),
            ("oversized manifest", good_fetch().with(&dl(MANIFEST_NAME), Err(NetError::TooLarge))),
            ("tag v1.5.0, manifest 1.4.0", good_fetch().with(&latest(), Ok(release("v1.5.0", &all_assets())))),
            ("pre-release tag", good_fetch().with(&latest(), Ok(release("v1.4.0-rc.1", &all_assets())))),
        ];
        for (what, f) in cases {
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
            assert_eq!(c.status, CheckStatus::Invalid, "{what}");
            assert!(checked.is_none(), "{what}");
            assert!(c.version.is_none() && c.notes.is_none() && c.action.is_none(), "{what}");
        }
        // A manifest signed for 1.4.0 but served under a release tagged v1.5.0.
        let m15 = manifest("1.5.0");
        let f = good_fetch().with(&dl(MANIFEST_NAME), Ok(m15.clone())).with(&dl(SIG_NAME), Ok(sign(&m15, 0x11)));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
        assert_eq!(c.status, CheckStatus::Invalid, "manifest 1.5.0 under tag v1.4.0");
    }

    #[tokio::test]
    async fn start_check_errors_are_silent_and_manual_errors_are_shown() {
        for err in [NetError::Network, NetError::Status(403)] {
            let f = FakeFetch::default().with(&latest(), Err(err));
            let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
            assert_eq!(c.status, CheckStatus::Error, "{err:?}");
            assert_eq!(for_caller(c.clone(), true).status, CheckStatus::Error);
            assert_eq!(for_caller(c, false).status, CheckStatus::UpToDate);
        }
        let f = FakeFetch::default().with(&latest(), Ok(b"<html>rate limited</html>".to_vec()));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "en").await;
        assert_eq!(c.status, CheckStatus::Error, "unreadable release JSON");

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let f = FakeFetch::default().with(&latest(), Err(NetError::Network));
        assert_eq!(run_check_with(&state, &f, &test_keys(), true).await.status, CheckStatus::Error);
        assert_eq!(run_check_with(&state, &f, &test_keys(), false).await.status, CheckStatus::UpToDate);
        // Available is never hidden.
        let ok = UpdateCheck { status: CheckStatus::Available, current: "1.3.0".into(), version: Some("1.4.0".into()), released: None, notes: None, action: Some(UpdateAction::Link) };
        assert_eq!(for_caller(ok.clone(), false), ok);
    }

    #[tokio::test]
    async fn asset_urls_outside_the_list_are_refused() {
        let foreign = |n: &str, url: String| -> Vec<(&'static str, String)> {
            all_assets().into_iter().map(|(name, u)| if name == n { (name, url.clone()) } else { (name, u) }).collect()
        };
        for (what, assets) in [
            ("manifest elsewhere", foreign(MANIFEST_NAME, "https://evil.example/update-manifest.json".into())),
            ("msi elsewhere", foreign("RAK_1.4.0_x64_de-DE.msi", "https://evil.example/x.msi".into())),
            ("plain http", foreign("RAK_1.4.0_x64_de-DE.msi", dl("RAK_1.4.0_x64_de-DE.msi").replace("https:", "http:"))),
        ] {
            let f = good_fetch().with(&latest(), Ok(release("v1.4.0", &assets)));
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "de").await;
            assert_eq!(c.status, CheckStatus::Invalid, "{what}");
            assert!(checked.is_none(), "{what}");
            assert!(!f.requested("https://evil.example/update-manifest.json"), "{what}");
        }
        // The release page link must be on the list as well.
        let body = String::from_utf8(release("v1.4.0", &all_assets())).unwrap().replace(PAGE, "https://evil.example/page");
        let f = good_fetch().with(&latest(), Ok(body.into_bytes()));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, "de").await;
        assert_eq!(c.status, CheckStatus::Invalid, "page elsewhere");
    }

    #[tokio::test]
    async fn verified_result_is_remembered_and_the_check_time_written() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        assert!(state.svc().settings_get().update_last_check_ms.is_none());
        // This check runs against the real package version, so the fake offers the next major.
        let newer = format!("{}.0.0", running_version().major + 1);
        let m = manifest(&newer);
        let f = FakeFetch::default()
            .with(&latest(), Ok(release(&format!("v{newer}"), &all_assets())))
            .with(&dl(MANIFEST_NAME), Ok(m.clone()))
            .with(&dl(SIG_NAME), Ok(sign(&m, 0x11)));
        let c = run_check_with(&state, &f, &test_keys(), true).await;
        assert_eq!(c.status, CheckStatus::Available);
        let kept = state.update.lock().unwrap().checked.clone().unwrap();
        assert_eq!(kept.manifest.version, newer);
        let last = state.svc().settings_get().update_last_check_ms.unwrap();
        assert!(last > 0);
        assert_eq!(crate::settings::Settings::load(dir.path()).update_last_check_ms, Some(last), "saved");
        // A later failed check forgets the earlier result.
        let f = FakeFetch::default().with(&latest(), Err(NetError::Network));
        run_check_with(&state, &f, &test_keys(), true).await;
        assert!(state.update.lock().unwrap().checked.is_none());
    }

    #[test]
    fn start_check_runs_at_most_every_twelve_hours_and_only_when_on() {
        let now = 1_800_000_000_000;
        assert!(start_check_due(true, None, now));
        assert!(start_check_due(true, Some(now - START_INTERVAL_MS), now));
        assert!(!start_check_due(true, Some(now - START_INTERVAL_MS + 1), now));
        assert!(!start_check_due(false, None, now));
        // A clock set back (last check "in the future") does not block forever.
        assert!(start_check_due(true, Some(now + START_INTERVAL_MS * 10), now));
    }

    #[test]
    fn platform_follows_os_and_portable_flag() {
        #[cfg(windows)]
        {
            assert_eq!(platform(true), Platform::WindowsPortable);
            assert_eq!(platform(false), Platform::WindowsInstalled);
        }
        #[cfg(target_os = "macos")]
        assert_eq!(platform(false), Platform::Macos);
    }

    #[test]
    fn ui_language_is_the_saved_choice_else_the_os_language() {
        assert_eq!(ui_language(Some("it")), "it");
        assert_eq!(ui_language(None), crate::platform::os_language());
        assert_eq!(ui_language(Some("")), crate::platform::os_language());
    }

    #[test]
    fn check_result_serializes_in_camel_case() {
        let c = UpdateCheck { status: CheckStatus::UpToDate, current: "1.3.0".into(), version: None, released: None, notes: None, action: Some(UpdateAction::Install) };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["status"], "upToDate");
        assert_eq!(v["action"], "install");
        assert_eq!(serde_json::to_value(CheckStatus::Available).unwrap(), "available");
        assert_eq!(serde_json::to_value(UpdateAction::Link).unwrap(), "link");
    }

    /// Release builds must carry the real public keys. Fails until Task 7 fills them in.
    #[cfg(not(feature = "update-test"))]
    #[test]
    #[ignore = "real keys come in Task 7"]
    fn placeholder_keys_fail_outside_test_builds() {
        assert!(rm_update::keys::embedded().iter().all(|k| k != &[0u8; 32]));
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn test_builds_embed_the_test_keys() {
        assert_eq!(rm_update::keys::embedded(), test_keys());
        let (c, _) = check(&good_fetch(), &running(), Platform::WindowsInstalled, "en").await;
        assert_eq!(c.status, CheckStatus::Available);
    }
}
