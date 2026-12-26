//! Update check: ask GitHub for the latest release, load its signed
//! `update-manifest.json`, verify it against the embedded keys and remember the verified
//! result in [`AppState`]. The UI passes no URL and no path.

pub mod arch;
pub mod install;
pub mod net;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use rm_update::{Arch, File, Manifest, Platform};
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
    /// Only the release page can be opened (portable build, Linux, or no file for this PC).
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
    /// The signed file for a link-only result (portable build, Linux): its name and SHA-256,
    /// so the user can check the ZIP, AppImage or .deb they download from the release page.
    pub file: Option<FileInfo>,
}

/// Name and SHA-256 of a release file, from the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileInfo {
    pub name: String,
    pub sha256: String,
}

/// A verified newer release; the installation uses exactly this.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub manifest: Manifest,
    /// The file chosen for this PC; `None` when the manifest has none (or another format).
    /// Installed only when `action` is [`UpdateAction::Install`], which needs `file_url`.
    pub file: Option<File>,
    /// Where to download `file`: set only when the release has it on an allowed host.
    pub file_url: Option<String>,
    pub action: UpdateAction,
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
    native: Arch,
    ui_lang: &str,
) -> Result<Checked, CheckStatus> {
    let body = fetch.get(&format!("{}/releases/latest", api_base()), MAX_RELEASE_JSON).await.map_err(|_| CheckStatus::Error)?;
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
    let manifest = rm_update::verify_manifest(&bytes, &sig, keys, &release.tag_name, running).map_err(|_| CheckStatus::Invalid)?;
    // Install only when this build installs itself (not portable, not Linux), the manifest
    // names a file for this PC's CPU and the release has it. Anything else is a link, the
    // chosen file kept for display.
    let file = rm_update::select_file(&manifest, platform, native, ui_lang).cloned();
    let file_url = file.as_ref().and_then(|f| url_of(&f.name));
    let installable = platform.installs_itself() && file.is_some() && file_url.is_some();
    let (file_url, action) = if installable { (file_url, UpdateAction::Install) } else { (None, UpdateAction::Link) };
    Ok(Checked { manifest, file, file_url, action, page_url: release.html_url })
}

/// Ask GitHub and verify against the embedded keys.
pub async fn check(
    fetch: &dyn Fetch,
    running: &semver::Version,
    platform: Platform,
    native: Arch,
    ui_lang: &str,
) -> (UpdateCheck, Option<Checked>) {
    check_with(fetch, &rm_update::keys::embedded(), running, platform, native, ui_lang).await
}

async fn check_with(
    fetch: &dyn Fetch,
    keys: &[[u8; 32]],
    running: &semver::Version,
    platform: Platform,
    native: Arch,
    ui_lang: &str,
) -> (UpdateCheck, Option<Checked>) {
    let current = running.to_string();
    match find(fetch, keys, running, platform, native, ui_lang).await {
        Ok(c) => {
            let file = match (c.action, &c.file) {
                (UpdateAction::Link, Some(f)) => Some(FileInfo { name: f.name.clone(), sha256: f.sha256.clone() }),
                _ => None,
            };
            let result = UpdateCheck {
                status: CheckStatus::Available,
                current,
                version: Some(c.manifest.version.clone()),
                released: Some(c.manifest.released.clone()),
                notes: Some(c.manifest.notes.clone()),
                action: Some(c.action),
                file,
            };
            (result, Some(c))
        }
        Err(status) => (UpdateCheck { status, current, version: None, released: None, notes: None, action: None, file: None }, None),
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

/// Which build runs here. Linux: an AppImage when started as one (its runtime sets
/// `APPIMAGE` to the image's path), else the .deb.
pub fn platform(portable: bool) -> Platform {
    platform_for(portable, std::env::var_os("APPIMAGE").is_some_and(|p| !p.is_empty()))
}

fn platform_for(portable: bool, appimage: bool) -> Platform {
    if cfg!(target_os = "macos") {
        Platform::Macos
    } else if cfg!(target_os = "linux") {
        if appimage {
            Platform::LinuxAppImage
        } else {
            Platform::LinuxDeb
        }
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
    let (result, checked) = check_with(fetch, keys, &running_version(), platform(portable), arch::native_arch(), &lang).await;
    {
        let mut u = state.update.lock().unwrap_or_else(|e| e.into_inner());
        // A running installation keeps the release it was started for.
        if !u.busy {
            u.checked = checked;
        }
    }
    // A network error is not a check: the time stays, so the next start tries again.
    if result.status != CheckStatus::Error {
        state.svc().note_update_check(now_ms());
    }
    for_caller(result, manual)
}

/// One start check when `due`: check (silent mapping) and hand the result to `emit`. Nothing
/// happens, nothing is emitted, when it is not due.
async fn start_check_with(state: &AppState, fetch: &dyn Fetch, keys: &[[u8; 32]], due: bool, emit: impl FnOnce(UpdateCheck)) {
    if due {
        emit(run_check_with(state, fetch, keys, false).await);
    }
}

/// Remove old download folders from `temp`. Not on Linux: RAK downloads no update there, and TEMP
/// is shared by all accounts, so a folder of such a name comes from another one.
fn clean_up_downloads(temp: &std::path::Path, now: std::time::SystemTime) -> usize {
    if cfg!(target_os = "linux") {
        return 0;
    }
    install::cleanup_downloads(temp, now, Duration::from_secs(3600))
}

/// The start check: first remove old download folders from TEMP (whatever the setting,
/// [`clean_up_downloads`]), then after [`START_DELAY`], if switched on and due, check and emit
/// [`EVENT_AVAILABLE`] with the result of every check that ran (the UI learns about "up to date"
/// too). Never blocks the start; errors stay silent.
pub fn spawn_start_check(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let _ =
            tauri::async_runtime::spawn_blocking(|| clean_up_downloads(&std::env::temp_dir(), std::time::SystemTime::now())).await;
        tokio::time::sleep(START_DELAY).await;
        let state = app.state::<AppState>();
        let s = state.svc().settings_get();
        let due = start_check_due(s.update_check_on_start, s.update_last_check_ms, now_ms());
        if !due {
            return;
        }
        let Ok(fetch) = net::HttpFetch::new() else { return };
        start_check_with(&state, &fetch, &rm_update::keys::embedded(), due, |result| {
            let _ = app.emit(EVENT_AVAILABLE, result);
        })
        .await;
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
        [
            SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes(),
            SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes(),
        ]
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

    /// File entries as `(name, kind, arch, lang, sha256)`.
    const FILES: &[(&str, &str, &str, Option<&str>, &str)] = &[
        ("RAK_1.4.0_x64_de-DE.msi", "windows-msi", "x64", Some("de-DE"), "aa"),
        ("RAK_1.4.0_x64_en-US.msi", "windows-msi", "x64", Some("en-US"), "bb"),
        ("RAK_1.4.0_x64_portable.zip", "windows-portable", "x64", None, "cc"),
        ("RAK_1.4.0_arm64_de-DE.msi", "windows-msi", "arm64", Some("de-DE"), "a1"),
        ("RAK_1.4.0_arm64_en-US.msi", "windows-msi", "arm64", Some("en-US"), "b1"),
        ("RAK_1.4.0_arm64_portable.zip", "windows-portable", "arm64", None, "c1"),
        ("RAK_1.4.0_arm64.dmg", "macos-dmg", "arm64", None, "d1"),
        ("RAK_1.4.0_x64.AppImage", "linux-appimage", "x64", None, "e1"),
        ("RAK_1.4.0_x64.deb", "linux-deb", "x64", None, "f1"),
    ];

    fn manifest_with(version: &str, format: u32) -> Vec<u8> {
        let files: Vec<_> = FILES
            .iter()
            .map(|(name, kind, arch, lang, sha)| {
                let mut f = serde_json::json!({ "name": name, "kind": kind, "arch": arch, "size": 10, "sha256": sha });
                if let Some(l) = lang {
                    f["lang"] = (*l).into();
                }
                f
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({
            "format": format,
            "product": rm_update::PRODUCT,
            "version": version,
            "released": "2026-12-15",
            "notes": "## 1.4.0\n- Updater",
            "assets": [
                { "name": "RAK_1.4.0_x64_de-DE.msi", "kind": "windows-msi", "lang": "de-DE", "size": 10, "sha256": "aa" }
            ],
            "files": files
        }))
        .unwrap()
    }

    fn manifest(version: &str) -> Vec<u8> {
        manifest_with(version, 2)
    }

    fn sign(bytes: &[u8], seed: u8) -> Vec<u8> {
        rm_update::sign_manifest(bytes, &SigningKey::from_bytes(&[seed; 32])).into_bytes()
    }

    /// Release JSON as GitHub sends it (only the fields RAK reads, plus one it ignores).
    fn release(tag: &str, assets: &[(&str, String)]) -> Vec<u8> {
        let assets: Vec<_> =
            assets.iter().map(|(name, url)| serde_json::json!({ "name": name, "browser_download_url": url, "size": 10 })).collect();
        serde_json::to_vec(&serde_json::json!({ "tag_name": tag, "html_url": PAGE, "body": "unsigned", "assets": assets })).unwrap()
    }

    fn all_assets() -> Vec<(&'static str, String)> {
        FILES.iter().map(|f| f.0).chain([MANIFEST_NAME, SIG_NAME]).map(|n| (n, dl(n))).collect()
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
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "de").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.current, "1.3.0");
        assert_eq!(c.version.as_deref(), Some("1.4.0"));
        assert_eq!(c.released.as_deref(), Some("2026-12-15"));
        assert_eq!(c.notes.as_deref(), Some("## 1.4.0\n- Updater"), "notes from the signed manifest");
        assert_eq!(c.action, Some(UpdateAction::Install));
        let checked = checked.unwrap();
        assert_eq!(checked.file_url.as_deref(), Some(dl("RAK_1.4.0_x64_de-DE.msi").as_str()));
        assert_eq!(checked.file.as_ref().unwrap().name, "RAK_1.4.0_x64_de-DE.msi");
        assert!(c.file.is_none(), "the install action carries no file info");
        assert_eq!(checked.page_url, PAGE);
        assert_eq!(checked.manifest.version, "1.4.0");

        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsPortable, Arch::X64, "de").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.action, Some(UpdateAction::Link));
        let checked = checked.unwrap();
        assert!(checked.file_url.is_none() && checked.file.is_some(), "portable keeps the file for display");
        assert_eq!(c.file, Some(FileInfo { name: "RAK_1.4.0_x64_portable.zip".into(), sha256: "cc".into() }));

        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::Macos, Arch::Arm64, "en").await;
        assert_eq!(c.action, Some(UpdateAction::Install));
        assert_eq!(checked.unwrap().file_url.as_deref(), Some(dl("RAK_1.4.0_arm64.dmg").as_str()));

        // Linux never installs: the release page, with the signed name and SHA-256 of the
        // file it runs from (AppImage or .deb), although the release has that file.
        for (platform, name, sha) in
            [(Platform::LinuxAppImage, "RAK_1.4.0_x64.AppImage", "e1"), (Platform::LinuxDeb, "RAK_1.4.0_x64.deb", "f1")]
        {
            let (c, checked) = check_with(&f, &test_keys(), &running(), platform, Arch::X64, "de").await;
            assert_eq!(c.status, CheckStatus::Available);
            assert_eq!(c.action, Some(UpdateAction::Link), "{platform:?}");
            assert_eq!(c.file, Some(FileInfo { name: name.into(), sha256: sha.into() }));
            let checked = checked.unwrap();
            assert!(checked.file_url.is_none(), "{platform:?}: nothing to download");
            assert_eq!(checked.action, UpdateAction::Link);
        }

        // The reserve key is accepted too.
        let m = manifest("1.4.0");
        let f = good_fetch().with(&dl(SIG_NAME), Ok(sign(&m, 0x22)));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "fr").await;
        assert_eq!(c.status, CheckStatus::Available);
    }

    #[tokio::test]
    async fn mac_without_dmg_in_the_release_is_link_only() {
        let assets: Vec<_> = all_assets().into_iter().filter(|(n, _)| !n.ends_with(".dmg")).collect();
        let f = good_fetch().with(&latest(), Ok(release("v1.4.0", &assets)));
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::Macos, Arch::Arm64, "en").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.action, Some(UpdateAction::Link));
        assert!(checked.unwrap().file_url.is_none());
    }

    #[tokio::test]
    async fn same_or_older_tag_is_up_to_date_without_loading_the_manifest() {
        for tag in ["v1.3.0", "v1.2.9"] {
            let f = good_fetch().with(&latest(), Ok(release(tag, &all_assets())));
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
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
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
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
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
            assert_eq!(c.status, CheckStatus::Invalid, "{what}");
            assert!(checked.is_none(), "{what}");
            assert!(c.version.is_none() && c.notes.is_none() && c.action.is_none(), "{what}");
        }
        // A manifest signed for 1.4.0 but served under a release tagged v1.5.0.
        let m15 = manifest("1.5.0");
        let f = good_fetch().with(&dl(MANIFEST_NAME), Ok(m15.clone())).with(&dl(SIG_NAME), Ok(sign(&m15, 0x11)));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
        assert_eq!(c.status, CheckStatus::Invalid, "manifest 1.5.0 under tag v1.4.0");
    }

    #[tokio::test]
    async fn start_check_errors_are_silent_and_manual_errors_are_shown() {
        for err in [NetError::Network, NetError::Status(403)] {
            let f = FakeFetch::default().with(&latest(), Err(err));
            let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
            assert_eq!(c.status, CheckStatus::Error, "{err:?}");
            assert_eq!(for_caller(c.clone(), true).status, CheckStatus::Error);
            assert_eq!(for_caller(c, false).status, CheckStatus::UpToDate);
        }
        let f = FakeFetch::default().with(&latest(), Ok(b"<html>rate limited</html>".to_vec()));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
        assert_eq!(c.status, CheckStatus::Error, "unreadable release JSON");

        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let f = FakeFetch::default().with(&latest(), Err(NetError::Network));
        assert_eq!(run_check_with(&state, &f, &test_keys(), true).await.status, CheckStatus::Error);
        assert_eq!(run_check_with(&state, &f, &test_keys(), false).await.status, CheckStatus::UpToDate);
        // Available is never hidden.
        let ok = UpdateCheck {
            status: CheckStatus::Available,
            current: "1.3.0".into(),
            version: Some("1.4.0".into()),
            released: None,
            notes: None,
            action: Some(UpdateAction::Link),
            file: None,
        };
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
            let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "de").await;
            assert_eq!(c.status, CheckStatus::Invalid, "{what}");
            assert!(checked.is_none(), "{what}");
            assert!(!f.requested("https://evil.example/update-manifest.json"), "{what}");
        }
        // The release page link must be on the list as well.
        let body = String::from_utf8(release("v1.4.0", &all_assets())).unwrap().replace(PAGE, "https://evil.example/page");
        let f = good_fetch().with(&latest(), Ok(body.into_bytes()));
        let (c, _) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "de").await;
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
        // A later failed check forgets the earlier result, but not the time of the last real check.
        let f = FakeFetch::default().with(&latest(), Err(NetError::Network));
        run_check_with(&state, &f, &test_keys(), true).await;
        assert!(state.update.lock().unwrap().checked.is_none());
        assert_eq!(state.svc().settings_get().update_last_check_ms, Some(last), "a network error keeps the time");
    }

    #[tokio::test]
    async fn offline_check_does_not_write_the_check_time() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let f = FakeFetch::default().with(&latest(), Err(NetError::Network));
        assert_eq!(run_check_with(&state, &f, &test_keys(), false).await.status, CheckStatus::UpToDate);
        assert!(state.svc().settings_get().update_last_check_ms.is_none());
        let f = FakeFetch::default().with(&latest(), Err(NetError::Status(403)));
        run_check_with(&state, &f, &test_keys(), true).await;
        assert!(state.svc().settings_get().update_last_check_ms.is_none(), "an unusable answer is an error too");
        assert_eq!(crate::settings::Settings::load(dir.path()).update_last_check_ms, None);
    }

    #[tokio::test]
    async fn invalid_release_writes_the_check_time() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let newer = format!("{}.0.0", running_version().major + 1);
        let m = manifest(&newer);
        let assets: Vec<_> = all_assets().into_iter().filter(|(n, _)| *n != SIG_NAME).collect();
        let f = FakeFetch::default().with(&latest(), Ok(release(&format!("v{newer}"), &assets))).with(&dl(MANIFEST_NAME), Ok(m));
        assert_eq!(run_check_with(&state, &f, &test_keys(), true).await.status, CheckStatus::Invalid);
        assert!(state.svc().settings_get().update_last_check_ms.is_some());
    }

    #[tokio::test]
    async fn x64_on_arm_installs_the_arm64_msi() {
        let f = good_fetch();
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::Arm64, "de").await;
        assert_eq!(c.action, Some(UpdateAction::Install));
        let checked = checked.unwrap();
        assert_eq!(checked.file_url.as_deref(), Some(dl("RAK_1.4.0_arm64_de-DE.msi").as_str()));
        let file = checked.file.unwrap();
        assert_eq!((file.name.as_str(), file.arch), ("RAK_1.4.0_arm64_de-DE.msi", Arch::Arm64));
    }

    #[tokio::test]
    async fn x64_pc_installs_the_x64_msi() {
        let (c, checked) = check_with(&good_fetch(), &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
        assert_eq!(c.action, Some(UpdateAction::Install));
        assert_eq!(checked.unwrap().file_url.as_deref(), Some(dl("RAK_1.4.0_x64_en-US.msi").as_str()));
    }

    #[tokio::test]
    async fn portable_gets_link_and_the_signed_zip_hash() {
        let (c, checked) = check_with(&good_fetch(), &test_keys(), &running(), Platform::WindowsPortable, Arch::Arm64, "en").await;
        assert_eq!(c.action, Some(UpdateAction::Link));
        assert_eq!(c.file, Some(FileInfo { name: "RAK_1.4.0_arm64_portable.zip".into(), sha256: "c1".into() }));
        assert!(checked.unwrap().file_url.is_none(), "never installed");
    }

    #[tokio::test]
    async fn format_3_is_link_only() {
        let m = manifest_with("1.4.0", 3);
        let f = good_fetch().with(&dl(MANIFEST_NAME), Ok(m.clone())).with(&dl(SIG_NAME), Ok(sign(&m, 0x11)));
        let (c, checked) = check_with(&f, &test_keys(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
        assert_eq!(c.status, CheckStatus::Available);
        assert_eq!(c.action, Some(UpdateAction::Link));
        assert!(c.file.is_none());
        let checked = checked.unwrap();
        assert!(checked.file.is_none() && checked.file_url.is_none());
    }

    #[tokio::test]
    async fn unknown_native_cpu_is_link_only() {
        let (c, _) = check_with(&good_fetch(), &test_keys(), &running(), Platform::WindowsInstalled, Arch::Unknown, "en").await;
        assert_eq!(c.action, Some(UpdateAction::Link));
        assert!(c.file.is_none());
    }

    #[tokio::test]
    async fn start_check_emits_every_check_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(crate::service::VaultService::new(dir.path().to_path_buf(), None));
        let emitted = Mutex::new(Vec::new());
        let emit = |c: UpdateCheck| emitted.lock().unwrap().push(c);
        let offline = FakeFetch::default().with(&latest(), Err(NetError::Network));
        // Not due: nothing is asked, nothing emitted.
        start_check_with(&state, &offline, &test_keys(), false, emit).await;
        assert!(emitted.lock().unwrap().is_empty());
        assert!(!offline.requested(&latest()));
        // Due, but offline: the silent mapping is emitted ("up to date").
        start_check_with(&state, &offline, &test_keys(), true, emit).await;
        assert_eq!(emitted.lock().unwrap().iter().map(|c| c.status).collect::<Vec<_>>(), [CheckStatus::UpToDate]);
        // Due, up to date: emitted too (the UI learns that the check ran).
        let newest = FakeFetch::default().with(&latest(), Ok(release("v0.0.1", &all_assets())));
        start_check_with(&state, &newest, &test_keys(), true, emit).await;
        assert_eq!(emitted.lock().unwrap().len(), 2);
        // Due, newer release: emitted as available.
        let newer = format!("{}.0.0", running_version().major + 1);
        let m = manifest(&newer);
        let f = FakeFetch::default()
            .with(&latest(), Ok(release(&format!("v{newer}"), &all_assets())))
            .with(&dl(MANIFEST_NAME), Ok(m.clone()))
            .with(&dl(SIG_NAME), Ok(sign(&m, 0x11)));
        start_check_with(&state, &f, &test_keys(), true, emit).await;
        assert_eq!(emitted.lock().unwrap().last().unwrap().status, CheckStatus::Available);
    }

    #[test]
    fn linux_leaves_update_folders_in_temp_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let folder = tmp.path().join("rak-update-0123456789abcdef");
        std::fs::create_dir(&folder).unwrap();
        let later = std::time::SystemTime::now() + Duration::from_secs(7200);
        let linux = cfg!(target_os = "linux");
        assert_eq!(clean_up_downloads(tmp.path(), later), usize::from(!linux));
        assert_eq!(folder.exists(), linux);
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
        #[cfg(target_os = "linux")]
        {
            assert_eq!(platform_for(false, true), Platform::LinuxAppImage);
            assert_eq!(platform_for(false, false), Platform::LinuxDeb);
            assert_eq!(platform_for(true, false), Platform::LinuxDeb, "portable.flag means nothing on Linux");
        }
    }

    #[test]
    fn ui_language_is_the_saved_choice_else_the_os_language() {
        assert_eq!(ui_language(Some("it")), "it");
        assert_eq!(ui_language(None), crate::platform::os_language());
        assert_eq!(ui_language(Some("")), crate::platform::os_language());
    }

    #[test]
    fn check_result_serializes_in_camel_case() {
        let c = UpdateCheck {
            status: CheckStatus::UpToDate,
            current: "1.3.0".into(),
            version: None,
            released: None,
            notes: None,
            action: Some(UpdateAction::Install),
            file: None,
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["status"], "upToDate");
        assert_eq!(v["action"], "install");
        assert_eq!(serde_json::to_value(CheckStatus::Available).unwrap(), "available");
        assert_eq!(serde_json::to_value(UpdateAction::Link).unwrap(), "link");
    }

    /// Release builds must carry the real public keys, also when somebody turned on the feature
    /// `update-test` of rm-update alone, which leaves out the same test there.
    #[cfg(not(feature = "update-test"))]
    #[test]
    fn other_keys_fail_outside_test_builds() {
        let keys = rm_update::keys::embedded().map(|k| data_encoding::BASE64.encode(&k));
        assert_eq!(keys, ["ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU=", "zSIXf0X/8CXn42JkVfc9Ea7DVdh9w9BivmZIa1QRyOw="]);
    }

    #[cfg(feature = "update-test")]
    #[tokio::test]
    async fn test_builds_embed_the_test_keys() {
        assert_eq!(rm_update::keys::embedded(), test_keys());
        let (c, _) = check(&good_fetch(), &running(), Platform::WindowsInstalled, Arch::X64, "en").await;
        assert_eq!(c.status, CheckStatus::Available);
    }
}
