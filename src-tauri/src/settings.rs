//! Non-secret application settings and where they live (portable vs. installed).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const SETTINGS_FILE: &str = "settings.json";
const PORTABLE_FLAG: &str = "portable.flag";
const DATA_DIR: &str = "RAK";
const LEGACY_DATA_DIR: &str = "RemoteManager";
const MAX_RECENT: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub portable: bool,
    pub data_dir: PathBuf,
    pub webview_dir: PathBuf,
}

impl AppPaths {
    /// Portable mode when `portable.flag` sits next to the executable: everything is
    /// then kept in `<exe_dir>/data`, nothing goes to the user profile.
    pub fn detect(exe_dir: &Path, appdata: &Path) -> AppPaths {
        let portable = exe_dir.join(PORTABLE_FLAG).is_file();
        let data_dir = if portable { exe_dir.join("data") } else { appdata.join(DATA_DIR) };
        AppPaths { portable, webview_dir: data_dir.join("webview"), data_dir }
    }

    /// `detect`, plus taking over the settings of the old name when installed. A failed
    /// copy only means starting with defaults.
    pub fn prepare(exe_dir: &Path, appdata: &Path) -> AppPaths {
        let p = AppPaths::detect(exe_dir, appdata);
        if !p.portable {
            let _ = migrate_legacy(appdata);
        }
        p
    }

    /// Resolve from the running executable and the OS config directory.
    pub fn from_environment() -> AppPaths {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| exe_dir.clone());
        AppPaths::prepare(&exe_dir, &appdata)
    }
}

/// Copies the known files of `%APPDATA%\RemoteManager` (the app's earlier name) into
/// `%APPDATA%\RAK` once, if `RAK` does not exist yet. Vaults live elsewhere and are not
/// touched; the WebView cache is rebuilt. Returns whether anything was copied.
pub fn migrate_legacy(appdata: &Path) -> io::Result<bool> {
    let old = appdata.join(LEGACY_DATA_DIR);
    let new = appdata.join(DATA_DIR);
    if new.exists() || !old.join(SETTINGS_FILE).is_file() {
        return Ok(false);
    }
    fs::create_dir_all(&new)?;
    fs::copy(old.join(SETTINGS_FILE), new.join(SETTINGS_FILE))?;
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// UI language; `None` = follow the operating system.
    pub language: Option<String>,
    pub recent_vaults: Vec<PathBuf>,
    /// Minutes of inactivity before the vault locks; `None` = never.
    pub autolock_minutes: Option<u32>,
    pub copy_on_select: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: None,
            recent_vaults: Vec::new(),
            autolock_minutes: Some(15),
            copy_on_select: true,
        }
    }
}

impl Settings {
    /// Missing or unreadable settings silently fall back to defaults.
    pub fn load(dir: &Path) -> Settings {
        fs::read(dir.join(SETTINGS_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        fs::write(dir.join(SETTINGS_FILE), json)
    }

    pub fn push_recent(&mut self, p: PathBuf) {
        self.recent_vaults.retain(|x| *x != p);
        self.recent_vaults.insert(0, p);
        self.recent_vaults.truncate(MAX_RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_when_flag_present() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        fs::write(exe.path().join("portable.flag"), b"").unwrap();
        let p = AppPaths::detect(exe.path(), appdata.path());
        assert!(p.portable);
        assert_eq!(p.data_dir, exe.path().join("data"));
        assert_eq!(p.webview_dir, exe.path().join("data").join("webview"));
    }

    #[test]
    fn default_data_dir_is_rak() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        let p = AppPaths::detect(exe.path(), appdata.path());
        assert!(!p.portable);
        assert_eq!(p.data_dir, appdata.path().join("RAK"));
        assert_eq!(p.webview_dir, appdata.path().join("RAK").join("webview"));
    }

    #[test]
    fn migrates_old_settings_once() {
        let appdata = tempfile::tempdir().unwrap();
        let old = appdata.path().join("RemoteManager");
        fs::create_dir_all(old.join("webview")).unwrap();
        fs::write(old.join("settings.json"), br#"{"language":"de"}"#).unwrap();
        fs::write(old.join("webview").join("cache"), b"x").unwrap();
        assert!(migrate_legacy(appdata.path()).unwrap());
        let new = appdata.path().join("RAK");
        assert_eq!(fs::read(new.join("settings.json")).unwrap(), br#"{"language":"de"}"#);
        assert!(!new.join("webview").exists(), "only known files are copied");
        assert!(old.join("settings.json").is_file(), "copied, not moved");
        // second call: RAK exists, nothing is overwritten
        fs::write(new.join("settings.json"), br#"{"language":"fr"}"#).unwrap();
        assert!(!migrate_legacy(appdata.path()).unwrap());
        assert_eq!(fs::read(new.join("settings.json")).unwrap(), br#"{"language":"fr"}"#);
    }

    #[test]
    fn migration_without_old_dir_does_nothing() {
        let appdata = tempfile::tempdir().unwrap();
        assert!(!migrate_legacy(appdata.path()).unwrap());
        assert!(!appdata.path().join("RAK").exists());
    }

    #[test]
    fn portable_never_touches_appdata() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        fs::write(exe.path().join("portable.flag"), b"").unwrap();
        let old = appdata.path().join("RemoteManager");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("settings.json"), b"{}").unwrap();
        let p = AppPaths::prepare(exe.path(), appdata.path());
        assert!(p.portable);
        assert!(!appdata.path().join("RAK").exists());
    }

    #[test]
    fn installed_prepare_migrates() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        let old = appdata.path().join("RemoteManager");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("settings.json"), b"{}").unwrap();
        let p = AppPaths::prepare(exe.path(), appdata.path());
        assert!(!p.portable);
        assert!(p.data_dir.join("settings.json").is_file());
    }

    #[test]
    fn tauri_conf_names_rak() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["productName"], "Remote Army Knife");
        assert_eq!(conf["mainBinaryName"], "RAK");
        assert_eq!(conf["version"], "1.0.0");
        assert_eq!(conf["identifier"], "app.rak.remote-army-knife");
    }

    #[test]
    fn defaults() {
        let s = Settings::default();
        assert_eq!(s.language, None);
        assert!(s.recent_vaults.is_empty());
        assert_eq!(s.autolock_minutes, Some(15));
        assert!(s.copy_on_select);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        s.language = Some("de".into());
        s.autolock_minutes = None;
        s.save(dir.path()).unwrap();
        assert_eq!(Settings::load(dir.path()), s);
    }

    #[test]
    fn missing_settings_fall_back_to_default() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Settings::load(&dir.path().join("nope")), Settings::default());
    }

    #[test]
    fn corrupt_settings_fall_back_to_default() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("settings.json"), b"{ not json").unwrap();
        assert_eq!(Settings::load(dir.path()), Settings::default());
    }

    #[test]
    fn recent_vaults_dedup_and_cap_10() {
        let mut s = Settings::default();
        for i in 0..12 {
            s.push_recent(PathBuf::from(format!("v{i}.rmvault")));
        }
        s.push_recent(PathBuf::from("v5.rmvault"));
        assert_eq!(s.recent_vaults.len(), 10);
        assert_eq!(s.recent_vaults[0], PathBuf::from("v5.rmvault"));
        assert_eq!(s.recent_vaults.iter().filter(|p| **p == PathBuf::from("v5.rmvault")).count(), 1);
        assert_eq!(s.recent_vaults[1], PathBuf::from("v11.rmvault"));
    }

    #[test]
    fn settings_json_contains_no_secrets_fields() {
        let v: serde_json::Value = serde_json::to_value(Settings::default()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["autolockMinutes", "copyOnSelect", "language", "recentVaults"]);
    }
}
