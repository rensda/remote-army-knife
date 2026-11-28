//! Non-secret application settings and where they live (portable vs. installed).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const SETTINGS_FILE: &str = "settings.json";
const PORTABLE_FLAG: &str = "portable.flag";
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
        let data_dir =
            if portable { exe_dir.join("data") } else { appdata.join("RemoteManager") };
        AppPaths { portable, webview_dir: data_dir.join("webview"), data_dir }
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
        AppPaths::detect(&exe_dir, &appdata)
    }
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
    fn installed_uses_appdata() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        let p = AppPaths::detect(exe.path(), appdata.path());
        assert!(!p.portable);
        assert_eq!(p.data_dir, appdata.path().join("RemoteManager"));
        assert_eq!(p.webview_dir, appdata.path().join("RemoteManager").join("webview"));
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
