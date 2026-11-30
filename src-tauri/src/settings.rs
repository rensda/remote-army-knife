//! Non-secret application settings and where they live (portable vs. installed).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rm_vault::Uuid;
use serde::{Deserialize, Serialize};

use crate::platform::Os;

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
    /// Default folder for session recordings.
    pub log_dir: PathBuf,
}

impl AppPaths {
    /// Portable mode when `portable.flag` sits next to the executable: everything is
    /// then kept in `<exe_dir>/data`, nothing goes to the user profile.
    /// On macOS the flag is ignored: settings always live in Application Support.
    pub fn detect(os: Os, exe_dir: &Path, appdata: &Path) -> AppPaths {
        let portable = os != Os::MacOs && exe_dir.join(PORTABLE_FLAG).is_file();
        let data_dir = if portable { exe_dir.join("data") } else { appdata.join(DATA_DIR) };
        let log_dir = if portable { exe_dir.join("logs") } else { data_dir.join("logs") };
        AppPaths { portable, webview_dir: data_dir.join("webview"), data_dir, log_dir }
    }

    /// `detect`, plus taking over the settings of the old name when installed. A failed
    /// copy only means starting with defaults.
    pub fn prepare(os: Os, exe_dir: &Path, appdata: &Path) -> AppPaths {
        let p = AppPaths::detect(os, exe_dir, appdata);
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
        let os = Os::current();
        let appdata = config_base(
            os,
            std::env::var_os("APPDATA").map(PathBuf::from),
            std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
            std::env::var_os("HOME").map(PathBuf::from),
            &exe_dir,
        );
        let mut p = AppPaths::prepare(os, &exe_dir, &appdata);
        p.log_dir = log_dir_for(&p, &exe_dir, crate::platform::documents_dir().as_deref());
        p
    }
}

/// Base folder that holds the `RAK` data folder. macOS: `~/Library/Application Support`;
/// elsewhere APPDATA, XDG_CONFIG_HOME, `~/.config`, finally the executable's folder.
pub fn config_base(
    os: Os,
    appdata: Option<PathBuf>,
    xdg: Option<PathBuf>,
    home: Option<PathBuf>,
    exe_dir: &Path,
) -> PathBuf {
    if os == Os::MacOs {
        if let Some(h) = home {
            return h.join("Library").join("Application Support");
        }
    }
    appdata
        .or(xdg)
        .or_else(|| home.map(|h| h.join(".config")))
        .unwrap_or_else(|| exe_dir.to_path_buf())
}

/// Recordings: portable next to the exe (`.\logs`), installed in `Documents\RAK\Logs`,
/// or inside the data folder when no documents folder is known.
pub fn log_dir_for(p: &AppPaths, exe_dir: &Path, documents: Option<&Path>) -> PathBuf {
    if p.portable {
        exe_dir.join("logs")
    } else {
        documents.map(|d| d.join("RAK").join("Logs")).unwrap_or_else(|| p.data_dir.join("logs"))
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
    /// A recovery copy (unsaved changes kept by a lock) the user has not opened or
    /// dismissed yet; shown on the unlock screen, also after a restart.
    pub pending_recovery: Option<PathBuf>,
    /// This user's own values for sessions of team vaults: `vault_id` → session `id` →
    /// values. They never go into the shared file.
    pub personal: HashMap<String, HashMap<String, PersonalSession>>,
}

/// What a user sets for a session of a team vault for themselves; `None` = the vault's
/// value applies. Nothing secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersonalSession {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// Zoom saved from the tab menu; the editor's font size stays a team setting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_size: Option<u16>,
    /// The Telnet warning was confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insecure_ack: Option<bool>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: None,
            recent_vaults: Vec::new(),
            autolock_minutes: Some(15),
            copy_on_select: true,
            pending_recovery: None,
            personal: HashMap::new(),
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

    /// Atomic: a crash or full disk mid-write never leaves a truncated `settings.json`.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        self.save_with(dir, |tmp, dest| fs::rename(tmp, dest))
    }

    fn save_with(&self, dir: &Path, rename: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = dir.join(format!("{SETTINGS_FILE}.tmp"));
        let written = fs::File::create(&tmp).and_then(|mut f| {
            io::Write::write_all(&mut f, &json)?;
            f.sync_all()
        });
        let result = written.and_then(|()| rename(&tmp, &dir.join(SETTINGS_FILE)));
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    pub fn push_recent(&mut self, p: PathBuf) {
        self.recent_vaults.retain(|x| *x != p);
        self.recent_vaults.insert(0, p);
        self.recent_vaults.truncate(MAX_RECENT);
    }

    /// The own values for session `session` of the team vault `vault`, if any are set.
    pub fn personal_session(&self, vault: Uuid, session: Uuid) -> Option<&PersonalSession> {
        self.personal.get(&vault.to_string())?.get(&session.to_string())
    }

    pub fn personal_session_mut(&mut self, vault: Uuid, session: Uuid) -> &mut PersonalSession {
        self.personal.entry(vault.to_string()).or_default().entry(session.to_string()).or_default()
    }

    /// The own values kept for the team vault `from` now belong to `to` (a save merged with
    /// a colleague's conversion and took over its `vault_id`). Values set under `from` win.
    /// Returns whether anything moved.
    pub fn move_personal(&mut self, from: Uuid, to: Uuid) -> bool {
        if from == to {
            return false;
        }
        let Some(moved) = self.personal.remove(&from.to_string()) else { return false };
        let target = self.personal.entry(to.to_string()).or_default();
        for (session, p) in moved {
            let t = target.entry(session).or_default();
            t.favorite = p.favorite.or(t.favorite);
            t.font_size = p.font_size.or(t.font_size);
            t.insecure_ack = p.insecure_ack.or(t.insecure_ack);
        }
        true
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
        let p = AppPaths::detect(Os::Windows, exe.path(), appdata.path());
        assert!(p.portable);
        assert_eq!(p.data_dir, exe.path().join("data"));
        assert_eq!(p.webview_dir, exe.path().join("data").join("webview"));
    }

    #[test]
    fn mac_settings_live_in_application_support() {
        let p = config_base(Os::MacOs, None, None, Some("/Users/a".into()), Path::new("/x"));
        assert_eq!(p, PathBuf::from("/Users/a/Library/Application Support"));
    }

    #[test]
    fn windows_uses_appdata_unchanged() {
        let p = config_base(Os::Windows, Some("C:\\A".into()), None, None, Path::new("C:\\x"));
        assert_eq!(p, PathBuf::from("C:\\A"));
    }

    #[test]
    fn portable_flag_is_ignored_on_mac() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        fs::write(exe.path().join("portable.flag"), b"").unwrap();
        let p = AppPaths::detect(Os::MacOs, exe.path(), appdata.path());
        assert!(!p.portable);
        assert_eq!(p.data_dir, appdata.path().join("RAK"));
        let w = AppPaths::detect(Os::Windows, exe.path(), appdata.path());
        assert!(w.portable, "Windows behaviour unchanged");
    }

    #[test]
    fn save_replaces_the_file_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("settings.json"), b"{\"language\":\"it\"}").unwrap();
        let s = Settings { language: Some("de".into()), ..Settings::default() };
        s.save(dir.path()).unwrap();
        assert_eq!(Settings::load(dir.path()).language.as_deref(), Some("de"));
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("settings.json")]);
        assert!(s.save_with(dir.path(), |_tmp, _dest| Err(io::Error::other("rename failed"))).is_err());
        assert_eq!(Settings::load(dir.path()).language.as_deref(), Some("de"), "old file intact");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "temp file removed after a failed rename: {names:?}");
    }

    #[test]
    fn portable_log_dir_is_next_to_the_exe() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        fs::write(exe.path().join("portable.flag"), b"").unwrap();
        let p = AppPaths::detect(Os::Windows, exe.path(), appdata.path());
        assert_eq!(p.log_dir, exe.path().join("logs"));
        assert_eq!(log_dir_for(&p, exe.path(), Some(Path::new("D:/Docs"))), exe.path().join("logs"));
    }

    #[test]
    fn installed_log_dir_is_in_documents() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        let p = AppPaths::detect(Os::Windows, exe.path(), appdata.path());
        let docs = PathBuf::from("D:/Docs");
        assert_eq!(log_dir_for(&p, exe.path(), Some(&docs)), docs.join("RAK").join("Logs"));
        // no documents folder known: inside the data folder
        assert_eq!(log_dir_for(&p, exe.path(), None), p.data_dir.join("logs"));
    }

    #[test]
    fn default_data_dir_is_rak() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        let p = AppPaths::detect(Os::Windows, exe.path(), appdata.path());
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
        let p = AppPaths::prepare(Os::Windows, exe.path(), appdata.path());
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
        let p = AppPaths::prepare(Os::Windows, exe.path(), appdata.path());
        assert!(!p.portable);
        assert!(p.data_dir.join("settings.json").is_file());
    }

    #[test]
    fn tauri_conf_names_rak() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["productName"], "Remote Army Knife");
        assert_eq!(conf["mainBinaryName"], "RAK");
        assert_eq!(conf["version"], "1.2.1");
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
        let s = Settings { language: Some("de".into()), autolock_minutes: None, ..Settings::default() };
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
        assert_eq!(s.recent_vaults.iter().filter(|p| p.as_path() == std::path::Path::new("v5.rmvault")).count(), 1);
        assert_eq!(s.recent_vaults[1], PathBuf::from("v11.rmvault"));
    }

    #[test]
    fn settings_json_contains_no_secrets_fields() {
        let v: serde_json::Value = serde_json::to_value(Settings::default()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["autolockMinutes", "copyOnSelect", "language", "pendingRecovery", "personal", "recentVaults"]);
    }

    #[test]
    fn personal_values_are_stored_per_vault_and_session() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, session) = (Uuid::new_v4(), Uuid::new_v4());
        let mut s = Settings::default();
        assert_eq!(s.personal_session(vault, session), None);
        s.personal_session_mut(vault, session).font_size = Some(18);
        s.save(dir.path()).unwrap();
        let json = fs::read_to_string(dir.path().join("settings.json")).unwrap();
        assert!(json.contains("\"fontSize\": 18") && !json.contains("favorite"), "{json}");
        let loaded = Settings::load(dir.path());
        assert_eq!(loaded.personal_session(vault, session).and_then(|p| p.font_size), Some(18));
        assert_eq!(loaded.personal_session(Uuid::new_v4(), session), None, "another vault");
    }
}
