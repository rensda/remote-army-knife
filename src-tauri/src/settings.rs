//! Non-secret application settings and where they live (portable vs. installed).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rm_vault::audit::ChainMark;
use rm_vault::{Floor, Protocol, Session, TrustKind, Uuid};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::platform::Os;

const SETTINGS_FILE: &str = "settings.json";
/// An unreadable `settings.json` is kept as `settings.json.broken-<seconds since 1970>[-n]`
/// before anything can replace it.
const BROKEN_PREFIX: &str = "settings.json.broken-";
const PORTABLE_FLAG: &str = "portable.flag";
const DATA_DIR: &str = "RAK";
const LEGACY_DATA_DIR: &str = "RemoteManager";
const MAX_RECENT: usize = 10;
/// Acknowledged breaks of the change log kept per vault file ([`Settings::audit_acks`]).
const MAX_AUDIT_ACKS: usize = 100;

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
    /// On macOS and Linux the flag is ignored: settings always live in Application Support
    /// or the XDG config folder (the AppImage and the .deb install have read-only folders).
    pub fn detect(os: Os, exe_dir: &Path, appdata: &Path) -> AppPaths {
        let portable = !matches!(os, Os::MacOs | Os::Linux) && exe_dir.join(PORTABLE_FLAG).is_file();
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
        let exe_dir =
            std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from("."));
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
/// Linux: `XDG_CONFIG_HOME` if absolute, else `~/.config` (never `APPDATA`); elsewhere
/// APPDATA, XDG_CONFIG_HOME, `~/.config`, finally the executable's folder.
pub fn config_base(os: Os, appdata: Option<PathBuf>, xdg: Option<PathBuf>, home: Option<PathBuf>, exe_dir: &Path) -> PathBuf {
    if os == Os::MacOs {
        if let Some(h) = home {
            return h.join("Library").join("Application Support");
        }
    }
    if os == Os::Linux {
        // A Linux path is absolute when it starts with `/`; `has_root` says exactly that and,
        // unlike `is_absolute`, gives the same answer when this runs as a test on Windows.
        let xdg = xdg.filter(|p| p.has_root());
        let home = home.filter(|p| p.has_root());
        if let Some(base) = xdg.or_else(|| home.map(|h| h.join(".config"))) {
            return base;
        }
        return exe_dir.to_path_buf();
    }
    appdata.or(xdg).or_else(|| home.map(|h| h.join(".config"))).unwrap_or_else(|| exe_dir.to_path_buf())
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
    /// Light, dark or the operating system's colours (this PC only).
    #[serde(deserialize_with = "lenient_appearance")]
    pub appearance: Appearance,
    /// A recovery copy (unsaved changes kept by a lock) the user has not opened or
    /// dismissed yet; shown on the unlock screen, also after a restart.
    pub pending_recovery: Option<PathBuf>,
    /// This user's own values for sessions of team vaults: `vault_id` → session `id` →
    /// values. They never go into the shared file. A vault without `vault_id` keeps only what
    /// this PC confirmed here (targets, the "unencrypted" warning, recording folders), under
    /// `"|{canonical path}"` ([`binding_scope`]).
    #[serde(deserialize_with = "lenient_personal")]
    pub personal: HashMap<String, HashMap<String, PersonalSession>>,
    /// High-water marks: the newest state this PC saw of each vault file, by
    /// [`mark_key`]. A file below it was put back and is not taken over. Owned by the core.
    #[serde(deserialize_with = "lenient_map")]
    pub marks: HashMap<String, MarkDto>,
    /// Audit chain marks (plan 13): the newest audit entry this PC saw of each vault, by
    /// [`mark_key`]. Moves only when a check of the log passed, or after the user
    /// acknowledged a failed one. Owned by the core.
    #[serde(deserialize_with = "lenient_map")]
    pub audit_marks: HashMap<String, AuditMarkDto>,
    /// The breaks of the audit log the user acknowledged on this PC, by each of the
    /// [`VaultNames`] of the vault file. Only these silence the warning: the entry an acknowledgement leaves in
    /// the shared log is a record, which anybody with the master password can write. Owned by
    /// the core.
    #[serde(deserialize_with = "lenient_map")]
    pub audit_acks: HashMap<String, Vec<AuditAckDto>>,
    /// The vault files whose sessions this PC took over as confirmed (M5), by [`mark_key`]:
    /// the baseline made on the first open with 1.3. A vault known here by its `vault_id`,
    /// or another one at a known path, is never taken over again. Owned by the core.
    #[serde(deserialize_with = "lenient_strings")]
    pub binding_baseline: HashSet<String>,
    /// The vault files this PC took older confirmations of the "unencrypted" warning over from,
    /// by [`mark_key`] ([`Self::insecure_acks_known`]). Owned by the core.
    #[serde(deserialize_with = "lenient_strings")]
    pub insecure_acks_read: HashSet<String>,
    /// The serial ports RAK may open on this PC (macOS and Linux): the system listed them when
    /// they were chosen, or the user said yes to the core's own question. Owned by the core.
    #[serde(deserialize_with = "lenient_strings")]
    pub approved_serial_ports: HashSet<String>,
    /// The SSH host key or RDP certificate this PC last trusted at each target (M5), whether
    /// the session that met it has a stored secret or not: [`binding_scope`] → kind, port and
    /// host ([`pin_key`]) → fingerprint. Kept by target and not by session, so that changing or
    /// replacing the session in the shared vault does not make this PC forget it; for a team
    /// vault also under the scope of its path, so that another `vault_id` does not either. Next
    /// to them the certificates a CA last vouched for ([`Settings::ca_cert`]). [`ASK_AGAIN`] in
    /// place of a fingerprint: the user deleted the known key there; followed by fingerprints: one
    /// of them is the key. The same for quick connects alone: [`Settings::quick_connect_asks`].
    /// Owned by the core.
    #[serde(deserialize_with = "lenient_pins")]
    pub key_pins: HashMap<String, HashMap<String, String>>,
    /// Ask GitHub for a newer release about 10 s after the start (at most every 12 hours).
    pub update_check_on_start: bool,
    /// When this PC last asked GitHub (ms since 1970, UTC). Owned by the core.
    pub update_last_check_ms: Option<i64>,
    /// The sidebar (session tree) is shown. Default on.
    pub sidebar_visible: bool,
    /// The virtual "Favorites" folder at the top of the tree is collapsed. Default off.
    pub favorites_collapsed: bool,
    /// The folders this user collapsed in the tree: `vault_id` → folder ids (and the
    /// favorites group's `"__favorites"`). Only for team vaults; never in the shared file.
    #[serde(deserialize_with = "lenient_map")]
    pub tree_collapsed: HashMap<String, Vec<String>>,
    /// "Kerberos-Server" for RDP and Hyper-V (`host` or `host:port`); `None` = DNS SRV
    /// `_kerberos._tcp.<domain>`. For Macs whose DNS does not know the domain.
    pub kerberos_kdc: Option<String>,
    /// Unlock with Windows Hello or Touch ID (spec 21), by [`mark_key`] of the vault file it
    /// was turned on for. Nothing secret: the method, the id of the platform credential and
    /// of the wrapped key next to the settings, and the fingerprint of the vault key. Owned
    /// by the core.
    #[serde(deserialize_with = "lenient_map")]
    pub biometric: HashMap<String, crate::biometric::Enrollment>,
    /// `settings.json` was there but could not be read (not even after retrying): these are
    /// defaults, and [`Settings::save`] must not replace that file and its marks with them.
    /// Never written; a copy from the UI does not carry it.
    #[serde(skip)]
    pub(crate) unreadable: bool,
    /// `settings.json` lost what protects this PC (see [`SettingsReset`]), until the user
    /// acknowledged it. Owned by the core.
    pub settings_reset: Option<SettingsReset>,
}

/// How `settings.json` failed to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResetKind {
    /// Not a JSON object (damaged): everything fell back to the defaults.
    Damaged,
    /// Some high-water marks, audit marks, confirmed targets or trusted keys in it could not be
    /// read and were dropped; the rest was kept.
    Entries,
    /// It could not be read at all (held by another program, no access): this run works
    /// without it and never replaces it.
    Unreadable,
}

/// `settings.json` could not be read, in whole or in part, and with it went (some of) the
/// rollback protection and confirmed connection targets of this PC: a vault it no longer
/// has a mark for opens as a first contact, its targets taken as they are. The user is told
/// and acknowledges it before a vault opens. Nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsReset {
    pub kind: ResetKind,
    /// The copy of the file as it was read, if one could be made.
    pub copy: Option<PathBuf>,
}

// A broken entry in the settings (a hand edit, a value an older build wrote) is dropped on its
// own: the whole file falling back to defaults would lose every mark, baseline and binding.

/// The entries of a JSON object that read as `V`; the others are left out.
fn entries<V: DeserializeOwned>(v: Value) -> HashMap<String, V> {
    match v {
        Value::Object(m) => m.into_iter().filter_map(|(k, v)| Some((k, serde_json::from_value(v).ok()?))).collect(),
        _ => HashMap::new(),
    }
}

fn lenient_map<'de, D: Deserializer<'de>, V: DeserializeOwned>(d: D) -> Result<HashMap<String, V>, D::Error> {
    Ok(entries(Value::deserialize(d)?))
}

fn lenient_personal<'de, D: Deserializer<'de>>(d: D) -> Result<HashMap<String, HashMap<String, PersonalSession>>, D::Error> {
    let scopes: HashMap<String, Value> = entries(Value::deserialize(d)?);
    Ok(scopes.into_iter().map(|(scope, sessions)| (scope, entries(sessions))).filter(|(_, m)| !m.is_empty()).collect())
}

fn lenient_pins<'de, D: Deserializer<'de>>(d: D) -> Result<HashMap<String, HashMap<String, String>>, D::Error> {
    let scopes: HashMap<String, Value> = entries(Value::deserialize(d)?);
    Ok(scopes.into_iter().map(|(scope, pins)| (scope, entries(pins))).filter(|(_, m)| !m.is_empty()).collect())
}

fn lenient_strings<'de, D: Deserializer<'de>>(d: D) -> Result<HashSet<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(items) => items.into_iter().filter_map(|i| i.as_str().map(String::from)).collect(),
        _ => HashSet::new(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

/// An unknown appearance is "system"; it never resets the other settings.
fn lenient_appearance<'de, D: Deserializer<'de>>(d: D) -> Result<Appearance, D::Error> {
    Ok(serde_json::from_value(Value::deserialize(d)?).unwrap_or_default())
}

/// The native window theme for an appearance (`None` = follow the system).
pub fn window_theme(a: Appearance) -> Option<tauri::Theme> {
    match a {
        Appearance::System => None,
        Appearance::Light => Some(tauri::Theme::Light),
        Appearance::Dark => Some(tauri::Theme::Dark),
    }
}

/// A binding that does not read (any more) is no binding: that session asks once.
fn lenient_binding<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Binding>, D::Error> {
    Ok(serde_json::from_value(Value::deserialize(d)?).ok())
}

/// An answer about a recording folder that does not read is none: that session asks once more.
fn lenient_log_folder<'de, D: Deserializer<'de>>(d: D) -> Result<Option<LogFolder>, D::Error> {
    Ok(serde_json::from_value(Value::deserialize(d)?).ok())
}

/// A confirmed warning that does not read is none: that session warns once more.
fn lenient_acked<'de, D: Deserializer<'de>>(d: D) -> Result<Option<AckedTarget>, D::Error> {
    Ok(serde_json::from_value(Value::deserialize(d)?).ok())
}

/// The newest state of a vault file seen on this PC (see [`rm_vault::Floor`]). Nothing
/// secret: a revision and a fingerprint of the data key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarkDto {
    pub revision: u64,
    /// [`rm_vault::key_fingerprint`], hex.
    pub key: String,
}

impl From<Floor> for MarkDto {
    fn from(f: Floor) -> Self {
        MarkDto { revision: f.revision, key: f.key.iter().map(|b| format!("{b:02x}")).collect() }
    }
}

impl MarkDto {
    /// `None` if the key is not 64 hex digits (a hand-edited file).
    pub fn floor(&self) -> Option<Floor> {
        let hex = self.key.as_bytes();
        if hex.len() != 64 {
            return None;
        }
        let mut key = [0u8; 32];
        for (i, pair) in hex.chunks(2).enumerate() {
            key[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(Floor { revision: self.revision, key })
    }
}

/// The newest audit entry of a vault seen on this PC (see [`rm_vault::audit::ChainMark`]).
/// Nothing secret: a sequence number, a hash of a log entry and its time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditMarkDto {
    pub seq: u64,
    /// The entry's hash, hex.
    pub hash: String,
    pub at_ms: i64,
}

impl From<ChainMark> for AuditMarkDto {
    fn from(m: ChainMark) -> Self {
        AuditMarkDto { seq: m.seq, hash: rm_vault::audit::hex(&m.hash), at_ms: m.at_ms }
    }
}

impl AuditMarkDto {
    /// `None` if the hash is not 64 hex digits (a hand-edited file).
    pub fn chain_mark(&self) -> Option<ChainMark> {
        Some(ChainMark { seq: self.seq, hash: rm_vault::audit::unhex(&self.hash)?, at_ms: self.at_ms })
    }
}

/// A break of the audit log as the user acknowledged it: the entry there, what it said and the
/// history before it. Nothing secret: a sequence number and hashes of log entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditAckDto {
    pub seq: u64,
    /// The stored hash (hex) of the entry before the break; `None` if there was none.
    pub before_hash: Option<String>,
    /// [`rm_vault::audit::entry_hash`] (hex) of the entry's content, whatever hash it stores.
    pub entry_hash: String,
}

/// How a vault file is named in the marks: `std::fs::canonicalize` (or the path as given if
/// that fails), without the `\\?\` prefix (`\\?\UNC\` becomes `\\`), on Windows in lower
/// case. The same file written differently (case on Windows, `\\?\`, a trailing dot, a short
/// name) gets the same name.
pub fn canonical_path(path: &Path) -> String {
    let s = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned();
    canonical_text(&s, cfg!(windows))
}

/// The names a vault file has in everything this PC keeps by path (marks, acknowledged breaks,
/// baselines, trusted keys, biometric enrolments): what its path resolves to
/// ([`canonical_path`]), then, where they differ (a mapped drive, a link), the place of each link on
/// the way there in its folder, and the absolute path as the user opened it. Whoever can write to
/// the folder decides what a path resolves to, and whether it does: known by the resolved name
/// alone, a link put in place of the file would lead to a file this PC never saw. So all of it is
/// kept, looked up and forgotten under each name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultNames(Vec<String>);

impl VaultNames {
    /// How many links on the way to a file are followed: as many as Linux does.
    const MAX_LINKS: usize = 40;

    /// The names of the vault file at `path` now. An error if the file is missing just then:
    /// it could be back, as another one, when it is read.
    pub fn resolve(path: &Path) -> io::Result<VaultNames> {
        // Windows also answers "not found" for a file that is there, on a drive made without its
        // mount manager (some virtual drives): such a file has only the given name.
        Self::resolve_with(path, |p| std::fs::canonicalize(p), || cfg!(windows) && path.is_file())
    }

    /// [`Self::resolve`] for an open: a file that is missing just then, perhaps because a sync
    /// client exchanges it, is looked for once more after a moment.
    pub fn resolve_patiently(path: &Path) -> io::Result<VaultNames> {
        Self::resolve_twice(path, || std::thread::sleep(Duration::from_millis(200)))
    }

    fn resolve_twice(path: &Path, pause: impl FnOnce()) -> io::Result<VaultNames> {
        let begun = Instant::now();
        match Self::resolve(path) {
            // A share that cannot be reached says "not found" as well, but only after a long wait.
            Err(_) if begun.elapsed() < Duration::from_secs(1) => {
                pause();
                Self::resolve(path)
            }
            names => names,
        }
    }

    /// `canonicalize`: how a path is resolved; `there`: whether the file is there although that
    /// did not find it. A link can lead to a file that opens although its path cannot be resolved
    /// (longer than the system allows): the other names still tell it. Some virtual and network
    /// drives cannot resolve names at all: the given name is enough.
    fn resolve_with(
        path: &Path,
        canonicalize: impl Fn(&Path) -> io::Result<PathBuf>,
        there: impl Fn() -> bool,
    ) -> io::Result<VaultNames> {
        let name = |p: &Path| canonical_text(&p.to_string_lossy(), cfg!(windows));
        let given = Self::given(path);
        let resolved = match canonicalize(path) {
            Ok(p) => Some(name(&p)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !there() => return Err(e),
            Err(_) => None,
        };
        if resolved.as_ref().is_some_and(|r| given.has(r)) {
            return Ok(given);
        }
        // Where the file is a link, its place is its name by any other way into the folder, and
        // what RAK 1.9.4 and older knew it by before the link was put there.
        let place = |p: &Path| Some(canonicalize(p.parent()?).ok()?.join(p.file_name()?));
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let places = std::iter::successors(place(&absolute), |at| place(&at.parent()?.join(std::fs::read_link(at).ok()?)));
        let mut names = Vec::from_iter(resolved);
        for n in places.take(Self::MAX_LINKS).map(|p| name(&p)).chain(given.0) {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        Ok(VaultNames(names))
    }

    /// The given name alone, where the file need not be there.
    pub fn given(path: &Path) -> VaultNames {
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        VaultNames(vec![canonical_text(&absolute.to_string_lossy(), cfg!(windows))])
    }

    /// Each of them alone.
    pub fn each(&self) -> impl Iterator<Item = VaultNames> + '_ {
        self.0.iter().map(|n| VaultNames(vec![n.clone()]))
    }

    /// The resolved name (the file's place in its folder, if it cannot be resolved itself): where a
    /// vault without `vault_id` keeps its [`binding_scope`].
    pub fn resolved(&self) -> &str {
        &self.0[0]
    }

    /// Each name once, the resolved one first, the given one last.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// Whether `name` is one of them.
    pub fn has(&self, name: &str) -> bool {
        self.iter().any(|n| n == name)
    }

    /// The [`mark_key`] of each name.
    pub fn mark_keys(&self, vault_id: Option<Uuid>) -> Vec<String> {
        self.iter().map(|n| mark_key(vault_id, n)).collect()
    }
}

/// This PC's marks of a vault file under all its names ([`Settings::marks_of`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMarks {
    names: VaultNames,
    /// Name, `vault_id` (empty without one) and mark, in the order of the names.
    marks: Vec<(String, String, Floor)>,
}

impl FileMarks {
    /// The names that count for the file with the key `key` ([`rm_vault::key_fingerprint`]): all,
    /// but for the user's own link or drive letter that led to another vault before. That is told
    /// by what this PC saw of both: at the resolved name a file with this key, at the other name
    /// only vaults with another `vault_id` and another key. Then it is as if the file was opened by
    /// its own path, and the other name stays the other vault's. An older copy of a vault does not
    /// get there: this PC never saw it at its own path, or knows it by the same `vault_id`.
    pub fn names_for(&self, key: &[u8; 32]) -> VaultNames {
        let own: Vec<&str> = self.at(self.names.resolved()).filter(|(_, k)| *k == key).map(|(id, _)| id).collect();
        // Without a `vault_id` nobody can tell which vault it was.
        if own.is_empty() || own.contains(&"") {
            return self.names.clone();
        }
        let anothers =
            |name: &str| self.at(name).count() > 0 && self.at(name).all(|(id, k)| k != key && !id.is_empty() && !own.contains(&id));
        VaultNames(self.names.iter().filter(|n| !anothers(n)).map(String::from).collect())
    }

    /// `vault_id` (empty without one) and key of each mark under the name `name`.
    fn at<'a>(&'a self, name: &'a str) -> impl Iterator<Item = (&'a str, &'a [u8; 32])> {
        self.marks.iter().filter(move |(n, ..)| n == name).map(|(_, id, mark)| (id.as_str(), &mark.key))
    }

    /// The mark that applies to the file at `file`, under the names that count for it: the highest
    /// one that does as well ([`Floor::counts_for`]), else the highest.
    pub fn floor_for(&self, file: &Floor) -> Option<Floor> {
        let names = self.names_for(&file.key);
        let marks = self.marks.iter().filter(|(n, ..)| names.has(n));
        marks.map(|(_, _, mark)| *mark).max_by_key(|m| (m.counts_for(file), m.revision))
    }
}

/// [`canonical_path`] of the resolved path `s`, for Windows (`windows`) or another system.
pub fn canonical_text(s: &str, windows: bool) -> String {
    let s = match (s.strip_prefix(r"\\?\UNC\"), s.strip_prefix(r"\\?\")) {
        (Some(unc), _) => format!(r"\\{unc}"),
        (None, Some(local)) => local.to_string(),
        (None, None) => s.to_string(),
    };
    fold_path_case(&s, windows)
}

/// `s` as file names compare: Windows ignores case; elsewhere (macOS can be case-sensitive,
/// Linux is) `A` and `a` may be two files, so the case stays.
pub fn fold_path_case(s: &str, windows: bool) -> String {
    if windows {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

/// Key of a mark: `"{vault_id}|{canonical path}"`, `"|{canonical path}"` without a
/// `vault_id`. Copies, exports and recovery copies lie elsewhere: marks of their own.
pub fn mark_key(vault_id: Option<Uuid>, canonical: &str) -> String {
    match vault_id {
        Some(id) => format!("{id}|{canonical}"),
        None => format!("|{canonical}"),
    }
}

/// The canonical path part of a mark key.
pub(crate) fn path_of(key: &str) -> &str {
    key.split_once('|').map_or(key, |(_, p)| p)
}

/// Where this PC keeps the confirmed targets of a vault's sessions in `personal`: its
/// `vault_id`, or `"|{canonical path}"` for a vault without one (like [`mark_key`]).
pub fn binding_scope(vault_id: Option<Uuid>, canonical: &str) -> String {
    match vault_id {
        Some(id) => id.to_string(),
        None => mark_key(None, canonical),
    }
}

/// The [`binding_scope`] a baseline entry ([`mark_key`]) stands for.
fn scope_of_mark_key(key: &str) -> String {
    match key.split_once('|') {
        Some((id, _)) if !id.is_empty() => id.to_string(),
        _ => key.to_string(),
    }
}

/// Where a stored secret of a session comes from (M5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretSource {
    /// The session's own password or key.
    Own,
    /// A central entry (its id).
    Credential(Uuid),
    /// No stored secret.
    None,
}

/// Where the SSH session that a VNC session tunnels through logs in (M5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Jump {
    /// [`crate::hostkeys::normalize_host`].
    pub host: String,
    pub port: u16,
    /// The user name it logs in with: a central entry's own, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// A session's target as this PC confirmed it (M5): its stored secret goes nowhere else.
/// Nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    /// [`crate::hostkeys::normalize_host`].
    pub host: String,
    pub port: u16,
    /// Another protocol on the same host and port is another target (e.g. SSH to Telnet).
    /// `None` (a binding written before it was recorded) matches nothing: that session asks once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    /// The user name it logs in with: a central entry's own, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub secret: SecretSource,
    /// VNC: the SSH session it tunnels through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<Uuid>,
    /// VNC: where the session `tunnel` logs in: `localhost:5900` through another jump host is
    /// another target. `None` with a `tunnel` (a binding written before it was recorded)
    /// matches no existing tunnel session: that session asks once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump: Option<Jump>,
    /// Hyper-V: the VM on the host ([`crate::service::normalize_vm`]): another one is another
    /// target. `None` (a binding written before it was recorded) matches no VM: that session asks once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<String>,
    /// The SSH host key or RDP certificate (SHA-256) this PC last trusted at this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl Binding {
    /// The same target and source of the secret; the fingerprint does not count. A binding
    /// without a protocol (written before it was recorded) is the same as none.
    pub fn same_target(&self, other: &Binding) -> bool {
        self.protocol.is_some()
            && (&self.host, self.port, self.protocol, &self.username, &self.secret, self.tunnel, &self.jump, &self.vm)
                == (&other.host, other.port, other.protocol, &other.username, &other.secret, other.tunnel, &other.jump, &other.vm)
    }
}

/// Where [`Settings::key_pins`] keeps the key of `host` ([`crate::hostkeys::normalize_host`])
/// and `port`. The host comes last: it is the only part that could hold a `|`.
fn pin_key(kind: TrustKind, host: &str, port: u16) -> String {
    let kind = match kind {
        TrustKind::SshHostKey => "ssh",
        TrustKind::RdpCert => "rdp",
    };
    format!("{kind}|{port}|{host}")
}

/// Where [`Settings::key_pins`] keeps the certificate a CA of the system vouched for
/// ([`Settings::ca_cert`]); as [`pin_key`].
fn ca_key(host: &str, port: u16) -> String {
    format!("{CA_KEY}{port}|{host}")
}

const CA_KEY: &str = "rdp-ca|";

/// Where [`Settings::key_pins`] keeps that quick connects ask about the key of a server
/// ([`Settings::quick_connect_asks`]); as [`pin_key`].
fn quick_key(kind: TrustKind, host: &str, port: u16) -> String {
    format!("quick-{}", pin_key(kind, host, port))
}

/// In place of a fingerprint in [`Settings::key_pins`]: [`KeptKey::AskAgain`], with the fingerprints
/// it names after it, each behind a space.
const ASK_AGAIN: &str = "ask";

/// What this PC keeps for the key of a server ([`Settings::key_pins`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptKey<'a> {
    /// The fingerprint it last trusted there.
    Trusted(&'a str),
    /// The user deleted the known key and has trusted none there since: no fingerprint. Or this PC
    /// trusted the keys with these ones, and nobody can tell which came last, or whether before
    /// such a delete.
    AskAgain(Vec<&'a str>),
}

impl<'a> KeptKey<'a> {
    fn read(kept: &'a str) -> KeptKey<'a> {
        let mut words = kept.split(' ');
        match words.next() {
            Some(ASK_AGAIN) => KeptKey::AskAgain(words.collect()),
            _ => KeptKey::Trusted(kept),
        }
    }

    /// The keys this PC trusted there, as far as it knows them.
    pub fn fingerprints(self) -> Vec<&'a str> {
        match self {
            KeptKey::Trusted(fingerprint) => vec![fingerprint],
            KeptKey::AskAgain(fingerprints) => fingerprints,
        }
    }

    /// Two places keep `a` and `b` for the same server: what is kept where they come together.
    fn unsure(a: &'a str, b: &'a str) -> String {
        let mut words = vec![ASK_AGAIN];
        for fingerprint in [a, b].into_iter().flat_map(|kept| KeptKey::read(kept).fingerprints()) {
            if !words.contains(&fingerprint) {
                words.push(fingerprint);
            }
        }
        words.join(" ")
    }
}

/// This PC's answer about a session's own recording folder, which comes from the vault: it
/// holds for exactly this folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogFolder {
    pub dir: String,
    /// Recordings of the session go there; `false`: to the default folder of this PC.
    pub allowed: bool,
}

/// Where the user confirmed the "unencrypted" warning of a session (Telnet, VNC without a
/// tunnel). In a team vault a colleague can point the session elsewhere: it holds for nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckedTarget {
    /// [`crate::hostkeys::normalize_host`].
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
}

impl AckedTarget {
    /// Where `s` points now.
    pub fn of(s: &Session) -> Self {
        AckedTarget { host: crate::hostkeys::normalize_host(&s.host), port: s.port, protocol: s.protocol }
    }
}

/// Whether `port` may be opened as a serial port on this PC. Windows: the serial port
/// library hands a name that starts with `\` to `CreateFileW` as it is and puts `\\.\` before
/// any other, so `\\host\share\x`, `\\?\UNC\host\..` and also `UNC\host\share` (`\\.\UNC\..`)
/// are network paths: opening one connects to that host and logs in with the user's Windows
/// account (NTLM). A port is a device name (`COM3`, `\\.\COM10`) without `\` or `/`.
/// Elsewhere a port is a device file (`/dev/ttyUSB0`): any name, but RAK opens only one this PC
/// approved ([`Settings::approved_serial_ports`]).
pub fn serial_port_ok(port: &str) -> bool {
    serial_port_ok_on(port, cfg!(windows))
}

fn serial_port_ok_on(port: &str, windows: bool) -> bool {
    if !windows {
        return true;
    }
    let device = port.strip_prefix(r"\\.\").unwrap_or(port);
    !device.is_empty() && !device.contains(['\\', '/'])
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
    /// The "unencrypted" warning was confirmed, as RAK up to 1.9.4 kept it: without where to.
    /// Read once ([`Settings::insecure_acks_read`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insecure_ack: Option<bool>,
    /// Where the "unencrypted" warning was confirmed.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lenient_acked")]
    pub insecure_ack_for: Option<AckedTarget>,
    /// The serial port of this PC for a serial session (port names differ per PC, so never
    /// in the shared vault).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_port: Option<String>,
    /// The target this PC confirmed for the session's stored secret (M5).
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lenient_binding")]
    pub binding: Option<Binding>,
    /// Whether recordings may go to the folder the vault names for the session.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lenient_log_folder")]
    pub log_folder: Option<LogFolder>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: None,
            recent_vaults: Vec::new(),
            autolock_minutes: Some(15),
            copy_on_select: true,
            appearance: Appearance::System,
            pending_recovery: None,
            personal: HashMap::new(),
            marks: HashMap::new(),
            audit_marks: HashMap::new(),
            audit_acks: HashMap::new(),
            binding_baseline: HashSet::new(),
            insecure_acks_read: HashSet::new(),
            approved_serial_ports: HashSet::new(),
            key_pins: HashMap::new(),
            update_check_on_start: true,
            update_last_check_ms: None,
            sidebar_visible: true,
            favorites_collapsed: false,
            tree_collapsed: HashMap::new(),
            kerberos_kdc: None,
            biometric: HashMap::new(),
            unreadable: false,
            settings_reset: None,
        }
    }
}

/// Takes each field of a hand-edited file on its own: a field that does not fit keeps the
/// value it has in `Settings::default()`, and the others are unaffected.
fn lenient_settings(file: serde_json::Map<String, Value>) -> Settings {
    let Ok(Value::Object(mut base)) = serde_json::to_value(Settings::default()) else { return Settings::default() };
    let mut entries: Vec<(String, Value)> = file.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in entries {
        let mut probe = base.clone();
        probe.insert(k.clone(), v.clone());
        if serde_json::from_value::<Settings>(Value::Object(probe)).is_ok() {
            base.insert(k, v);
        } else {
            tracing::warn!(field = %k, "settings field ignored");
        }
    }
    serde_json::from_value(Value::Object(base)).unwrap_or_default()
}

/// How often a read of `settings.json` that failed for another reason than a missing file is
/// tried again, and how long apart: an antivirus or backup tool may hold the file briefly.
const READ_RETRIES: u32 = 3;
const READ_PAUSE: Duration = Duration::from_millis(100);

/// `read(path)`, tried again [`READ_RETRIES`] times `pause` apart while it fails for another
/// reason than `NotFound`.
fn read_retrying(path: &Path, pause: Duration, mut read: impl FnMut(&Path) -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
    let mut result = read(path);
    for _ in 0..READ_RETRIES {
        match &result {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                std::thread::sleep(pause);
                result = read(path);
            }
            _ => break,
        }
    }
    result
}

/// How many entries a field of the settings file holds that protect this PC: the entries
/// of an object (marks), the distinct items of an array (baseline). Any other value but
/// `null` counts as one: something was there.
fn raw_entries(file: &serde_json::Map<String, Value>, key: &str) -> usize {
    match file.get(key) {
        None | Some(Value::Null) => 0,
        Some(Value::Object(m)) => m.len(),
        Some(Value::Array(a)) => a.iter().map(Value::to_string).collect::<HashSet<_>>().len(),
        Some(_) => 1,
    }
}

/// Confirmed targets in the settings file's `personal`: sessions with a `binding` value.
fn raw_bindings(file: &serde_json::Map<String, Value>) -> usize {
    let Some(Value::Object(scopes)) = file.get("personal") else { return 0 };
    scopes
        .values()
        .filter_map(Value::as_object)
        .flat_map(|sessions| sessions.values())
        .filter(|s| s.get("binding").is_some_and(|b| !b.is_null()))
        .count()
}

/// Trusted keys in the settings file's `keyPins`, over all vaults.
fn raw_pins(file: &serde_json::Map<String, Value>) -> usize {
    match file.get("keyPins") {
        None | Some(Value::Null) => 0,
        Some(Value::Object(scopes)) => scopes.values().map(|pins| pins.as_object().map_or(1, |m| m.len())).sum(),
        Some(_) => 1,
    }
}

/// Whether reading `file` leniently dropped anything that protects this PC: a high-water
/// mark, an audit mark, a baseline entry, a confirmed target or a trusted key that did not
/// read (`s` holds what did).
fn protection_lost(file: &serde_json::Map<String, Value>, s: &Settings) -> bool {
    let marks = s.marks.values().filter(|m| m.floor().is_some()).count();
    let audit = s.audit_marks.values().filter(|m| m.chain_mark().is_some()).count();
    let bindings = s.personal.values().flat_map(HashMap::values).filter(|p| p.binding.is_some()).count();
    raw_entries(file, "marks") > marks
        || raw_entries(file, "auditMarks") > audit
        || raw_entries(file, "bindingBaseline") > s.binding_baseline.len()
        || raw_bindings(file) > bindings
        || raw_pins(file) > s.key_pins.values().map(HashMap::len).sum()
}

/// Keep `bytes`, the content of an unreadable `settings.json`, as a new
/// `settings.json.broken-<seconds>[-n]` in `dir`; a copy with the same content kept before
/// is used instead (a restart before anything was saved).
fn keep_broken_copy(dir: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    for e in fs::read_dir(dir)?.flatten() {
        if e.file_name().to_string_lossy().starts_with(BROKEN_PREFIX) && fs::read(e.path()).is_ok_and(|b| b == bytes) {
            return Ok(e.path());
        }
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut n = 0u32;
    loop {
        let name = if n == 0 { format!("{BROKEN_PREFIX}{secs}") } else { format!("{BROKEN_PREFIX}{secs}-{n}") };
        let path = dir.join(name);
        match fs::File::create_new(&path) {
            Ok(mut f) => {
                let written = io::Write::write_all(&mut f, bytes).and_then(|()| f.sync_all());
                drop(f);
                return match written {
                    Ok(()) => Ok(path),
                    Err(e) => {
                        let _ = fs::remove_file(&path);
                        Err(e)
                    }
                };
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Put `value` (if any) into `slot`, which keeps what it has unless `wins`. Returns whether
/// anything changed.
fn carry<T: PartialEq>(slot: &mut Option<T>, value: Option<T>, wins: bool) -> bool {
    if value.is_none() || *slot == value || (slot.is_some() && !wins) {
        return false;
    }
    *slot = value;
    true
}

impl Settings {
    /// Missing settings give the defaults. A hand-edited field with a wrong type falls back
    /// alone. A file that is no JSON object, or lost marks or confirmed targets that did not
    /// read, is kept as `settings.json.broken-<time>` first, and [`Settings::settings_reset`]
    /// tells the user; should that copy fail, the file is never replaced. A file that is
    /// there but cannot be read also gives the defaults, which then never replace it.
    pub fn load(dir: &Path) -> Settings {
        let path = dir.join(SETTINGS_FILE);
        let bytes = match read_retrying(&path, READ_PAUSE, |p| fs::read(p)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Settings::default(),
            Err(e) => {
                tracing::warn!(kind = %e.kind(), "settings.json could not be read; defaults are used and the file is kept as it is");
                let reset = SettingsReset { kind: ResetKind::Unreadable, copy: None };
                return Settings { unreadable: true, settings_reset: Some(reset), ..Settings::default() };
            }
        };
        let json = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let (mut settings, kind) = match serde_json::from_slice::<Value>(json) {
            Ok(Value::Object(file)) => {
                let settings = lenient_settings(file.clone());
                let lost = protection_lost(&file, &settings);
                (settings, lost.then_some(ResetKind::Entries))
            }
            _ => (Settings::default(), Some(ResetKind::Damaged)),
        };
        let Some(kind) = kind else { return settings };
        // Never log the content: it can hold paths and personal data. The copy is what was
        // read, not the path read again.
        let copy = match keep_broken_copy(dir, &bytes) {
            Ok(copy) => {
                tracing::warn!(?kind, "settings.json could not be fully read; a copy was kept as {}", copy.display());
                Some(copy)
            }
            Err(e) => {
                tracing::warn!(?kind, "settings.json could not be fully read and the copy failed ({e}); it is kept as it is");
                settings.unreadable = true;
                None
            }
        };
        settings.settings_reset = Some(SettingsReset { kind, copy });
        settings
    }

    /// Atomic: a crash or full disk mid-write never leaves a truncated `settings.json`.
    /// Refused (an error, logged) for settings loaded from a file that could not be read:
    /// replacing it would lose its marks and bindings.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        self.save_with(dir, |tmp, dest| fs::rename(tmp, dest))
    }

    fn save_with(&self, dir: &Path, rename: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
        if self.unreadable {
            tracing::warn!("settings.json not saved: it could not be read at the start and is kept as it is");
            return Err(io::Error::other("settings.json could not be read; not replaced"));
        }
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

    /// The marks of the vault file `names`. Looked up before the file is decrypted, so before its
    /// `vault_id` is known: those kept for each name under any `vault_id`.
    pub fn marks_of(&self, names: &VaultNames) -> FileMarks {
        let mut marks = Vec::new();
        for name in names.iter() {
            let mut at: Vec<_> = self.marks_at(name).map(|(id, mark)| (name.to_string(), id.to_string(), mark)).collect();
            at.sort_by(|a, b| a.1.cmp(&b.1));
            marks.append(&mut at);
        }
        FileMarks { names: names.clone(), marks }
    }

    /// The marks kept for the name `canonical` ([`canonical_path`]), with their `vault_id`.
    fn marks_at<'a>(&'a self, canonical: &'a str) -> impl Iterator<Item = (&'a str, Floor)> {
        let at = self.marks.iter().filter(move |(k, _)| path_of(k) == canonical);
        at.filter_map(|(k, m)| Some((k.split_once('|').map_or("", |(id, _)| id), m.floor()?)))
    }

    /// The highest mark kept for the name `canonical` under any `vault_id`.
    #[cfg(test)]
    pub(crate) fn mark_for_path(&self, canonical: &str) -> Option<Floor> {
        self.marks_at(canonical).map(|(_, mark)| mark).max_by_key(|m| m.revision)
    }

    /// Raise the mark `key` ([`mark_key`]) to `floor`. A mark only rises: a lower or equal
    /// revision changes nothing, unless the mark does not count for it ([`Floor::counts_for`]).
    /// Marks of the same file under another `vault_id` that are not above it any more go (the
    /// vault became a team vault, or took over a colleague's `vault_id`). Returns whether
    /// anything changed.
    pub fn raise_mark(&mut self, key: String, floor: Floor) -> bool {
        let mark = self.marks.get(&key).and_then(MarkDto::floor).filter(|m| m.counts_for(&floor));
        if mark.is_some_and(|m| floor.revision <= m.revision) {
            return false;
        }
        let path = path_of(&key).to_string();
        self.marks.retain(|k, m| *k == key || path_of(k) != path || m.revision > floor.revision);
        self.marks.insert(key, MarkDto::from(floor));
        true
    }

    /// A new vault was created at `canonical`: the marks of what lay there before go.
    pub fn forget_marks_of_path(&mut self, canonical: &str) {
        self.marks.retain(|k, _| path_of(k) != canonical);
        self.audit_marks.retain(|k, _| path_of(k) != canonical);
        self.audit_acks.remove(canonical);
    }

    /// The audit chain mark of the vault file at `canonical` ([`canonical_path`]), looked up
    /// by the path alone like [`Self::marks_of`]: whoever writes the file can give it
    /// another `vault_id`, which must not make this PC forget what it saw there. The highest
    /// one kept for that path under any `vault_id`; `None` without one or if none reads.
    pub fn audit_mark_for_path(&self, canonical: &str) -> Option<ChainMark> {
        self.audit_marks.iter().filter(|(k, _)| path_of(k) == canonical).filter_map(|(_, m)| m.chain_mark()).max_by_key(|m| m.seq)
    }

    /// Set the audit chain mark of the file at `key` ([`mark_key`]) to `mark`; the marks of
    /// the same path under another `vault_id` go (the caller checked the log against the
    /// mark [`Self::audit_mark_for_path`] found). Returns whether anything changed.
    pub fn set_audit_mark(&mut self, key: String, mark: ChainMark) -> bool {
        let dto = AuditMarkDto::from(mark);
        let path = path_of(&key).to_string();
        let before = self.audit_marks.len();
        self.audit_marks.retain(|k, _| *k == key || path_of(k) != path);
        let removed = self.audit_marks.len() != before;
        if self.audit_marks.get(&key) == Some(&dto) {
            return removed;
        }
        self.audit_marks.insert(key, dto);
        true
    }

    /// Remember that the user acknowledged the break `ack` in the log of the vault file at
    /// `canonical`. It replaces an earlier one of the same entry after the same history. Beyond
    /// [`MAX_AUDIT_ACKS`] the oldest go: their warning comes back.
    pub fn add_audit_ack(&mut self, canonical: &str, ack: AuditAckDto) {
        let acks = self.audit_acks.entry(canonical.to_string()).or_default();
        acks.retain(|a| (a.seq, &a.before_hash) != (ack.seq, &ack.before_hash));
        acks.push(ack);
        acks.drain(..acks.len().saturating_sub(MAX_AUDIT_ACKS));
    }

    /// The log of the vault file at `canonical` starts at `first_seq` now: acknowledged breaks
    /// before it were pruned. Returns whether anything changed.
    pub fn drop_pruned_audit_acks(&mut self, canonical: &str, first_seq: u64) -> bool {
        let Some(acks) = self.audit_acks.get_mut(canonical) else { return false };
        let before = acks.len();
        acks.retain(|a| a.seq >= first_seq);
        let changed = acks.len() != before;
        if acks.is_empty() {
            self.audit_acks.remove(canonical);
        }
        changed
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
            t.insecure_ack_for = p.insecure_ack_for.or(t.insecure_ack_for.take());
            t.serial_port = p.serial_port.or(t.serial_port.take());
            t.binding = p.binding.or(t.binding.take());
            t.log_folder = p.log_folder.or(t.log_folder.take());
        }
        true
    }

    /// Everything kept in `personal` under `from` is kept under `to` as well, in place of what was
    /// there. Returns whether anything changed.
    pub fn copy_personal(&mut self, from: &str, to: &str) -> bool {
        let Some(p) = self.personal.get(from).filter(|p| self.personal.get(to) != Some(*p)).cloned() else { return false };
        self.personal.insert(to.to_string(), p);
        true
    }

    /// The serial port this PC uses for `session` under `scope` ([`binding_scope`]). A name
    /// that is no serial port of this PC ([`serial_port_ok`]) is as good as none: the file
    /// may have been written past `set_serial_port`.
    pub fn serial_port(&self, scope: &str, session: Uuid) -> Option<&str> {
        self.personal.get(scope)?.get(&session.to_string())?.serial_port.as_deref().filter(|p| serial_port_ok(p))
    }

    /// Remember (or, empty, forget) the serial port of `session` under `scope`.
    pub fn set_serial_port(&mut self, scope: &str, session: Uuid, port: &str) {
        let port = port.trim();
        let slot = &mut self.personal.entry(scope.to_string()).or_default().entry(session.to_string()).or_default().serial_port;
        *slot = (!port.is_empty()).then(|| port.to_string());
    }

    /// The target this PC confirmed for `session` under `scope` ([`binding_scope`]).
    pub fn binding(&self, scope: &str, session: Uuid) -> Option<&Binding> {
        self.personal.get(scope)?.get(&session.to_string())?.binding.as_ref()
    }

    /// Does this PC hold any confirmed target under `scope` ([`binding_scope`])?
    pub fn has_bindings(&self, scope: &str) -> bool {
        self.personal.get(scope).is_some_and(|m| m.values().any(|p| p.binding.is_some()))
    }

    /// Confirm `b` for `session` under `scope`. Returns whether anything changed.
    pub fn set_binding(&mut self, scope: &str, session: Uuid, b: Binding) -> bool {
        let slot = &mut self.personal.entry(scope.to_string()).or_default().entry(session.to_string()).or_default().binding;
        if slot.as_ref() == Some(&b) {
            return false;
        }
        *slot = Some(b);
        true
    }

    /// Where the "unencrypted" warning of `session` under `scope` was confirmed.
    pub fn insecure_ack(&self, scope: &str, session: Uuid) -> Option<&AckedTarget> {
        self.personal.get(scope)?.get(&session.to_string())?.insecure_ack_for.as_ref()
    }

    /// Remember (or, `None`, forget) where it was confirmed. Returns whether anything changed.
    pub fn set_insecure_ack(&mut self, scope: &str, session: Uuid, acked: Option<AckedTarget>) -> bool {
        if self.insecure_ack(scope, session) == acked.as_ref() {
            return false;
        }
        self.personal.entry(scope.to_string()).or_default().entry(session.to_string()).or_default().insecure_ack_for = acked;
        true
    }

    /// Did this PC take over the older confirmations of the vault `vault_id` at `canonical`
    /// before? Either of the two tells: whoever writes the file can give it another `vault_id`
    /// or none, and a team vault can be moved.
    pub fn insecure_acks_known(&self, vault_id: Option<Uuid>, canonical: &str) -> bool {
        let id = vault_id.map(|i| i.to_string());
        let its = |k: &String| id.is_some() && k.split_once('|').map(|(i, _)| i) == id.as_deref();
        self.insecure_acks_read.iter().any(|k| path_of(k) == canonical || its(k))
    }

    /// Whether recordings of `session` under `scope` may go to `dir`; `None`: not asked yet
    /// (an answer about another folder is none).
    pub fn log_folder_allowed(&self, scope: &str, session: Uuid, dir: &str) -> Option<bool> {
        let answer = self.personal.get(scope)?.get(&session.to_string())?.log_folder.as_ref()?;
        (answer.dir == dir).then_some(answer.allowed)
    }

    /// Remember (or, `None`, forget) the answer about the recording folder of `session` under
    /// `scope`. Returns whether anything changed.
    pub fn set_log_folder(&mut self, scope: &str, session: Uuid, answer: Option<LogFolder>) -> bool {
        let slot = &mut self.personal.entry(scope.to_string()).or_default().entry(session.to_string()).or_default().log_folder;
        let changed = *slot != answer;
        *slot = answer;
        changed
    }

    /// The key this PC last trusted at `host` ([`crate::hostkeys::normalize_host`]) and `port`
    /// for a session under `scope` ([`binding_scope`]).
    pub fn key_pin(&self, scope: &str, kind: TrustKind, host: &str, port: u16) -> Option<&str> {
        match self.kept_key(scope, kind, host, port)? {
            KeptKey::Trusted(fingerprint) => Some(fingerprint),
            KeptKey::AskAgain(_) => None,
        }
    }

    /// The same, also telling that the user deleted the known key there.
    pub fn kept_key(&self, scope: &str, kind: TrustKind, host: &str, port: u16) -> Option<KeptKey<'_>> {
        self.key_pins.get(scope)?.get(&pin_key(kind, host, port)).map(|kept| KeptKey::read(kept))
    }

    /// The user deleted the known key of that server, and this PC trusts no other one there: it is
    /// to ask about every key until the user trusts one ([`Self::set_key_pin`]). Returns whether
    /// anything changed.
    pub fn ask_key_again(&mut self, scope: &str, kind: TrustKind, host: &str, port: u16) -> bool {
        self.set_key_pin(scope, kind, host, port, ASK_AGAIN)
    }

    /// Remember `fingerprint` as that key. Returns whether anything changed.
    pub fn set_key_pin(&mut self, scope: &str, kind: TrustKind, host: &str, port: u16, fingerprint: &str) -> bool {
        let old = self.key_pins.entry(scope.to_string()).or_default().insert(pin_key(kind, host, port), fingerprint.to_string());
        old.as_deref() != Some(fingerprint)
    }

    /// Did the user delete a known key of that server while this PC trusts another one there, and
    /// trust none since? That key stays ([`Self::key_pin`]), but a quick connect does not go by it.
    pub fn quick_connect_asks(&self, scope: &str, kind: TrustKind, host: &str, port: u16) -> bool {
        self.key_pins.get(scope).is_some_and(|p| p.contains_key(&quick_key(kind, host, port)))
    }

    /// Remember that (`asks`), or that the user trusted a key since. Returns whether anything changed.
    pub fn set_quick_connect_asks(&mut self, scope: &str, kind: TrustKind, host: &str, port: u16, asks: bool) -> bool {
        let key = quick_key(kind, host, port);
        match asks {
            true => self.key_pins.entry(scope.to_string()).or_default().insert(key, ASK_AGAIN.to_string()).is_none(),
            false => self.key_pins.get_mut(scope).is_some_and(|p| p.remove(&key).is_some()),
        }
    }

    /// The certificate at `host` and `port` that a CA of the system last vouched for on this PC,
    /// for a session under `scope`. The user did not trust it: it is not to be accepted once the
    /// CA check fails (expired, or the CA is gone).
    pub fn ca_cert(&self, scope: &str, host: &str, port: u16) -> Option<&str> {
        self.key_pins.get(scope)?.get(&ca_key(host, port)).map(String::as_str)
    }

    /// Remember `fingerprint` as that certificate. Returns whether anything changed.
    pub fn set_ca_cert(&mut self, scope: &str, host: &str, port: u16, fingerprint: &str) -> bool {
        let old = self.key_pins.entry(scope.to_string()).or_default().insert(ca_key(host, port), fingerprint.to_string());
        old.as_deref() != Some(fingerprint)
    }

    /// Forget the trusted key if it is `fingerprint` ([`Self::ask_key_again`]), also as the one kept
    /// with a confirmed target under `scope` (which stays confirmed). Returns whether anything changed.
    pub fn drop_key_pin(&mut self, scope: &str, kind: TrustKind, host: &str, port: u16, fingerprint: &str) -> bool {
        let mut changed = self.key_pin(scope, kind, host, port) == Some(fingerprint) && self.ask_key_again(scope, kind, host, port);
        let sessions = self.personal.get_mut(scope).into_iter().flat_map(|m| m.values_mut());
        for b in sessions.filter_map(|p| p.binding.as_mut()).filter(|b| b.host == host && b.port == port) {
            let same_kind = b.protocol.is_none_or(|p| crate::hostkeys::trust_kind(p) == Some(kind));
            if same_kind && b.fingerprint.as_deref() == Some(fingerprint) {
                b.fingerprint = None;
                changed = true;
            }
        }
        changed
    }

    /// What this PC confirmed under `from` belongs to `to` now (the open vault changed its
    /// `vault_id`): the confirmed targets and "unencrypted" warnings, the answers about recording
    /// folders and the trusted keys. With `take`, they leave `from` (but the keys, which confirm
    /// nothing) and win over those under `to`; without, they are copied where `to` has none.
    /// Returns whether anything changed.
    pub fn carry_bindings(&mut self, from: &str, to: &str, take: bool) -> bool {
        if from == to {
            return false;
        }
        let mut changed = self.carry_key_pins(from, to, take);
        let Some(source) = self.personal.get_mut(from) else { return changed };
        let mut carried = Vec::new();
        for (session, p) in source.iter_mut() {
            let (b, a, l) = match take {
                true => (p.binding.take(), p.insecure_ack_for.take(), p.log_folder.take()),
                false => (p.binding.clone(), p.insecure_ack_for.clone(), p.log_folder.clone()),
            };
            if b.is_some() || a.is_some() || l.is_some() {
                carried.push((session.clone(), b, a, l));
            }
        }
        if take {
            source.retain(|_, p| *p != PersonalSession::default());
            if source.is_empty() {
                self.personal.remove(from);
            }
        }
        changed |= take && !carried.is_empty();
        let target = self.personal.entry(to.to_string()).or_default();
        for (session, b, a, l) in carried {
            let t = target.entry(session).or_default();
            changed |= carry(&mut t.binding, b, take);
            changed |= carry(&mut t.insecure_ack_for, a, take);
            changed |= carry(&mut t.log_folder, l, take);
        }
        if target.is_empty() {
            self.personal.remove(to);
        }
        changed
    }

    /// [`Self::carry_bindings`] for the trusted keys alone: copied, and with `wins` over those
    /// under `to`. That RAK asks ([`KeptKey::AskAgain`]) counts wherever it stands.
    pub fn carry_key_pins(&mut self, from: &str, to: &str, wins: bool) -> bool {
        if from == to {
            return false;
        }
        let Some(pins) = self.key_pins.get(from).filter(|p| !p.is_empty()).cloned() else { return false };
        let mut changed = false;
        let target = self.key_pins.entry(to.to_string()).or_default();
        let asks = |kept: &str| matches!(KeptKey::read(kept), KeptKey::AskAgain(_));
        for (key, kept) in pins {
            let new = match target.get(&key) {
                Some(there) if asks(&kept) || asks(there) => KeptKey::unsure(&kept, there),
                Some(_) if !wins => continue,
                _ => kept,
            };
            changed |= target.get(&key) != Some(&new);
            target.insert(key, new);
        }
        changed
    }

    /// The open vault was known under `from` and is now under `to`, before
    /// [`Self::carry_key_pins`]: where the two know different keys of a server, nobody can tell which
    /// this PC trusted last, so none is trusted without a question, and any other is no key it knows
    /// ([`KeptKey::AskAgain`]).
    pub fn ask_where_keys_differ(&mut self, from: &str, to: &str) {
        let Some(known) = self.key_pins.get(from).cloned() else { return };
        for (key, there) in self.key_pins.get_mut(to).into_iter().flatten() {
            // What a CA vouched for is no key the user trusted.
            if let Some(kept) = known.get(key).filter(|kept| !key.starts_with(CA_KEY) && *kept != there) {
                *there = KeptKey::unsure(kept, there);
            }
        }
    }

    /// Did this PC take over the sessions of this vault before (M5)? A team vault counts by
    /// its `vault_id` (at any path), a vault without one by its path.
    pub fn has_binding_baseline(&self, vault_id: Option<Uuid>, canonical: &str) -> bool {
        match vault_id {
            Some(id) => {
                let id = id.to_string();
                self.binding_baseline.iter().any(|k| k.split_once('|').is_some_and(|(i, _)| i == id))
            }
            None => self.binding_baseline.contains(&mark_key(None, canonical)),
        }
    }

    /// The [`binding_scope`]s of the vaults this PC took over at `canonical` (sorted).
    pub fn baseline_scopes_at(&self, canonical: &str) -> Vec<String> {
        let mut v: Vec<String> =
            self.binding_baseline.iter().filter(|k| path_of(k) == canonical).map(|k| scope_of_mark_key(k)).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Every scope [`Self::key_pins`] may hold keys of the vault `vault_id` at `canonical` under:
    /// the paths this PC opened it at, and the ids the files there had.
    pub fn pin_scopes_of(&self, vault_id: Option<Uuid>, canonical: &str) -> HashSet<String> {
        let id = vault_id.map(|i| i.to_string());
        let its = |k: &&String| id.is_some() && k.split_once('|').map(|(i, _)| i) == id.as_deref();
        let paths: HashSet<&str> = self.binding_baseline.iter().filter(its).map(|k| path_of(k)).chain([canonical]).collect();
        let ids = self.binding_baseline.iter().filter(|k| paths.contains(path_of(k))).map(|k| scope_of_mark_key(k));
        ids.chain(paths.iter().map(|p| binding_scope(None, p))).collect()
    }

    /// A new vault was created at `canonical`: a vault without `vault_id` taken over there
    /// before is past. Team vaults stay known by their `vault_id`.
    pub fn forget_legacy_baseline(&mut self, canonical: &str) {
        self.binding_baseline.remove(&mark_key(None, canonical));
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_serial_port_on_windows_is_a_device_name_never_a_network_path() {
        for ok in ["COM3", "COM10", r"\\.\COM10", r"\\.\CNCA0", "/dev/x"] {
            assert!(serial_port_ok_on(ok, false), "{ok}");
        }
        for ok in ["COM3", "COM10", r"\\.\COM10", r"\\.\CNCA0"] {
            assert!(serial_port_ok_on(ok, true), "{ok}");
        }
        for bad in [
            r"\\attacker.example\share\x",
            r"\\attacker.example\share",
            r"\attacker",
            "//attacker.example/share/x",
            "/dev/x",
            r"\\?\UNC\attacker.example\share",
            r"\\.\UNC\attacker.example\share",
            r"\\.\GLOBALROOT\Device\Mup\attacker.example\share",
            r"UNC\attacker.example\share",
            "UNC/attacker.example/share",
            r"\\.\",
            r"\\.",
        ] {
            assert!(!serial_port_ok_on(bad, true), "{bad}");
        }
    }

    #[test]
    fn approved_serial_ports_are_empty_in_an_older_file_and_read_leniently() {
        let s: Settings = serde_json::from_str(r#"{"copyOnSelect":true}"#).unwrap();
        assert!(s.approved_serial_ports.is_empty());
        let s: Settings = serde_json::from_str(r#"{"approvedSerialPorts":["/dev/rfcomm0",7]}"#).unwrap();
        assert_eq!(s.approved_serial_ports, ["/dev/rfcomm0".to_string()].into());
        let s: Settings = serde_json::from_str(r#"{"approvedSerialPorts":true}"#).unwrap();
        assert!(s.approved_serial_ports.is_empty(), "RAK asks again");
    }

    #[test]
    fn appearance_reads_leniently() {
        let s: Settings = serde_json::from_str(r#"{"appearance":"dark","copyOnSelect":true}"#).unwrap();
        assert_eq!(s.appearance, Appearance::Dark);
        let s: Settings = serde_json::from_str(r#"{"copyOnSelect":true}"#).unwrap();
        assert_eq!(s.appearance, Appearance::System);
        for bad in [r#""purple""#, "7", "null", r#"{"x":1}"#] {
            let s: Settings = serde_json::from_str(&format!(r#"{{"appearance":{bad},"copyOnSelect":true}}"#)).unwrap();
            assert_eq!(s.appearance, Appearance::System, "{bad}");
            assert!(s.copy_on_select, "a bad appearance must not reset the other settings ({bad})");
        }
    }

    #[test]
    fn appearance_round_trips() {
        let s = Settings { appearance: Appearance::Light, ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.appearance, Appearance::Light);
        assert!(serde_json::to_string(&s).unwrap().contains(r#""appearance":"light""#));
    }

    #[test]
    fn window_theme_follows_appearance() {
        assert_eq!(window_theme(Appearance::System), None);
        assert_eq!(window_theme(Appearance::Light), Some(tauri::Theme::Light));
        assert_eq!(window_theme(Appearance::Dark), Some(tauri::Theme::Dark));
    }
    use super::*;

    #[test]
    fn every_field_falls_back_alone_on_a_wrong_type() {
        let wrong = serde_json::json!([[["x"]]]);
        let keys: Vec<String> = serde_json::to_value(Settings::default()).unwrap().as_object().unwrap().keys().cloned().collect();
        for key in keys {
            let dir = tempfile::tempdir().unwrap();
            let mut s = Settings { language: Some("de".into()), ..Settings::default() };
            s.marks.insert("k".into(), MarkDto { revision: 3, key: "ab".into() });
            let mut v = serde_json::to_value(&s).unwrap();
            v[&key] = wrong.clone();
            fs::write(dir.path().join(SETTINGS_FILE), serde_json::to_vec(&v).unwrap()).unwrap();
            let loaded = Settings::load(dir.path());
            if key != "marks" {
                assert!(loaded.marks.contains_key("k"), "{key} cost the marks");
            }
            if key != "language" {
                assert_eq!(loaded.language.as_deref(), Some("de"), "{key} cost the language");
            }
        }
    }

    #[test]
    fn settings_with_utf8_bom_load_normally() {
        // Notepad writes UTF-8 with a BOM.
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(br#"{"language":"fr"}"#);
        fs::write(dir.path().join(SETTINGS_FILE), bytes).unwrap();
        let s = Settings::load(dir.path());
        assert_eq!(s.language.as_deref(), Some("fr"));
        assert_eq!(s.settings_reset, None);
        assert!(broken_copies(dir.path()).is_empty());
    }

    /// The `settings.json.broken-*` copies in `dir`.
    fn broken_copies(dir: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(BROKEN_PREFIX))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn unparseable_settings_are_kept_as_broken_copy_and_reported() {
        for raw in [&b"{not json"[..], &b"[1,2]"[..]] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(SETTINGS_FILE), raw).unwrap();
            let s = Settings::load(dir.path());
            assert_eq!(s.language, Settings::default().language);
            let copies = broken_copies(dir.path());
            assert_eq!(copies.len(), 1);
            assert_eq!(fs::read(&copies[0]).unwrap(), raw);
            assert_eq!(s.settings_reset, Some(SettingsReset { kind: ResetKind::Damaged, copy: Some(copies[0].clone()) }));
            // Saved over now (with the notice, until it is acknowledged): the copy stays.
            s.save(dir.path()).unwrap();
            assert_eq!(fs::read(&copies[0]).unwrap(), raw);
            assert_eq!(Settings::load(dir.path()).settings_reset, s.settings_reset, "the notice outlives a restart");
        }
    }

    #[test]
    fn the_same_damage_after_a_restart_is_not_copied_twice() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SETTINGS_FILE), b"{kaputt").unwrap();
        let first = Settings::load(dir.path());
        let second = Settings::load(dir.path());
        assert_eq!(broken_copies(dir.path()).len(), 1);
        assert_eq!(first.settings_reset, second.settings_reset);
    }

    #[test]
    fn the_broken_copy_is_written_from_the_bytes_that_failed_to_parse() {
        // Not copied by path: that reads the file again, and carries its read-only flag along,
        // which then blocks the next broken copy.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        let read_only = |on: bool| {
            let mut p = fs::metadata(&path).unwrap().permissions();
            p.set_readonly(on);
            fs::set_permissions(&path, p).unwrap();
        };
        for raw in [&b"{first"[..], &b"{second"[..]] {
            if path.exists() {
                read_only(false);
            }
            fs::write(&path, raw).unwrap();
            read_only(true);
            let copy = Settings::load(dir.path()).settings_reset.and_then(|r| r.copy).unwrap();
            assert_eq!(fs::read(copy).unwrap(), raw);
        }
        read_only(false);
        assert_eq!(broken_copies(dir.path()).len(), 2, "one per damage");
    }

    #[test]
    fn missing_settings_make_no_broken_copy() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Settings::load(dir.path()).settings_reset, None);
        assert!(broken_copies(dir.path()).is_empty());
    }

    #[test]
    fn a_settings_file_that_could_not_be_read_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        // A folder in its place cannot be read as a file, on Windows and macOS alike.
        fs::create_dir(&path).unwrap();
        let mut s = Settings::load(dir.path());
        assert_eq!(s.settings_reset, Some(SettingsReset { kind: ResetKind::Unreadable, copy: None }), "reported");
        let defaults = Settings { settings_reset: s.settings_reset.clone(), ..Settings::default() };
        assert_eq!(serde_json::to_value(&s).unwrap(), serde_json::to_value(defaults).unwrap(), "defaults");
        assert!(broken_copies(dir.path()).is_empty());
        s.language = Some("de".into());
        assert!(s.save(dir.path()).is_err());
        assert!(path.is_dir(), "left as it was");
        // Whatever held the file lets go (an antivirus, a backup tool): it is still not replaced.
        fs::remove_dir(&path).unwrap();
        fs::write(&path, br#"{"language":"fr"}"#).unwrap();
        assert!(s.save(dir.path()).is_err());
        assert_eq!(fs::read(&path).unwrap(), br#"{"language":"fr"}"#);
    }

    #[test]
    fn a_read_that_fails_is_tried_again_three_times() {
        let path = Path::new(SETTINGS_FILE);
        let calls = std::cell::Cell::new(0);
        let failing = |kind: io::ErrorKind, until: u32| {
            calls.set(0);
            let calls = &calls;
            move |_: &Path| {
                calls.set(calls.get() + 1);
                if calls.get() <= until {
                    Err(io::Error::from(kind))
                } else {
                    Ok(b"{}".to_vec())
                }
            }
        };
        // Held twice (an antivirus scanning it), then readable.
        assert_eq!(read_retrying(path, Duration::ZERO, failing(io::ErrorKind::PermissionDenied, 2)).unwrap(), b"{}");
        assert_eq!(calls.get(), 3);
        // Never readable: the first read and three more.
        assert!(read_retrying(path, Duration::ZERO, failing(io::ErrorKind::PermissionDenied, u32::MAX)).is_err());
        assert_eq!(calls.get(), 4);
        // Not there: not tried again.
        assert!(read_retrying(path, Duration::ZERO, failing(io::ErrorKind::NotFound, u32::MAX)).is_err());
        assert_eq!(calls.get(), 1);
    }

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
    fn linux_settings_follow_xdg_and_ignore_appdata() {
        let x = Path::new("/x");
        let base = |appdata: Option<&str>, xdg: Option<&str>, home: Option<&str>| {
            config_base(Os::Linux, appdata.map(PathBuf::from), xdg.map(PathBuf::from), home.map(PathBuf::from), x)
        };
        assert_eq!(base(None, None, Some("/home/a")), PathBuf::from("/home/a/.config"));
        assert_eq!(base(None, Some("/cfg"), Some("/home/a")), PathBuf::from("/cfg"));
        assert_eq!(base(Some("/wine/appdata"), None, Some("/home/a")), PathBuf::from("/home/a/.config"));
        assert_eq!(base(None, Some("relative"), Some("/home/a")), PathBuf::from("/home/a/.config"), "a relative XDG path is ignored");
        assert_eq!(base(None, None, None), PathBuf::from("/x"));
    }

    #[test]
    fn portable_flag_is_ignored_on_linux() {
        let exe = tempfile::tempdir().unwrap();
        let appdata = tempfile::tempdir().unwrap();
        fs::write(exe.path().join("portable.flag"), b"").unwrap();
        let p = AppPaths::detect(Os::Linux, exe.path(), appdata.path());
        assert!(!p.portable);
        assert_eq!(p.data_dir, appdata.path().join("RAK"));
        assert_eq!(p.webview_dir, appdata.path().join("RAK").join("webview"));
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
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["productName"], "Remote Army Knife");
        assert_eq!(conf["mainBinaryName"], "RAK");
        assert_eq!(conf["version"], env!("CARGO_PKG_VERSION"), "tauri.conf.json and Cargo.toml carry the same version");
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
    fn settings_default_sidebar_visible_true() {
        let d = Settings::default();
        assert!(d.sidebar_visible);
        assert!(!d.favorites_collapsed);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("settings.json"), br#"{"language":"de"}"#).unwrap();
        let s = Settings::load(dir.path());
        assert_eq!(s.language.as_deref(), Some("de"));
        assert!(s.sidebar_visible, "a file without the field loads with the default");
        assert!(!s.favorites_collapsed);
        let off = Settings { sidebar_visible: false, favorites_collapsed: true, ..Settings::default() };
        let v = serde_json::to_value(&off).unwrap();
        assert_eq!(v["sidebarVisible"], false);
        assert_eq!(v["favoritesCollapsed"], true);
        off.save(dir.path()).unwrap();
        assert_eq!(Settings::load(dir.path()), off);
    }

    #[test]
    fn settings_default_check_on_start_is_true() {
        assert!(Settings::default().update_check_on_start);
        assert_eq!(Settings::default().update_last_check_ms, None);
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("settings.json"), br#"{"language":"de","autolockMinutes":5}"#).unwrap();
        let s = Settings::load(dir.path());
        assert_eq!(s.language.as_deref(), Some("de"), "the old file was read");
        assert!(s.update_check_on_start);
        assert_eq!(s.update_last_check_ms, None);
        let off = Settings { update_check_on_start: false, update_last_check_ms: Some(1_800_000_000_000), ..Settings::default() };
        let v = serde_json::to_value(&off).unwrap();
        assert_eq!(v["updateCheckOnStart"], false);
        assert_eq!(v["updateLastCheckMs"], 1_800_000_000_000_i64);
        off.save(dir.path()).unwrap();
        assert_eq!(Settings::load(dir.path()), off);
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
        let s = Settings::load(dir.path());
        assert_eq!(s.settings_reset.as_ref().map(|r| r.kind), Some(ResetKind::Damaged));
        assert_eq!(s, Settings { settings_reset: s.settings_reset.clone(), ..Settings::default() });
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
        assert_eq!(
            keys,
            [
                "appearance",
                "approvedSerialPorts",
                "auditAcks",
                "auditMarks",
                "autolockMinutes",
                "bindingBaseline",
                "biometric",
                "copyOnSelect",
                "favoritesCollapsed",
                "insecureAcksRead",
                "kerberosKdc",
                "keyPins",
                "language",
                "marks",
                "pendingRecovery",
                "personal",
                "recentVaults",
                "settingsReset",
                "sidebarVisible",
                "treeCollapsed",
                "updateCheckOnStart",
                "updateLastCheckMs"
            ]
        );
    }

    fn binding(host: &str) -> Binding {
        Binding {
            host: host.into(),
            port: 22,
            protocol: Some(Protocol::Ssh),
            username: Some("admin".into()),
            secret: SecretSource::Credential(Uuid::from_u128(7)),
            tunnel: None,
            jump: None,
            vm: None,
            fingerprint: Some("SHA256:a".into()),
        }
    }

    #[test]
    fn bindings_are_kept_per_scope_and_carried_along() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, session) = (Uuid::new_v4(), Uuid::new_v4());
        let mut s = Settings::default();
        let path = binding_scope(None, r"\\server\team\a.rmvault");
        assert_eq!(path, r"|\\server\team\a.rmvault");
        assert!(s.set_binding(&path, session, binding("web01")));
        assert!(!s.set_binding(&path, session, binding("web01")), "unchanged");
        s.personal_session_mut(vault, session).favorite = Some(true);
        // copied where the target has none
        assert!(s.carry_bindings(&path, &vault.to_string(), false));
        assert_eq!(s.binding(&path, session), Some(&binding("web01")), "still there");
        assert_eq!(s.binding(&vault.to_string(), session), Some(&binding("web01")));
        // taken: wins and leaves the source
        assert!(s.set_binding(&path, session, binding("web02")));
        assert!(s.carry_bindings(&path, &vault.to_string(), true));
        assert_eq!(s.binding(&vault.to_string(), session), Some(&binding("web02")));
        assert!(!s.personal.contains_key(&path), "nothing left under the path");
        assert_eq!(s.personal_session(vault, session).and_then(|p| p.favorite), Some(true), "other values stay");
        s.save(dir.path()).unwrap();
        let json = fs::read_to_string(dir.path().join("settings.json")).unwrap();
        assert!(json.contains("\"credential\": \"00000000-0000-0000-0000-000000000007\""), "{json}");
        assert_eq!(Settings::load(dir.path()).binding(&vault.to_string(), session), Some(&binding("web02")));
        let mut fp_only = binding("web02");
        fp_only.fingerprint = None;
        assert!(fp_only.same_target(&binding("web02")) && !binding("web01").same_target(&binding("web02")));
        let telnet = Binding { protocol: Some(Protocol::Telnet), ..binding("web02") };
        assert!(!telnet.same_target(&binding("web02")), "another protocol is another target");
    }

    #[test]
    fn a_broken_binding_entry_does_not_reset_the_settings() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, good, broken, old, gone) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let key = "ab".repeat(32);
        let json = serde_json::json!({
            "language": "de",
            "marks": {
                r"|c:\team.rmvault": { "revision": 7, "key": key },
                r"|c:\kaputt.rmvault": { "revision": "sieben", "key": key },
            },
            "bindingBaseline": [format!("{vault}|c:\\team.rmvault"), 42],
            "personal": {
                vault.to_string(): {
                    good.to_string(): { "favorite": true, "binding": { "host": "web01", "port": 22, "protocol": "ssh", "secret": "own" } },
                    // a binding that does not read: dropped, the favorite stays
                    broken.to_string(): { "favorite": true, "binding": { "host": "web02", "port": "zweiundzwanzig", "secret": "own" } },
                    // as 7dc5c40 wrote it, without a protocol
                    old.to_string(): { "binding": { "host": "web03", "port": 22, "secret": "own" } },
                    gone.to_string(): "kein Objekt",
                },
                "kaputt": 5,
            },
        });
        fs::write(dir.path().join("settings.json"), serde_json::to_vec(&json).unwrap()).unwrap();

        let s = Settings::load(dir.path());
        assert_eq!(s.language.as_deref(), Some("de"), "not reset to defaults");
        assert_eq!(s.mark_for_path(r"c:\team.rmvault").map(|f| f.revision), Some(7));
        assert_eq!(s.marks.len(), 1, "only the broken mark is gone");
        assert!(s.has_binding_baseline(Some(vault), r"c:\team.rmvault"));
        let scope = vault.to_string();
        assert_eq!(s.binding(&scope, good).map(|b| b.host.as_str()), Some("web01"));
        assert_eq!(s.binding(&scope, broken), None);
        assert_eq!(s.personal_session(vault, broken).and_then(|p| p.favorite), Some(true));
        assert!(s.personal_session(vault, gone).is_none());
        assert!(!s.personal.contains_key("kaputt"));
        // Without a protocol it reads, and matches nothing: that session asks once.
        let old = s.binding(&scope, old).unwrap();
        assert_eq!(old.protocol, None);
        let now = Binding { protocol: Some(Protocol::Ssh), ..old.clone() };
        assert!(!old.same_target(&now) && !now.same_target(old) && !old.same_target(old));
    }

    #[test]
    fn trusted_keys_and_folder_answers_are_kept_per_scope_and_carried_along() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, session) = (Uuid::new_v4(), Uuid::new_v4());
        let (path, id) = (binding_scope(None, r"|c:\team.rmvault"), vault.to_string());
        let (ssh, rdp) = (TrustKind::SshHostKey, TrustKind::RdpCert);
        let mut s = Settings::default();
        assert!(s.set_key_pin(&path, ssh, "web01", 22, "SHA256:a"));
        assert!(!s.set_key_pin(&path, ssh, "web01", 22, "SHA256:a"), "unchanged");
        assert_eq!(s.key_pin(&path, ssh, "web01", 22), Some("SHA256:a"));
        for (scope, kind, host, port) in
            [(&id, ssh, "web01", 22), (&path, rdp, "web01", 22), (&path, ssh, "web02", 22), (&path, ssh, "web01", 2222)]
        {
            assert_eq!(s.key_pin(scope, kind, host, port), None, "{scope} {kind:?} {host}:{port}");
        }
        let answer = |dir: &str, allowed| Some(LogFolder { dir: dir.into(), allowed });
        assert!(s.set_log_folder(&path, session, answer("/a", true)));
        assert!(!s.set_log_folder(&path, session, answer("/a", true)), "unchanged");
        assert_eq!(s.log_folder_allowed(&path, session, "/a"), Some(true));
        assert_eq!(s.log_folder_allowed(&path, session, "/b"), None, "another folder");
        // copied where the target has none
        assert!(s.set_key_pin(&id, ssh, "web02", 22, "SHA256:here"));
        assert!(s.set_key_pin(&path, ssh, "web02", 22, "SHA256:there"));
        assert!(s.carry_bindings(&path, &id, false));
        assert!(!s.carry_bindings(&path, &id, false), "nothing new");
        assert_eq!(s.key_pin(&id, ssh, "web01", 22), Some("SHA256:a"));
        assert_eq!(s.key_pin(&id, ssh, "web02", 22), Some("SHA256:here"));
        assert_eq!(s.log_folder_allowed(&id, session, "/a"), Some(true));
        // taken: wins and leaves the source
        assert!(s.set_log_folder(&path, session, answer("/a", false)));
        assert!(s.carry_bindings(&path, &id, true));
        assert_eq!(s.key_pin(&id, ssh, "web02", 22), Some("SHA256:there"));
        assert_eq!(s.log_folder_allowed(&id, session, "/a"), Some(false));
        assert!(!s.personal.contains_key(&path), "nothing left under the path");
        assert_eq!(s.key_pin(&path, ssh, "web02", 22), Some("SHA256:there"), "but the keys");
        // The certificate a CA vouched for goes along, and is no trusted one.
        assert!(s.set_ca_cert(&path, "dc", 3389, "SHA256:ca"));
        assert!(!s.set_ca_cert(&path, "dc", 3389, "SHA256:ca"), "unchanged");
        assert!(s.carry_key_pins(&path, &id, false));
        assert_eq!((s.ca_cert(&id, "dc", 3389), s.key_pin(&id, rdp, "dc", 3389)), (Some("SHA256:ca"), None));
        // read back from the file
        s.save(dir.path()).unwrap();
        let loaded = Settings::load(dir.path());
        assert_eq!((&loaded.key_pins, &loaded.personal, &loaded.settings_reset), (&s.key_pins, &s.personal, &None));
        // only exactly this key goes
        assert!(!s.drop_key_pin(&id, ssh, "web01", 22, "SHA256:b") && s.drop_key_pin(&id, ssh, "web01", 22, "SHA256:a"));
        assert_eq!(s.key_pin(&id, ssh, "web01", 22), None);
    }

    #[test]
    fn a_deleted_key_is_asked_about_until_one_is_trusted_also_after_a_move() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, rdp) = (TrustKind::SshHostKey, TrustKind::RdpCert);
        let mut s = Settings::default();
        s.set_key_pin("a", ssh, "web01", 22, "SHA256:a");
        assert!(!s.drop_key_pin("a", ssh, "web01", 22, "SHA256:b"), "another key stays");
        assert!(s.drop_key_pin("a", ssh, "web01", 22, "SHA256:a"));
        assert_eq!(s.kept_key("a", ssh, "web01", 22), Some(KeptKey::AskAgain(vec![])));
        assert_eq!(s.key_pin("a", ssh, "web01", 22), None, "no fingerprint");
        assert!(!s.ask_key_again("a", ssh, "web01", 22), "unchanged");
        assert_eq!((s.kept_key("a", rdp, "web01", 22), s.kept_key("a", ssh, "web01", 2222)), (None, None));
        s.save(dir.path()).unwrap();
        let loaded = Settings::load(dir.path());
        assert_eq!((&loaded.key_pins, &loaded.settings_reset), (&s.key_pins, &None));
        // It counts against any key on either side, whichever of the two wins. That key stays known.
        for wins in [false, true] {
            for (from, to) in [(ASK_AGAIN, "SHA256:x"), ("SHA256:x", ASK_AGAIN)] {
                let mut s = Settings::default();
                s.set_key_pin("a", ssh, "web01", 22, from);
                s.set_key_pin("b", ssh, "web01", 22, to);
                assert!(s.carry_key_pins("a", "b", wins));
                let asks = Some(KeptKey::AskAgain(vec!["SHA256:x"]));
                assert_eq!(s.kept_key("b", ssh, "web01", 22), asks, "{from} to {to}, wins: {wins}");
                assert!(!s.carry_key_pins("a", "b", wins), "unchanged");
            }
        }
        // Until the user trusts one.
        assert!(s.set_key_pin("a", ssh, "web01", 22, "SHA256:b"));
        assert_eq!(s.kept_key("a", ssh, "web01", 22), Some(KeptKey::Trusted("SHA256:b")));
    }

    #[test]
    fn a_quick_connect_asks_next_to_the_key_this_pc_trusts() {
        let dir = tempfile::tempdir().unwrap();
        let (ssh, rdp) = (TrustKind::SshHostKey, TrustKind::RdpCert);
        let mut s = Settings::default();
        s.set_key_pin("a", ssh, "web01", 22, "SHA256:a");
        assert!(s.set_quick_connect_asks("a", ssh, "web01", 22, true));
        assert!(!s.set_quick_connect_asks("a", ssh, "web01", 22, true), "unchanged");
        assert_eq!(s.kept_key("a", ssh, "web01", 22), Some(KeptKey::Trusted("SHA256:a")), "the key stays");
        for (scope, kind, port) in [("a", rdp, 22), ("a", ssh, 2222), ("b", ssh, 22)] {
            assert!(!s.quick_connect_asks(scope, kind, "web01", port), "{scope} {kind:?} {port}");
        }
        s.save(dir.path()).unwrap();
        let mut loaded = Settings::load(dir.path());
        assert_eq!((&loaded.key_pins, &loaded.settings_reset), (&s.key_pins, &None));
        // It moves along, and is no reason to ask about the key.
        loaded.carry_key_pins("a", "b", false);
        loaded.ask_where_keys_differ("a", "b");
        assert!(loaded.quick_connect_asks("b", ssh, "web01", 22));
        assert_eq!(loaded.key_pin("b", ssh, "web01", 22), Some("SHA256:a"));
        assert!(loaded.set_quick_connect_asks("b", ssh, "web01", 22, false));
        assert!(!loaded.set_quick_connect_asks("b", ssh, "web01", 22, false), "unchanged");
        assert!(!loaded.quick_connect_asks("b", ssh, "web01", 22));
    }

    #[test]
    fn a_key_two_scopes_disagree_on_is_asked_about() {
        let (ssh, rdp) = (TrustKind::SshHostKey, TrustKind::RdpCert);
        let mut s = Settings::default();
        for (scope, web01) in [("a", "SHA256:a"), ("b", "SHA256:b")] {
            s.set_key_pin(scope, ssh, "web01", 22, web01);
            s.set_key_pin(scope, ssh, "same", 22, "SHA256:same");
            s.set_key_pin(scope, ssh, scope, 22, "SHA256:alone");
            s.set_ca_cert(scope, "dc", 3389, web01);
        }
        s.ask_where_keys_differ("a", "b");
        s.ask_where_keys_differ("unknown", "b");
        s.ask_where_keys_differ("a", "unknown");
        let both = Some(KeptKey::AskAgain(vec!["SHA256:a", "SHA256:b"]));
        assert_eq!(s.kept_key("b", ssh, "web01", 22), both);
        assert_eq!(s.key_pin("b", ssh, "web01", 22), None);
        assert_eq!(s.kept_key("a", ssh, "web01", 22), Some(KeptKey::Trusted("SHA256:a")), "only where the vault is now");
        assert_eq!(s.kept_key("b", ssh, "same", 22), Some(KeptKey::Trusted("SHA256:same")));
        assert_eq!(s.kept_key("b", ssh, "b", 22), Some(KeptKey::Trusted("SHA256:alone")));
        assert_eq!((s.kept_key("b", ssh, "a", 22), s.kept_key("b", rdp, "dc", 3389)), (None, None));
        assert_eq!(s.ca_cert("b", "dc", 3389), Some("SHA256:b"), "no key the user trusted");
        assert!(!s.key_pins.contains_key("unknown"));
        // Read back as written, and no longer with each time.
        let dir = tempfile::tempdir().unwrap();
        s.save(dir.path()).unwrap();
        let mut s = Settings::load(dir.path());
        for _ in 0..2 {
            s.ask_where_keys_differ("a", "b");
            s.carry_key_pins("b", "a", false);
        }
        assert_eq!((s.kept_key("a", ssh, "web01", 22), s.kept_key("b", ssh, "web01", 22)), (both.clone(), both));
    }

    #[test]
    fn broken_keys_and_folder_answers_are_dropped_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (vault, session) = (Uuid::new_v4(), Uuid::new_v4());
        let json = serde_json::json!({
            "language": "de",
            "keyPins": { "v": { "ssh|22|web01": "SHA256:a", "ssh|22|web02": 5 }, "kaputt": 5 },
            "personal": { vault.to_string(): { session.to_string(): { "favorite": true, "logFolder": { "dir": 7 } } } },
        });
        fs::write(dir.path().join(SETTINGS_FILE), serde_json::to_vec(&json).unwrap()).unwrap();
        let s = Settings::load(dir.path());
        assert_eq!(s.language.as_deref(), Some("de"));
        assert_eq!(s.key_pin("v", TrustKind::SshHostKey, "web01", 22), Some("SHA256:a"));
        assert_eq!(s.key_pins.values().map(HashMap::len).sum::<usize>(), 1);
        let personal = s.personal_session(vault, session).unwrap();
        assert_eq!((personal.favorite, &personal.log_folder), (Some(true), &None));
    }

    #[test]
    fn a_confirmed_warning_reads_with_its_address_and_moves_along() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to, good, broken) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let at = AckedTarget { host: "sw01".into(), port: 23, protocol: Protocol::Telnet };
        let json = serde_json::json!({ "personal": { from.to_string(): {
            good.to_string(): { "insecureAckFor": { "host": "sw01", "port": 23, "protocol": "telnet" } },
            broken.to_string(): { "favorite": true, "insecureAck": true, "insecureAckFor": { "host": "sw01" } },
        } } });
        fs::write(dir.path().join(SETTINGS_FILE), serde_json::to_vec(&json).unwrap()).unwrap();
        let mut s = Settings::load(dir.path());
        assert_eq!(s.settings_reset, None);
        assert_eq!(s.personal_session(from, good).unwrap().insecure_ack_for, Some(at.clone()));
        let p = s.personal_session(from, broken).unwrap();
        assert_eq!((p.favorite, p.insecure_ack, &p.insecure_ack_for), (Some(true), Some(true), &None));
        assert!(s.move_personal(from, to));
        assert_eq!(s.personal_session(to, good).unwrap().insecure_ack_for, Some(at.clone()));
        // A vault without `vault_id` keeps it by its path; it follows the vault like its targets.
        let (id, path) = (to.to_string(), binding_scope(None, r"c:\a.rmvault"));
        assert!(s.carry_bindings(&id, &path, false));
        assert_eq!((s.insecure_ack(&id, good), s.insecure_ack(&path, good)), (Some(&at), Some(&at)), "copied");
        let other = AckedTarget { port: 2323, ..at };
        assert!(s.set_insecure_ack(&path, good, Some(other.clone())) && !s.set_insecure_ack(&path, good, Some(other.clone())));
        assert!(s.carry_bindings(&path, &id, true));
        assert_eq!((s.insecure_ack(&id, good), s.insecure_ack(&path, good)), (Some(&other), None), "taken: wins");
        assert!(!s.set_insecure_ack(&path, good, None), "nothing to forget");
        assert!(s.set_insecure_ack(&id, good, None) && s.insecure_ack(&id, good).is_none());
    }

    #[test]
    fn older_confirmations_are_known_by_vault_id_and_by_path() {
        let id = Uuid::new_v4();
        let mut s = Settings::default();
        assert!(!s.insecure_acks_known(Some(id), r"c:\a.rmvault") && !s.insecure_acks_known(None, r"c:\a.rmvault"));
        s.insecure_acks_read.insert(mark_key(Some(id), r"c:\a.rmvault"));
        s.insecure_acks_read.insert(mark_key(None, r"c:\b.rmvault"));
        for vault_id in [Some(id), Some(Uuid::new_v4()), None] {
            assert!(s.insecure_acks_known(vault_id, r"c:\a.rmvault") && s.insecure_acks_known(vault_id, r"c:\b.rmvault"));
            assert_eq!(s.insecure_acks_known(vault_id, r"d:\moved.rmvault"), vault_id == Some(id), "{vault_id:?}");
        }
    }

    #[test]
    fn a_vnc_binding_from_before_the_jump_was_recorded_reads_and_matches_no_tunnel() {
        let tunnel = Uuid::from_u128(9);
        // As RAK 1.9.2 wrote it.
        let json = serde_json::json!({
            "host": "localhost", "port": 5900, "protocol": "vnc", "secret": "own", "tunnel": tunnel, "fingerprint": null,
        });
        let old: Binding = serde_json::from_value(json).unwrap();
        assert_eq!((old.tunnel, &old.jump), (Some(tunnel), &None));
        let jump = Jump { host: "jump.example".into(), port: 22, username: Some("admin".into()) };
        let now = Binding { jump: Some(jump.clone()), ..old.clone() };
        assert!(!old.same_target(&now) && !now.same_target(&old), "asks once");
        assert!(now.same_target(&now));
        for other in [
            Jump { host: "evil.example".into(), ..jump.clone() },
            Jump { port: 2222, ..jump.clone() },
            Jump { username: None, ..jump.clone() },
        ] {
            assert!(!now.same_target(&Binding { jump: Some(other), ..now.clone() }));
        }
        // Written without a tunnel, it is the file RAK 1.9.2 writes: no new field.
        let direct = Binding { tunnel: None, ..old };
        assert!(serde_json::to_value(&direct).unwrap().get("jump").is_none());
        assert_eq!(serde_json::from_value::<Binding>(serde_json::to_value(&now).unwrap()).unwrap(), now);
    }

    #[test]
    fn a_hyperv_binding_from_before_the_vm_was_recorded_reads_and_matches_no_vm() {
        // As RAK 1.9.5 wrote it.
        let json =
            |protocol: &str, port: u16| serde_json::json!({ "host": "hv", "port": port, "protocol": protocol, "secret": "own" });
        let old: Binding = serde_json::from_value(json("hyperv", 2179)).unwrap();
        assert_eq!(old.vm, None);
        let now = Binding { vm: Some("win11".into()), ..old.clone() };
        assert!(!old.same_target(&now) && !now.same_target(&old), "asks once");
        assert!(now.same_target(&now) && !now.same_target(&Binding { vm: Some("win12".into()), ..now.clone() }));
        assert_eq!(serde_json::from_value::<Binding>(serde_json::to_value(&now).unwrap()).unwrap(), now);
        // Another protocol has none: it does not ask again, and RAK writes what 1.9.5 wrote.
        let rdp: Binding = serde_json::from_value(json("rdp", 3389)).unwrap();
        assert!(rdp.same_target(&rdp));
        assert!(serde_json::to_value(&rdp).unwrap().get("vm").is_none());
    }

    #[test]
    fn dropped_marks_or_targets_are_reported_and_the_file_kept() {
        let key = "ab".repeat(32);
        let (vault, session) = (Uuid::new_v4(), Uuid::new_v4());
        let good = serde_json::json!({
            "marks": { r"|c:\team.rmvault": { "revision": 7, "key": key } },
            "auditMarks": { r"|c:\team.rmvault": { "seq": 3, "hash": key, "atMs": 1 } },
            "bindingBaseline": [r"|c:\team.rmvault", r"|c:\team.rmvault"],
            "keyPins": { vault.to_string(): { "ssh|22|web01": "SHA256:a", "rdp|3389|dc": "SHA256:b" } },
            "personal": { vault.to_string(): {
                session.to_string(): { "favorite": true, "binding": { "host": "web01", "port": 22, "secret": "own" } },
                Uuid::new_v4().to_string(): { "favorite": true },
            } },
            "language": 5,
        });
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(SETTINGS_FILE), serde_json::to_vec(&good).unwrap()).unwrap();
        let s = Settings::load(dir.path());
        assert_eq!(s.settings_reset, None, "everything that protects this PC was read");
        assert!(broken_copies(dir.path()).is_empty());

        let broken = |path: &str, value: Value| {
            let mut v = good.clone();
            let mut at = &mut v;
            let parts: Vec<&str> = path.split('/').collect();
            for p in &parts[..parts.len() - 1] {
                at = at.get_mut(*p).unwrap();
            }
            at[parts[parts.len() - 1]] = value;
            v
        };
        let s_id = session.to_string();
        let v_id = vault.to_string();
        for (what, file) in [
            ("a mark", broken(r"marks/|c:\team.rmvault", serde_json::json!({ "revision": "sieben", "key": key }))),
            ("a mark's key", broken(r"marks/|c:\team.rmvault", serde_json::json!({ "revision": 7, "key": "zz" }))),
            ("an audit mark", broken(r"auditMarks/|c:\team.rmvault", serde_json::json!(4))),
            ("a baseline entry", broken("bindingBaseline", serde_json::json!([r"|c:\team.rmvault", 42]))),
            ("a target", broken(&format!("personal/{v_id}/{s_id}/binding"), serde_json::json!({ "host": "web01" }))),
            ("a trusted key", broken(&format!("keyPins/{v_id}/ssh|22|web01"), serde_json::json!(4))),
            ("a session's values", broken(&format!("personal/{v_id}/{s_id}/favorite"), serde_json::json!("ja"))),
            ("the marks", broken("marks", serde_json::json!("weg"))),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let bytes = serde_json::to_vec(&file).unwrap();
            fs::write(dir.path().join(SETTINGS_FILE), &bytes).unwrap();
            let s = Settings::load(dir.path());
            let copies = broken_copies(dir.path());
            assert_eq!(s.settings_reset, Some(SettingsReset { kind: ResetKind::Entries, copy: copies.first().cloned() }), "{what}");
            assert_eq!(fs::read(&copies[0]).unwrap(), bytes, "{what}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_damaged_file_that_cannot_be_copied_is_never_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::write(data.join(SETTINGS_FILE), b"{kaputt").unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o555)).unwrap();
        let enforced = fs::write(data.join("probe"), b"x").is_err();
        let s = Settings::load(&data);
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).unwrap();
        if !enforced {
            eprintln!("skipping: directory permissions are not enforced (running as root?)");
            return;
        }
        assert_eq!(s.settings_reset, Some(SettingsReset { kind: ResetKind::Damaged, copy: None }));
        assert!(s.save(&data).is_err());
        assert_eq!(fs::read(data.join(SETTINGS_FILE)).unwrap(), b"{kaputt");
    }

    #[test]
    fn canonical_path_folds_case_on_windows_only() {
        // Windows: one file, however it is written.
        assert_eq!(canonical_text(r"\\?\C:\Team\A.rmvault", true), r"c:\team\a.rmvault");
        assert_eq!(canonical_text(r"\\?\UNC\Srv\Team\A.rmvault", true), r"\\srv\team\a.rmvault");
        assert_eq!(canonical_text(r"Z:\Team\A.rmvault", true), canonical_text(r"z:\team\a.rmvault", true));
        // A case-sensitive file system (macOS can be one): `A` and `a` are two files, two marks.
        assert_eq!(canonical_text("/Volumes/Team/A.rmvault", false), "/Volumes/Team/A.rmvault");
        assert_ne!(canonical_text("/Volumes/Team/A.rmvault", false), canonical_text("/Volumes/Team/a.rmvault", false));
    }

    #[test]
    fn a_vault_file_has_the_name_given_and_the_one_it_resolves_to() {
        let given = Path::new("/mnt/t/team.rmvault");
        let there = |yes: bool| move || yes;
        let all = |n: VaultNames| n.iter().map(String::from).collect::<Vec<_>>();
        let own = all(VaultNames::given(given));
        assert_eq!(own.len(), 1);
        let name = |s: &str| canonical_text(s, cfg!(windows));
        // `/mnt/t` leads to `/srv/Team`. On Windows the absolute path has a drive before it, so
        // it is not the given one: as with a relative path elsewhere.
        let folder =
            |p: &Path| Ok(if p.ends_with("team.rmvault") { Path::new("/srv/Team").join("team.rmvault") } else { "/srv/Team".into() });
        let n = VaultNames::resolve_with(given, folder, there(true)).unwrap();
        let in_folder = name(&Path::new("/srv/Team").join("team.rmvault").to_string_lossy());
        assert_eq!(n.resolved(), in_folder);
        assert!(n.has(&own[0]) && n.has(n.resolved()) && !n.has("/srv/team"));
        assert_eq!(all(n), [in_folder.clone(), own[0].clone()]);
        let relative = Path::new("mnt/t/team.rmvault");
        let absolute = name(&std::path::absolute(relative).unwrap().to_string_lossy());
        assert_eq!(all(VaultNames::resolve_with(relative, folder, there(true)).unwrap()), [in_folder.clone(), absolute]);
        // A link in place of the file: known also by its own name in the folder.
        let link = |p: &Path| if p.ends_with("team.rmvault") { Ok("/srv/old".into()) } else { Ok("/srv/Team".into()) };
        assert_eq!(
            all(VaultNames::resolve_with(given, link, there(true)).unwrap()),
            [name("/srv/old"), in_folder.clone(), own[0].clone()]
        );
        let itself = |_: &Path| Ok(own[0].clone().into());
        assert_eq!(all(VaultNames::resolve_with(given, itself, there(true)).unwrap()), own, "once if the same");
        // Missing: an error. There, on a drive that cannot resolve names: the given name.
        let failed = |kind: io::ErrorKind| move |_: &Path| Err(io::Error::from(kind));
        let missing = VaultNames::resolve_with(given, failed(io::ErrorKind::NotFound), there(false));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(all(VaultNames::resolve_with(given, failed(io::ErrorKind::NotFound), there(true)).unwrap()), own);
        assert_eq!(all(VaultNames::resolve_with(given, failed(io::ErrorKind::Other), there(false)).unwrap()), own);
        // There, but only its folder can be resolved: also known by its place in it.
        for (kind, found) in [(io::ErrorKind::Other, false), (io::ErrorKind::NotFound, true)] {
            let only_the_folder = |p: &Path| if p.ends_with("team.rmvault") { Err(kind.into()) } else { folder(p) };
            let n = VaultNames::resolve_with(given, only_the_folder, there(found)).unwrap();
            assert_eq!(all(n), [in_folder.clone(), own[0].clone()], "{kind:?}");
        }
    }

    #[test]
    fn a_file_missing_for_a_moment_is_looked_for_once_more() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("team.rmvault");
        assert!(VaultNames::resolve_twice(&path, || ()).is_err());
        assert!(VaultNames::resolve_twice(&path, || fs::write(&path, "").unwrap()).is_ok());
        assert!(VaultNames::resolve_twice(&path, || panic!("it is there")).is_ok());
    }

    #[test]
    fn the_highest_mark_under_any_name_counts() {
        let names = VaultNames(vec!["/srv/a".into(), "/mnt/a".into()]);
        let mut s = Settings::default();
        let applies = |s: &Settings| s.marks_of(&names).floor_for(&floor(3, 1));
        assert_eq!(applies(&s), None);
        s.raise_mark(mark_key(None, "/srv/a"), floor(3, 1));
        assert_eq!(applies(&s), Some(floor(3, 1)));
        s.raise_mark(mark_key(None, "/mnt/a"), floor(3, 2));
        assert_eq!(applies(&s), Some(floor(3, 2)), "at the same revision the name the user opens");
        s.raise_mark(mark_key(None, "/srv/a"), floor(4, 1));
        assert_eq!(applies(&s), Some(floor(4, 1)));
    }

    #[test]
    fn a_name_that_led_to_another_vault_is_left_out_only_for_one_known_at_its_own_path() {
        let names = VaultNames(vec!["/b/team".into(), "/z/team".into()]);
        let (a, b) = (Some(Uuid::from_u128(1)), Some(Uuid::from_u128(2)));
        // The vault `there` was seen at `/z/team` (revision 12), and at the resolved path the
        // vault `own` (revision 3).
        let known = |there: (Option<Uuid>, u8), own: Option<(Option<Uuid>, u8)>| {
            let mut s = Settings::default();
            s.raise_mark(mark_key(there.0, "/z/team"), floor(12, there.1));
            if let Some((id, key)) = own {
                s.raise_mark(mark_key(id, "/b/team"), floor(3, key));
            }
            s.marks_of(&names)
        };
        let two = known((a, 1), Some((b, 2)));
        assert_eq!((two.floor_for(&floor(3, 2)), two.names_for(&[2; 32]).iter().collect()), (Some(floor(3, 2)), vec!["/b/team"]));
        for (marks, key, case) in [
            (&two, 1, "the key of the vault seen there"),
            (&two, 3, "a key this PC never saw"),
            (&known((a, 1), None), 2, "not known at its own path"),
            (&known((a, 1), Some((a, 2))), 2, "the same vault with an earlier password"),
            (&known((a, 1), Some((b, 1))), 1, "the same key: a copy with another vault_id"),
            (&known((None, 1), Some((b, 2))), 2, "no vault_id: which vault it was is not known"),
            (&known((a, 1), Some((None, 2))), 2, "no vault_id at its own path"),
        ] {
            assert_eq!(marks.floor_for(&floor(3, key)).map(|m| m.revision), Some(12), "{case}");
            assert_eq!(marks.names_for(&[key; 32]), names, "{case}");
        }
    }

    #[test]
    fn baseline_is_known_by_vault_id_or_path() {
        let id = Uuid::new_v4();
        let mut s = Settings::default();
        s.binding_baseline.insert(mark_key(Some(id), r"c:\a.rmvault"));
        s.binding_baseline.insert(mark_key(None, r"c:\b.rmvault"));
        assert!(s.has_binding_baseline(Some(id), r"d:\elsewhere.rmvault"), "a vault_id counts at any path");
        assert!(!s.has_binding_baseline(None, r"c:\a.rmvault"));
        assert!(s.has_binding_baseline(None, r"c:\b.rmvault"));
        assert!(!s.has_binding_baseline(Some(Uuid::new_v4()), r"c:\b.rmvault"));
        assert_eq!(s.baseline_scopes_at(r"c:\a.rmvault"), [id.to_string()]);
        assert_eq!(s.baseline_scopes_at(r"c:\b.rmvault"), [r"|c:\b.rmvault".to_string()]);
        // A new vault created at a path forgets only what was taken over there without vault_id.
        s.forget_legacy_baseline(r"c:\a.rmvault");
        s.forget_legacy_baseline(r"c:\b.rmvault");
        assert!(s.has_binding_baseline(Some(id), r"c:\a.rmvault"), "a team vault stays known");
        assert!(!s.has_binding_baseline(None, r"c:\b.rmvault"));
    }

    fn floor(revision: u64, key: u8) -> Floor {
        Floor { revision, key: [key; 32] }
    }

    #[test]
    fn marks_only_rise_and_are_found_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let (id, other) = (Uuid::new_v4(), Uuid::new_v4());
        let mut s = Settings::default();
        assert_eq!(s.mark_for_path(r"\\server\team\a.rmvault"), None);
        assert!(s.raise_mark(mark_key(None, r"\\server\team\a.rmvault"), floor(3, 1)));
        assert!(s.raise_mark(mark_key(Some(id), r"\\server\team\a.rmvault"), floor(5, 1)));
        assert!(!s.raise_mark(mark_key(Some(id), r"\\server\team\a.rmvault"), floor(4, 2)), "never lowered");
        assert!(!s.raise_mark(mark_key(Some(id), r"\\server\team\a.rmvault"), floor(5, 2)), "nor changed at the same revision");
        assert!(s.raise_mark(mark_key(Some(other), r"\\server\team\b.rmvault"), floor(9, 3)));
        assert_eq!(s.mark_for_path(r"\\server\team\a.rmvault"), Some(floor(5, 1)));
        assert_eq!(s.marks.len(), 2, "the lower mark of the same file under its old vault_id is gone: {:?}", s.marks);
        s.save(dir.path()).unwrap();
        let loaded = Settings::load(dir.path());
        assert_eq!(loaded.mark_for_path(r"\\server\team\b.rmvault"), Some(floor(9, 3)));
        let json = fs::read_to_string(dir.path().join("settings.json")).unwrap();
        assert!(json.contains(&"03".repeat(32)), "{json}");
        // A new vault created at a path: the marks of what was there before are dropped.
        s.forget_marks_of_path(r"\\server\team\a.rmvault");
        assert_eq!(s.mark_for_path(r"\\server\team\a.rmvault"), None);
        assert!(s.mark_for_path(r"\\server\team\b.rmvault").is_some());
    }

    #[test]
    fn a_mark_no_vault_gets_to_does_not_block_a_file() {
        // RAK 1.9.5 and older remembered any revision a file claimed; then no good file opened again.
        let dir = tempfile::tempdir().unwrap();
        let names = VaultNames(vec!["/a".into()]);
        let key = mark_key(Some(Uuid::from_u128(1)), "/a");
        for revision in [3 + (1 << 28), 1 << 50, 1 << 62, (1 << 62) + 1, 1 << 63, u64::MAX] {
            let mut s = Settings::default();
            s.raise_mark(key.clone(), floor(revision, 1));
            s.save(dir.path()).unwrap();
            let mut s = Settings::load(dir.path());
            assert_eq!(s.settings_reset, None, "no notice: nothing that protected this PC is lost");
            let applies = |s: &Settings, file: &Floor| Floor::check(s.marks_of(&names).floor_for(file), file);
            assert!(applies(&s, &floor(3, 1)).is_ok(), "{revision}");
            assert!(applies(&s, &floor(revision, 1)).is_ok(), "{revision}: the vault as this PC knows it opens");
            assert!(s.raise_mark(key.clone(), floor(3, 1)), "replaced by the next state seen");
            assert_eq!(s.mark_for_path("/a"), Some(floor(3, 1)));
            assert!(applies(&s, &floor(2, 1)).is_err(), "{revision}: which counts again");
        }
    }

    #[test]
    fn a_mark_far_above_the_file_does_not_hide_the_one_that_counts() {
        let names = VaultNames(vec!["/srv/a".into(), "/mnt/a".into()]);
        let mut s = Settings::default();
        s.raise_mark(mark_key(None, "/srv/a"), floor(7, 1));
        s.raise_mark(mark_key(None, "/mnt/a"), floor(1 << 62, 1));
        let applies = |s: &Settings, file: u64| s.marks_of(&names).floor_for(&floor(file, 1));
        assert_eq!(applies(&s, 5), Some(floor(7, 1)));
        assert_eq!(applies(&s, (1 << 62) - 5), Some(floor(1 << 62, 1)), "for a file as high it does count");
        assert!(s.raise_mark(mark_key(None, "/mnt/a"), floor(8, 1)), "replaced by the next state seen");
        assert_eq!(applies(&s, 5), Some(floor(8, 1)));
        // Without one that counts it still tells how high this PC knows the vault to be.
        let mut s = Settings::default();
        s.raise_mark(mark_key(None, "/srv/a"), floor((1 << 50) + (1 << 32), 1));
        assert!(Floor::check(applies(&s, 1 << 50), &floor(1 << 50, 1)).is_ok());
    }

    #[test]
    fn audit_marks_round_trip_drop_broken_entries_and_go_with_a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        let mark = ChainMark { seq: 9, hash: [0xab; 32], at_ms: 1_700_000_000_000 };
        let a = mark_key(Some(Uuid::from_u128(1)), r"\\server\team\a.rmvault");
        assert!(s.set_audit_mark(a.clone(), mark));
        assert!(!s.set_audit_mark(a.clone(), mark), "unchanged");
        s.save(dir.path()).unwrap();
        let mut json: Value = serde_json::from_slice(&fs::read(dir.path().join(SETTINGS_FILE)).unwrap()).unwrap();
        assert_eq!(json["auditMarks"][&a], serde_json::json!({ "seq": 9, "hash": "ab".repeat(32), "atMs": 1_700_000_000_000i64 }));
        json["auditMarks"]["|x"] = serde_json::json!({ "seq": "nine" });
        json["auditMarks"]["|y"] = serde_json::json!({ "seq": 1, "hash": "zz", "atMs": 0 });
        fs::write(dir.path().join(SETTINGS_FILE), serde_json::to_vec(&json).unwrap()).unwrap();
        let mut s = Settings::load(dir.path());
        let path = r"\\server\team\a.rmvault";
        assert_eq!(s.audit_mark_for_path(path), Some(mark));
        assert_eq!(s.audit_marks.len(), 2, "an entry that does not read is dropped alone");
        assert_eq!(s.audit_mark_for_path("y"), None, "a hash that is not hex is no mark");
        // Found by the path under any `vault_id`; setting it under another one moves it.
        let b = mark_key(Some(Uuid::from_u128(2)), path);
        let higher = ChainMark { seq: 12, ..mark };
        assert!(s.set_audit_mark(b.clone(), higher));
        assert_eq!(s.audit_mark_for_path(path), Some(higher));
        assert!(!s.audit_marks.contains_key(&a), "one mark per path");
        assert!(s.audit_marks.contains_key("|y"), "other paths keep theirs");
        s.forget_marks_of_path(path);
        assert_eq!(s.audit_mark_for_path(path), None);
    }

    #[test]
    fn acknowledged_breaks_are_bounded_and_go_with_their_entry() {
        let ack =
            |seq: u64, before: &str, entry: &str| AuditAckDto { seq, before_hash: Some(before.into()), entry_hash: entry.into() };
        let mut s = Settings::default();
        s.add_audit_ack("a", ack(5, "b", "one"));
        s.add_audit_ack("a", ack(5, "b", "two"));
        assert_eq!(s.audit_acks["a"], [ack(5, "b", "two")], "the entry as it was acknowledged last");
        s.add_audit_ack("a", ack(5, "c", "two"));
        assert_eq!(s.audit_acks["a"].len(), 2, "after another history");
        for seq in 10..10 + MAX_AUDIT_ACKS as u64 {
            s.add_audit_ack("a", ack(seq, "b", "x"));
        }
        assert_eq!(s.audit_acks["a"].len(), MAX_AUDIT_ACKS);
        assert_eq!(s.audit_acks["a"][0].seq, 10, "the oldest go first");

        s.add_audit_ack("b", ack(1, "b", "x"));
        assert!(!s.drop_pruned_audit_acks("a", 10));
        assert!(s.drop_pruned_audit_acks("a", 100));
        assert_eq!(s.audit_acks["a"].iter().map(|a| a.seq).min(), Some(100));
        assert!(s.drop_pruned_audit_acks("a", 1_000));
        assert_eq!(s.audit_acks.keys().collect::<Vec<_>>(), ["b"], "nothing is left for a, b keeps its own");
        s.forget_marks_of_path("b");
        assert!(s.audit_acks.is_empty());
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
        assert!(json.contains("\"fontSize\": 18") && !json.contains("\"favorite\""), "{json}");
        let loaded = Settings::load(dir.path());
        assert_eq!(loaded.personal_session(vault, session).and_then(|p| p.font_size), Some(18));
        assert_eq!(loaded.personal_session(Uuid::new_v4(), session), None, "another vault");
    }
}
