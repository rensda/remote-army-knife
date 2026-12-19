//! Installation of the verified release from [`super::Checked`]. After the core's own native
//! confirmation RAK downloads the file the signed manifest names, checks its size and
//! SHA-256, holds it against replacement, starts `msiexec` (Windows) or opens the DMG
//! (macOS), locks the vault and quits. The UI passes no URL and no path.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use rm_update::{Arch, AssetKind, File as UpdateFile, Platform};
use sha2::{Digest, Sha256};

use super::arch;
use super::net::{self, Fetch, NetError};
use super::{Checked, UpdateAction};
use crate::commands::{dialog_text, AppState, DIALOG_NAME_MAX};
use crate::dto::CommandError;

/// Event with the download progress (`{ received, total }`).
pub const EVENT_PROGRESS: &str = "update-progress";
pub const BUTTON_INSTALL: &str = "Installieren / Install";
pub const BUTTON_CANCEL: &str = "Abbrechen / Cancel";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallError {
    /// No verified newer release remembered (`update_check` first).
    NotChecked,
    /// An installation is already running.
    Busy,
    /// The release has no file for this PC (link only).
    NoAsset,
    /// Declined in the native question, or cancelled during the download.
    Cancelled,
    /// The manifest's file entry is unusable, or the download failed.
    DownloadFailed,
    /// The file is not the one the manifest names (size or SHA-256).
    Checksum,
    /// The installer could not be started.
    LaunchFailed,
    /// The release page is not on `https://github.com`.
    PageRefused,
}

impl InstallError {
    pub fn code(self) -> &'static str {
        match self {
            InstallError::NotChecked => "update.not_checked",
            InstallError::Busy => "update.busy",
            InstallError::NoAsset => "update.no_asset",
            InstallError::Cancelled => "update.cancelled",
            InstallError::DownloadFailed => "update.download_failed",
            InstallError::Checksum => "update.checksum",
            InstallError::LaunchFailed => "update.launch_failed",
            InstallError::PageRefused => "input.invalid",
        }
    }
}

impl From<InstallError> for CommandError {
    fn from(e: InstallError) -> Self {
        CommandError::new(e.code())
    }
}

/// Starting programs: [`SystemLaunch`] in the app, a recording fake in tests.
pub trait Launch: Send + Sync {
    /// `msiexec /i "<file>"` with its normal UI.
    fn run_msi(&self, file: &Path) -> io::Result<()>;
    /// `open <file>` (Finder mounts the DMG).
    fn open_dmg(&self, file: &Path) -> io::Result<()>;
    /// The release page in the default browser.
    fn open_page(&self, url: &str) -> io::Result<()>;
}

/// The real programs. Never used in tests.
pub struct SystemLaunch;

impl Launch for SystemLaunch {
    #[cfg(windows)]
    fn run_msi(&self, file: &Path) -> io::Result<()> {
        // msiexec from the system folder, not from PATH. Rust quotes the path (spaces).
        let msiexec = system_dir().ok_or_else(|| io::Error::other("no system folder"))?.join("msiexec.exe");
        std::process::Command::new(msiexec).arg("/i").arg(file).spawn().map(drop)
    }
    #[cfg(not(windows))]
    fn run_msi(&self, _: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// No quarantine attribute is set: the signed manifest and the SHA-256 take the place
    /// of Apple's first-start check (spec, "Installation").
    #[cfg(target_os = "macos")]
    fn open_dmg(&self, file: &Path) -> io::Result<()> {
        let status = std::process::Command::new("/usr/bin/open").arg(file).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("open failed"))
        }
    }
    #[cfg(not(target_os = "macos"))]
    fn open_dmg(&self, _: &Path) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn open_page(&self, url: &str) -> io::Result<()> {
        tauri_plugin_opener::open_url(url, None::<&str>).map_err(io::Error::other)
    }
}

/// `C:\Windows\System32`, from the OS (not from an environment variable).
#[cfg(windows)]
fn system_dir() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: the buffer and its length in UTF-16 units are passed together.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}

/// What the flow needs from the app: the native question, progress events and the exit.
#[async_trait]
pub trait InstallHost: Send + Sync {
    /// The core's native confirmation with [`BUTTON_INSTALL`] / [`BUTTON_CANCEL`].
    async fn confirm(&self, text: String) -> bool;
    fn progress(&self, received: u64, total: u64);
    /// `app.exit(0)`: the exit path closes every connection.
    fn exit(&self);
}

/// The native question (German, blank line, English). `switch_to` names the CPU the
/// installed RAK will have when it differs from this build's (x64 build on ARM64, or back).
pub fn install_text(version: &str, platform: Platform, switch_to: Option<Arch>) -> String {
    let v = dialog_text(version, DIALOG_NAME_MAX);
    let (de, en) = match switch_to {
        Some(Arch::Arm64) => (" RAK wechselt dabei auf die native ARM64-Version.", " RAK switches to the native ARM64 version."),
        Some(Arch::X64) => (" RAK wechselt dabei auf die x64-Version.", " RAK switches to the x64 version."),
        Some(Arch::Unknown) | None => ("", ""),
    };
    match platform {
        Platform::Macos => format!(
            "RAK {v} installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach öffnet sich die \
             Installationsdatei im Finder. Ziehen Sie Remote Army Knife dann in den Ordner Programme.{de}\n\nInstall RAK {v}? RAK \
             locks the vault, closes all connections and quits; then the installer opens in Finder. Drag Remote Army Knife to \
             Applications.{en}"
        ),
        // Never asked: Linux builds only link to the release page (`Platform::installs_itself`).
        Platform::LinuxAppImage | Platform::LinuxDeb => format!(
            "RAK {v} ist verfügbar. Unter Linux installiert RAK Updates nicht selbst; laden Sie die Datei von der \
             Release-Seite.\n\nRAK {v} is available. On Linux RAK does not install updates itself; download the file from \
             the release page."
        ),
        Platform::WindowsInstalled | Platform::WindowsPortable => format!(
            "RAK {v} installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der \
             Windows-Installer.{de}\n\nInstall RAK {v}? RAK locks the vault, closes all connections and quits; then the Windows \
             installer starts.{en}"
        ),
    }
}

/// Windows device names: `CON.msi` names a device, not a file.
const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3",
    "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// The manifest is signed, but its file name still becomes a path here: only a plain file
/// name with the extension of its kind (`.msi`, `.dmg`), valid on Windows and macOS.
fn file_name_ok(name: &str, kind: AssetKind) -> bool {
    let ext = match kind {
        AssetKind::WindowsMsi => ".msi",
        AssetKind::MacosDmg => ".dmg",
        AssetKind::WindowsPortable | AssetKind::LinuxAppImage | AssetKind::LinuxDeb | AssetKind::Unknown => return false,
    };
    let stem = name.split('.').next().unwrap_or("");
    name.len() <= 200
        && name.len() > ext.len()
        && name.to_ascii_lowercase().ends_with(ext)
        && !name.contains("..")
        && !name.starts_with(['.', ' '])
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        && !RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem.trim_end()))
}

fn sha256_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn to_hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of the whole file, read through `file` from its start.
fn sha256_of(mut file: &File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(to_hex(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

/// A new file to write; others may read it, nobody may write, rename or delete it.
fn create_held(path: &Path) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    o.open(path)
}

/// The finished file, read-only, with the same sharing: the installer may read it, nobody
/// may write, rename or delete it while the handle lives (Windows).
fn open_held(path: &Path) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    o.open(path)
}

/// Download `asset` from `url` to `dir/<asset.name>` and check it: at most `asset.size`
/// bytes (and at most 200 MiB), exactly that size, the SHA-256 of the manifest. Returns the
/// path and a read handle that keeps the file from being replaced (Windows:
/// `FILE_SHARE_READ`). Any failure, mismatch or cancel deletes the file.
pub async fn download_verified(
    fetch: &dyn Fetch,
    url: &str,
    asset: &UpdateFile,
    dir: &Path,
    cancel: &AtomicBool,
    progress: impl Fn(u64, u64) + Send + Sync,
) -> Result<(PathBuf, File), InstallError> {
    if asset.size > rm_update::MAX_DOWNLOAD_BYTES || !file_name_ok(&asset.name, asset.kind) || !sha256_ok(&asset.sha256) {
        return Err(InstallError::DownloadFailed);
    }
    let path = dir.join(&asset.name);
    let result = fetch_to(fetch, url, asset, &path, cancel, &progress).await;
    if result.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    result.map(|held| (path, held))
}

async fn fetch_to(
    fetch: &dyn Fetch,
    url: &str,
    asset: &UpdateFile,
    path: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<File, InstallError> {
    let total = asset.size;
    let mut file = create_held(path).map_err(|_| InstallError::DownloadFailed)?;
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut why: Option<InstallError> = None;
    let mut sink = |chunk: &[u8]| -> bool {
        received += chunk.len() as u64;
        if received > total {
            why = Some(InstallError::Checksum);
            return false;
        }
        if file.write_all(chunk).is_err() {
            why = Some(InstallError::DownloadFailed);
            return false;
        }
        hasher.update(chunk);
        progress(received, total);
        if cancel.load(Ordering::SeqCst) {
            why = Some(InstallError::Cancelled);
            return false;
        }
        true
    };
    let r = fetch.download(url, total, cancel, &mut sink).await;
    match r {
        Ok(()) => {}
        Err(NetError::Stopped) => return Err(why.unwrap_or(InstallError::Cancelled)),
        Err(NetError::TooLarge) => return Err(InstallError::Checksum),
        Err(_) => return Err(InstallError::DownloadFailed),
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(InstallError::Cancelled);
    }
    if received != total || to_hex(&hasher.finalize()) != asset.sha256 {
        return Err(InstallError::Checksum);
    }
    file.sync_all().map_err(|_| InstallError::DownloadFailed)?;
    drop(file);
    // Read back through the handle that is kept: what is on disk now is what was checked.
    let held = open_held(path).map_err(|_| InstallError::DownloadFailed)?;
    if sha256_of(&held).map_err(|_| InstallError::DownloadFailed)? != asset.sha256 {
        return Err(InstallError::Checksum);
    }
    Ok(held)
}

/// The text platform for a file: a DMG is the Mac's. A kind this reader does not know (and a
/// portable ZIP, an AppImage or a .deb) is never installed, so it has none.
fn platform_of(kind: AssetKind) -> Option<Platform> {
    match kind {
        AssetKind::MacosDmg => Some(Platform::Macos),
        AssetKind::WindowsMsi => Some(Platform::WindowsInstalled),
        AssetKind::WindowsPortable | AssetKind::LinuxAppImage | AssetKind::LinuxDeb | AssetKind::Unknown => None,
    }
}

/// A fresh folder `temp/rak-update-<16 random hex>`.
fn new_download_dir(temp: &Path) -> io::Result<PathBuf> {
    let random = rm_vault::Uuid::new_v4().simple().to_string();
    let dir = temp.join(format!("rak-update-{}", &random[..16]));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// Remove old download folders (`rak-update-` + 16 lowercase hex characters) in `temp` that
/// were last changed at least `min_age` before `now`. Only real directories are removed:
/// a symlink or junction with such a name is left alone and never followed. Errors are
/// ignored (a folder in use stays). Returns how many folders were removed.
pub fn cleanup_downloads(temp: &Path, now: SystemTime, min_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(temp) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix("rak-update-")) else { continue };
        if rest.len() != 16 || !rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        let path = entry.path();
        // `symlink_metadata` does not follow links; a junction counts as a link, not a directory.
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        let ft = meta.file_type();
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let old = meta.modified().is_ok_and(|m| m.checked_add(min_age).is_some_and(|due| due <= now));
        if old && std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Mark the installation as running; the release and the cancel flag it uses.
fn begin(state: &AppState) -> Result<(Checked, UpdateFile, String, Arc<AtomicBool>), InstallError> {
    let mut u = state.update.lock().unwrap_or_else(|e| e.into_inner());
    if u.busy {
        return Err(InstallError::Busy);
    }
    let checked = u.checked.clone().ok_or(InstallError::NotChecked)?;
    let (Some(asset), Some(url)) = (checked.file.clone(), checked.file_url.clone()) else {
        return Err(InstallError::NoAsset);
    };
    if checked.action != UpdateAction::Install || platform_of(asset.kind).is_none() {
        return Err(InstallError::NoAsset);
    }
    u.busy = true;
    u.cancel.store(false, Ordering::SeqCst);
    Ok((checked, asset, url, u.cancel.clone()))
}

/// The whole installation, without Tauri: `busy` → native question → download → check
/// again through the held handle → start the installer → lock the vault → exit. Returns
/// the steps taken. Any error (also a declined question) clears `busy` and removes the
/// download folder; nothing is started and the vault stays as it was.
pub async fn run_install(
    state: &AppState,
    fetch: &dyn Fetch,
    launch: &dyn Launch,
    host: &dyn InstallHost,
    temp: &Path,
) -> Result<Vec<&'static str>, InstallError> {
    let (checked, asset, url, cancel) = begin(state)?;
    let result = install_steps(state, fetch, launch, host, temp, &checked, &asset, &url, &cancel).await;
    if result.is_err() {
        state.update.lock().unwrap_or_else(|e| e.into_inner()).busy = false;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn install_steps(
    state: &AppState,
    fetch: &dyn Fetch,
    launch: &dyn Launch,
    host: &dyn InstallHost,
    temp: &Path,
    checked: &Checked,
    asset: &UpdateFile,
    url: &str,
    cancel: &AtomicBool,
) -> Result<Vec<&'static str>, InstallError> {
    let mut steps = Vec::new();
    let platform = platform_of(asset.kind).ok_or(InstallError::NoAsset)?;
    // Name the switch when the file is for another CPU than this build (never for unknown).
    let switch_to = (asset.arch != arch::build_arch() && asset.arch != Arch::Unknown).then_some(asset.arch);
    if !host.confirm(install_text(&checked.manifest.version, platform, switch_to)).await {
        return Err(InstallError::Cancelled);
    }
    steps.push("confirm");
    let dir = new_download_dir(temp).map_err(|_| InstallError::DownloadFailed)?;
    let launched = download_and_launch(fetch, launch, host, &dir, asset, url, cancel, &mut steps).await;
    if launched.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
    }
    launched?;
    state.lock_vault();
    steps.push("vault_lock");
    host.exit();
    steps.push("exit");
    Ok(steps)
}

#[allow(clippy::too_many_arguments)]
async fn download_and_launch(
    fetch: &dyn Fetch,
    launch: &dyn Launch,
    host: &dyn InstallHost,
    dir: &Path,
    asset: &UpdateFile,
    url: &str,
    cancel: &AtomicBool,
    steps: &mut Vec<&'static str>,
) -> Result<(), InstallError> {
    let (path, held) = download_verified(fetch, url, asset, dir, cancel, |r, t| host.progress(r, t)).await?;
    steps.push("download");
    // Right before the start: the file is still the checked one, read through the handle
    // that keeps it from being replaced.
    if sha256_of(&held).map_err(|_| InstallError::DownloadFailed)? != asset.sha256 {
        return Err(InstallError::Checksum);
    }
    steps.push("verify");
    if cancel.load(Ordering::SeqCst) {
        return Err(InstallError::Cancelled);
    }
    let started = match asset.kind {
        AssetKind::WindowsMsi => launch.run_msi(&path),
        AssetKind::MacosDmg => launch.open_dmg(&path),
        AssetKind::WindowsPortable | AssetKind::LinuxAppImage | AssetKind::LinuxDeb | AssetKind::Unknown => {
            return Err(InstallError::NoAsset)
        }
    };
    // Held until the installer was started.
    drop(held);
    started.map_err(|_| InstallError::LaunchFailed)?;
    steps.push("launch");
    Ok(())
}

/// Open the remembered release page, only on `https://github.com`.
pub fn open_page(checked: Option<&Checked>, launch: &dyn Launch) -> Result<(), InstallError> {
    let checked = checked.ok_or(InstallError::NotChecked)?;
    let url = reqwest::Url::parse(&checked.page_url).map_err(|_| InstallError::PageRefused)?;
    if !net::allowed(&url) || url.scheme() != "https" || url.host_str() != Some("github.com") {
        return Err(InstallError::PageRefused);
    }
    launch.open_page(url.as_str()).map_err(|_| InstallError::LaunchFailed)
}

/// Stop a running download (the partial file is deleted). Nothing to do when none runs.
pub fn cancel(state: &AppState) {
    let u = state.update.lock().unwrap_or_else(|e| e.into_inner());
    if u.busy {
        u.cancel.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::super::net::{NetError, Sink};
    use super::*;
    use crate::service::VaultService;
    use rm_update::{Arch, Manifest};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime};

    type Log = Arc<Mutex<Vec<String>>>;

    fn hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Serves `body` in pieces of `chunk` bytes to every download; records requests, the
    /// limit asked for and the bytes handed over. Does not enforce the limit itself, so the
    /// receiver's own size check is tested.
    struct BytesFetch {
        body: Vec<u8>,
        chunk: usize,
        log: Log,
        limit: Mutex<Option<u64>>,
        delivered: AtomicU64,
    }

    impl BytesFetch {
        fn new(body: &[u8], log: &Log) -> Self {
            BytesFetch { body: body.to_vec(), chunk: 4, log: log.clone(), limit: Mutex::new(None), delivered: AtomicU64::new(0) }
        }
        fn downloads(&self) -> usize {
            self.log.lock().unwrap().iter().filter(|s| *s == "download").count()
        }
    }

    #[async_trait]
    impl Fetch for BytesFetch {
        async fn get(&self, _: &str, _: usize) -> Result<Vec<u8>, NetError> {
            Err(NetError::Status(404))
        }
        async fn download(&self, _: &str, limit: u64, cancel: &AtomicBool, sink: &mut Sink<'_>) -> Result<(), NetError> {
            self.log.lock().unwrap().push("download".into());
            *self.limit.lock().unwrap() = Some(limit);
            for piece in self.body.chunks(self.chunk.max(1)) {
                if cancel.load(Ordering::SeqCst) {
                    return Err(NetError::Stopped);
                }
                self.delivered.fetch_add(piece.len() as u64, Ordering::SeqCst);
                if !sink(piece) {
                    return Err(NetError::Stopped);
                }
            }
            Ok(())
        }
    }

    /// Records every call; `at_launch` runs first (to look at the file and the vault then).
    struct FakeLaunch<'a> {
        log: Log,
        fail: bool,
        at_launch: Box<dyn Fn(&Path) + Send + Sync + 'a>,
    }

    impl FakeLaunch<'_> {
        fn new(log: &Log) -> Self {
            FakeLaunch { log: log.clone(), fail: false, at_launch: Box::new(|_| {}) }
        }
        fn call(&self, what: &str, file: &Path) -> io::Result<()> {
            (self.at_launch)(file);
            self.log.lock().unwrap().push(format!("launch:{what}"));
            if self.fail {
                Err(io::Error::other("no"))
            } else {
                Ok(())
            }
        }
    }

    impl Launch for FakeLaunch<'_> {
        fn run_msi(&self, file: &Path) -> io::Result<()> {
            self.call("msi", file)
        }
        fn open_dmg(&self, file: &Path) -> io::Result<()> {
            self.call("dmg", file)
        }
        fn open_page(&self, url: &str) -> io::Result<()> {
            self.log.lock().unwrap().push(format!("page:{url}"));
            Ok(())
        }
    }

    struct FakeHost<'a> {
        log: Log,
        answer: bool,
        state: &'a AppState,
        texts: Mutex<Vec<String>>,
        progress: Mutex<Vec<(u64, u64)>>,
        /// Set the cancel flag at the first progress report.
        cancel_on_progress: bool,
    }

    impl<'a> FakeHost<'a> {
        fn new(log: &Log, state: &'a AppState, answer: bool) -> Self {
            FakeHost {
                log: log.clone(),
                answer,
                state,
                texts: Mutex::default(),
                progress: Mutex::default(),
                cancel_on_progress: false,
            }
        }
    }

    #[async_trait]
    impl InstallHost for FakeHost<'_> {
        async fn confirm(&self, text: String) -> bool {
            self.texts.lock().unwrap().push(text);
            self.log.lock().unwrap().push("confirm".into());
            self.answer
        }
        fn progress(&self, received: u64, total: u64) {
            self.progress.lock().unwrap().push((received, total));
            if self.cancel_on_progress {
                self.state.update.lock().unwrap().cancel.store(true, Ordering::SeqCst);
            }
        }
        fn exit(&self) {
            let recovery = self.state.svc().settings_get().pending_recovery.is_some();
            self.log.lock().unwrap().push(format!("exit(recovery={recovery})"));
        }
    }

    const BODY: &[u8] = b"an installer of 31 bytes length";

    /// A file for this build's own CPU, so the install question carries no CPU-switch sentence on
    /// any host (x64, Windows ARM64, Apple Silicon). `switching_cpu_is_named_in_the_question`
    /// covers the other CPU.
    fn asset(name: &str, kind: AssetKind, body: &[u8]) -> UpdateFile {
        UpdateFile { name: name.into(), kind, arch: arch::build_arch(), lang: None, size: body.len() as u64, sha256: hex(body) }
    }

    fn msi() -> UpdateFile {
        asset("RAK_1.4.1_x64_de-DE.msi", AssetKind::WindowsMsi, BODY)
    }

    fn entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()
    }

    async fn dl(fetch: &BytesFetch, a: &UpdateFile, dir: &Path) -> Result<(PathBuf, File), InstallError> {
        download_verified(fetch, "https://github.com/x", a, dir, &AtomicBool::new(false), |_, _| {}).await
    }

    fn checked(a: UpdateFile) -> Checked {
        Checked {
            manifest: Manifest {
                format: rm_update::FORMAT,
                product: rm_update::PRODUCT.into(),
                version: "1.4.1".into(),
                released: "2026-12-15".into(),
                notes: String::new(),
                assets: Vec::new(),
                files: vec![a.clone()],
            },
            file: Some(a),
            file_url: Some("https://github.com/rensda/remote-army-knife/releases/download/v1.4.1/x".into()),
            action: UpdateAction::Install,
            page_url: "https://github.com/rensda/remote-army-knife/releases/tag/v1.4.1".into(),
        }
    }

    /// An unlocked vault with a change that could not be saved, and a verified release.
    fn state_with(dir: &Path, c: Option<Checked>) -> AppState {
        std::fs::create_dir_all(dir).unwrap();
        let state = AppState::new(VaultService::new(dir.join("data"), Some(rm_vault::KdfParams::MIN)));
        state.create_vault(&dir.join("v.rmvault"), "pw", state.locks_so_far()).unwrap();
        state.svc().mark_unsaved_for_test();
        state.update.lock().unwrap().checked = c;
        state
    }

    #[tokio::test]
    async fn download_checks_size_and_hash_and_deletes_on_mismatch() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();

        // The right bytes: kept, returned with the path.
        let f = BytesFetch::new(BODY, &log);
        let (path, held) = dl(&f, &msi(), dir.path()).await.unwrap();
        assert_eq!(path, dir.path().join("RAK_1.4.1_x64_de-DE.msi"));
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert_eq!(*f.limit.lock().unwrap(), Some(BODY.len() as u64), "the manifest size is the limit");
        drop(held);
        std::fs::remove_file(&path).unwrap();

        // Same length, other bytes: checksum, nothing left.
        let other = b"AN INSTALLER OF 31 BYTES LENGTH";
        let f = BytesFetch::new(other, &log);
        assert_eq!(dl(&f, &msi(), dir.path()).await.unwrap_err(), InstallError::Checksum);
        assert!(entries(dir.path()).is_empty());

        // More bytes than the manifest says: stops after size + 1 bytes, nothing left.
        let mut longer = BODY.to_vec();
        longer.extend_from_slice(&[b'x'; 40]);
        let mut f = BytesFetch::new(&longer, &log);
        f.chunk = 1;
        assert_eq!(dl(&f, &msi(), dir.path()).await.unwrap_err(), InstallError::Checksum);
        assert_eq!(f.delivered.load(Ordering::SeqCst), BODY.len() as u64 + 1);
        assert!(entries(dir.path()).is_empty());

        // Fewer bytes: checksum, nothing left.
        let f = BytesFetch::new(&BODY[..10], &log);
        assert_eq!(dl(&f, &msi(), dir.path()).await.unwrap_err(), InstallError::Checksum);
        assert!(entries(dir.path()).is_empty());

        // A size above 200 MiB in the manifest: refused before the request.
        let f = BytesFetch::new(BODY, &Log::default());
        let big = UpdateFile { size: rm_update::MAX_DOWNLOAD_BYTES + 1, ..msi() };
        assert_eq!(dl(&f, &big, dir.path()).await.unwrap_err(), InstallError::DownloadFailed);
        assert_eq!(f.downloads(), 0);
        assert!(entries(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn asset_name_with_path_is_refused() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let f = BytesFetch::new(BODY, &log);
        for name in [
            "../RAK.msi",
            "..\\RAK.msi",
            "sub/RAK.msi",
            "sub\\RAK.msi",
            "C:RAK.msi",
            "RAK..msi",
            "..",
            ".",
            "",
            "RAK?.msi",
            "RAK*.msi",
            "RAK<1>.msi",
            "RAK|.msi",
            "RAK\".msi",
            "RAK\u{0}.msi",
            "RAK\n.msi",
            "RAK.msi.",
            "RAK.msi ",
            "CON.msi",
            "nul.msi",
            "RAK.exe",
            "RAK.dmg",
        ] {
            let a = asset(name, AssetKind::WindowsMsi, BODY);
            assert_eq!(dl(&f, &a, dir.path()).await.unwrap_err(), InstallError::DownloadFailed, "{name:?}");
        }
        // A DMG must be named .dmg; a portable ZIP is not installable.
        assert_eq!(dl(&f, &asset("RAK.msi", AssetKind::MacosDmg, BODY), dir.path()).await.unwrap_err(), InstallError::DownloadFailed);
        assert_eq!(
            dl(&f, &asset("RAK.zip", AssetKind::WindowsPortable, BODY), dir.path()).await.unwrap_err(),
            InstallError::DownloadFailed
        );
        // The hash must be 64 lowercase hex characters.
        for sha in [
            hex(BODY).to_uppercase(),
            hex(BODY)[..63].to_string(),
            format!("{}g", &hex(BODY)[..63]),
            String::new(),
            format!("{}0", hex(BODY)),
        ] {
            let a = UpdateFile { sha256: sha.clone(), ..msi() };
            assert_eq!(dl(&f, &a, dir.path()).await.unwrap_err(), InstallError::DownloadFailed, "{sha:?}");
        }
        assert_eq!(f.downloads(), 0, "nothing requested");
        assert!(entries(dir.path()).is_empty());
        // Spaces inside a name are fine.
        let ok = asset("Remote Army Knife_1.4.1_universal.dmg", AssetKind::MacosDmg, BODY);
        assert!(dl(&f, &ok, dir.path()).await.is_ok());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn downloaded_file_cannot_be_replaced_while_held() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let f = BytesFetch::new(BODY, &log);
        let (path, held) = dl(&f, &msi(), dir.path()).await.unwrap();
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err(), "no writer while held");
        assert!(std::fs::rename(&path, dir.path().join("moved.msi")).is_err(), "no rename while held");
        assert!(std::fs::remove_file(&path).is_err(), "no delete while held");
        // Readers (msiexec) are fine.
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        drop(held);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
    }

    #[tokio::test]
    async fn cancel_deletes_the_partial_file() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let f = BytesFetch::new(BODY, &log);
        let cancel = AtomicBool::new(false);
        let r =
            download_verified(&f, "https://github.com/x", &msi(), dir.path(), &cancel, |_, _| cancel.store(true, Ordering::SeqCst))
                .await;
        assert_eq!(r.unwrap_err(), InstallError::Cancelled);
        assert!(f.delivered.load(Ordering::SeqCst) < BODY.len() as u64, "stopped early");
        assert!(entries(dir.path()).is_empty());

        // Through the flow: the folder goes too, `busy` is cleared, the vault stays open.
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with(dir.path(), Some(checked(msi())));
        let mut host = FakeHost::new(&log, &state, true);
        host.cancel_on_progress = true;
        let launch = FakeLaunch::new(&log);
        assert_eq!(run_install(&state, &f, &launch, &host, tmp.path()).await.unwrap_err(), InstallError::Cancelled);
        assert!(entries(tmp.path()).is_empty(), "download folder removed");
        assert!(!state.update.lock().unwrap().busy);
        assert!(state.update.lock().unwrap().checked.is_some());
        assert!(state.svc().vault_status().unlocked);
        assert!(!log.lock().unwrap().iter().any(|s| s.starts_with("launch") || s.starts_with("exit")));
    }

    #[tokio::test]
    async fn install_without_check_is_refused() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let state = state_with(&dir.path().join("a"), None);
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, dir.path()).await;
        assert_eq!(r.unwrap_err().code(), "update.not_checked");
        assert!(log.lock().unwrap().is_empty(), "no question, no download");
        assert!(!state.update.lock().unwrap().busy);

        // A link-only release (no file for this PC).
        let state = state_with(
            &dir.path().join("b"),
            Some(Checked { file: None, file_url: None, action: UpdateAction::Link, ..checked(msi()) }),
        );
        let host = FakeHost::new(&log, &state, true);
        let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, dir.path()).await;
        assert_eq!(r.unwrap_err().code(), "update.no_asset");
        assert!(log.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn second_install_while_busy_is_refused() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let state = state_with(dir.path(), Some(checked(msi())));
        state.update.lock().unwrap().busy = true;
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, dir.path()).await;
        assert_eq!(r.unwrap_err().code(), "update.busy");
        assert_eq!(f.downloads(), 0);
        assert!(log.lock().unwrap().is_empty(), "no question either");
        let u = state.update.lock().unwrap();
        assert!(u.busy, "the running installation keeps its flag");
        assert!(u.checked.is_some());
    }

    #[tokio::test]
    async fn install_without_an_unlocked_vault_locks_nothing_and_saves_no_recovery_copy() {
        // The unlock screen offers the update: no vault is open (nothing to lock or save).
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path()).unwrap();
        let state = AppState::new(VaultService::new(dir.path().join("data"), Some(rm_vault::KdfParams::MIN)));
        state.update.lock().unwrap().checked = Some(checked(msi()));
        assert!(!state.svc().vault_status().unlocked);
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        let launch = FakeLaunch::new(&log);
        let steps = run_install(&state, &f, &launch, &host, tmp.path()).await.unwrap();
        assert_eq!(steps, ["confirm", "download", "verify", "launch", "vault_lock", "exit"]);
        assert_eq!(*log.lock().unwrap(), ["confirm", "download", "launch:msi", "exit(recovery=false)"]);
        assert!(!state.svc().vault_status().unlocked);
        assert!(state.svc().settings_get().pending_recovery.is_none(), "no recovery copy without a vault");
    }

    #[tokio::test]
    async fn install_locks_the_vault_before_exit() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with(dir.path(), Some(checked(msi())));
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        // At launch time: the vault is still open, and the file is the verified release.
        let seen = Mutex::new(None);
        let open_at_launch = AtomicBool::new(false);
        let mut launch = FakeLaunch::new(&log);
        launch.at_launch = Box::new(|file| {
            *seen.lock().unwrap() = std::fs::read(file).ok();
            open_at_launch.store(state.svc().vault_status().unlocked, Ordering::SeqCst);
        });
        let steps = run_install(&state, &f, &launch, &host, tmp.path()).await.unwrap();
        drop(launch);
        assert_eq!(steps, ["confirm", "download", "verify", "launch", "vault_lock", "exit"]);
        assert_eq!(*log.lock().unwrap(), ["confirm", "download", "launch:msi", "exit(recovery=true)"]);
        assert_eq!(seen.lock().unwrap().as_deref(), Some(BODY), "the verified file was launched");
        assert!(open_at_launch.load(Ordering::SeqCst), "launched before the lock");
        assert!(!state.svc().vault_status().unlocked, "locked");
        assert!(state.svc().settings_get().pending_recovery.is_some(), "the unsaved change kept as recovery copy");
        assert_eq!(*host.texts.lock().unwrap(), [install_text("1.4.1", Platform::WindowsInstalled, None)]);
        assert_eq!(host.progress.lock().unwrap().last(), Some(&(BODY.len() as u64, BODY.len() as u64)));
        // The file stays for the installer, in a fresh `rak-update-<16 hex>` folder.
        let folders = entries(tmp.path());
        assert_eq!(folders.len(), 1);
        let hexpart = folders[0].strip_prefix("rak-update-").unwrap();
        assert!(hexpart.len() == 16 && hexpart.chars().all(|c| c.is_ascii_hexdigit()), "{hexpart}");

        // A DMG is opened instead (macOS text).
        let log = Log::default();
        let dmg = asset("RAK_1.4.1_universal.dmg", AssetKind::MacosDmg, BODY);
        let state = state_with(&dir.path().join("m"), Some(checked(dmg)));
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await.unwrap();
        assert_eq!(*log.lock().unwrap(), ["confirm", "download", "launch:dmg", "exit(recovery=true)"]);
        assert_eq!(*host.texts.lock().unwrap(), [install_text("1.4.1", Platform::Macos, None)]);

        // Declined: stops before the download; `busy` cleared, the release kept.
        let log = Log::default();
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with(&dir.path().join("d"), Some(checked(msi())));
        let host = FakeHost::new(&log, &state, false);
        let f = BytesFetch::new(BODY, &log);
        assert_eq!(run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await.unwrap_err(), InstallError::Cancelled);
        assert_eq!(*log.lock().unwrap(), ["confirm"]);
        assert!(entries(tmp.path()).is_empty());
        assert!(!state.update.lock().unwrap().busy);
        assert!(state.update.lock().unwrap().checked.is_some());
        assert!(state.svc().vault_status().unlocked);
    }

    #[tokio::test]
    async fn bad_download_or_failed_launch_keeps_the_vault_open() {
        // Wrong bytes: nothing launched, folder removed.
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with(dir.path(), Some(checked(msi())));
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(b"AN INSTALLER OF 31 BYTES LENGTH", &log);
        let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await;
        assert_eq!(r.unwrap_err().code(), "update.checksum");
        assert_eq!(*log.lock().unwrap(), ["confirm", "download"]);
        assert!(entries(tmp.path()).is_empty());
        assert!(!state.update.lock().unwrap().busy);
        assert!(state.svc().vault_status().unlocked);

        // The installer does not start: reported, vault open, no exit, folder removed.
        let log = Log::default();
        let host = FakeHost::new(&log, &state, true);
        let f = BytesFetch::new(BODY, &log);
        let mut launch = FakeLaunch::new(&log);
        launch.fail = true;
        let r = run_install(&state, &f, &launch, &host, tmp.path()).await;
        assert_eq!(r.unwrap_err().code(), "update.launch_failed");
        assert_eq!(*log.lock().unwrap(), ["confirm", "download", "launch:msi"]);
        assert!(entries(tmp.path()).is_empty());
        assert!(!state.update.lock().unwrap().busy);
        assert!(state.svc().vault_status().unlocked);
    }

    #[test]
    fn error_codes() {
        use InstallError::*;
        let codes: Vec<_> =
            [NotChecked, Busy, NoAsset, Cancelled, DownloadFailed, Checksum, LaunchFailed, PageRefused].map(|e| e.code()).into();
        assert_eq!(
            codes,
            [
                "update.not_checked",
                "update.busy",
                "update.no_asset",
                "update.cancelled",
                "update.download_failed",
                "update.checksum",
                "update.launch_failed",
                "input.invalid"
            ]
        );
        assert_eq!(CommandError::from(Checksum).code, "update.checksum");
    }

    #[test]
    fn install_text_is_exact() {
        assert_eq!(
            install_text("1.4.1", Platform::WindowsInstalled, None),
            "RAK 1.4.1 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der \
             Windows-Installer.\n\nInstall RAK 1.4.1? RAK locks the vault, closes all connections and quits; then the Windows \
             installer starts."
        );
        assert_eq!(
            install_text("1.4.1", Platform::Macos, None),
            "RAK 1.4.1 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach öffnet sich die \
             Installationsdatei im Finder. Ziehen Sie Remote Army Knife dann in den Ordner Programme.\n\nInstall RAK 1.4.1? RAK \
             locks the vault, closes all connections and quits; then the installer opens in Finder. Drag Remote Army Knife to \
             Applications."
        );
        assert_eq!(BUTTON_INSTALL, "Installieren / Install");
        assert_eq!(BUTTON_CANCEL, "Abbrechen / Cancel");
        // Hidden characters in the version never reach the dialog.
        assert!(install_text("1.4.1\u{202e}", Platform::WindowsInstalled, None).starts_with("RAK 1.4.1 installieren?"));
    }

    #[test]
    fn install_text_names_the_arch_switch() {
        let base_win = install_text("1.4.1", Platform::WindowsInstalled, None);
        let arm = install_text("1.4.1", Platform::WindowsInstalled, Some(Arch::Arm64));
        assert_eq!(
            arm,
            "RAK 1.4.1 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der \
             Windows-Installer. RAK wechselt dabei auf die native ARM64-Version.\n\nInstall RAK 1.4.1? RAK locks the vault, \
             closes all connections and quits; then the Windows installer starts. RAK switches to the native ARM64 version."
        );
        let x64 = install_text("1.4.1", Platform::WindowsInstalled, Some(Arch::X64));
        assert_eq!(
            x64,
            "RAK 1.4.1 installieren? RAK sperrt den Tresor, trennt alle Verbindungen und beendet sich; danach startet der \
             Windows-Installer. RAK wechselt dabei auf die x64-Version.\n\nInstall RAK 1.4.1? RAK locks the vault, closes \
             all connections and quits; then the Windows installer starts. RAK switches to the x64 version."
        );
        assert_ne!(arm, base_win);
        let mac = install_text("1.4.1", Platform::Macos, Some(Arch::Arm64));
        assert!(mac.contains("Programme. RAK wechselt dabei auf die native ARM64-Version.\n\n"));
        assert!(mac.ends_with("Applications. RAK switches to the native ARM64 version."));
        // An unknown architecture adds nothing.
        assert_eq!(install_text("1.4.1", Platform::WindowsInstalled, Some(Arch::Unknown)), base_win);
    }

    #[tokio::test]
    async fn linux_files_are_never_installed() {
        for (name, kind) in [("RAK_1.4.1_x64.AppImage", AssetKind::LinuxAppImage), ("RAK_1.4.1_x64.deb", AssetKind::LinuxDeb)] {
            assert!(!file_name_ok(name, kind), "{name}");
            assert_eq!(platform_of(kind), None);
            let log = Log::default();
            let dir = tempfile::tempdir().unwrap();
            let f = BytesFetch::new(BODY, &log);
            // Even a remembered "install" result (never made for Linux) is refused before any
            // question or download.
            let state = state_with(&dir.path().join("u"), Some(checked(asset(name, kind, BODY))));
            let host = FakeHost::new(&log, &state, true);
            let tmp = tempfile::tempdir().unwrap();
            let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await;
            assert_eq!(r.unwrap_err(), InstallError::NoAsset);
            assert!(log.lock().unwrap().is_empty());
            assert_eq!(f.downloads(), 0);
        }
    }

    #[tokio::test]
    async fn unknown_kind_is_never_installed() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let f = BytesFetch::new(BODY, &log);
        let unknown = asset("RAK_1.4.1_x64.msi", AssetKind::Unknown, BODY);
        assert_eq!(dl(&f, &unknown, dir.path()).await.unwrap_err(), InstallError::DownloadFailed);
        assert_eq!(f.downloads(), 0);
        // Through the flow: refused before any question or download.
        let tmp = tempfile::tempdir().unwrap();
        let state = state_with(&dir.path().join("u"), Some(checked(unknown)));
        let host = FakeHost::new(&log, &state, true);
        let r = run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await;
        assert_eq!(r.unwrap_err(), InstallError::NoAsset);
        assert!(log.lock().unwrap().is_empty());
        assert!(!state.update.lock().unwrap().busy);
        assert_ne!(platform_of(AssetKind::Unknown), Some(Platform::Macos));
        assert_eq!(platform_of(AssetKind::Unknown), None);
    }

    #[tokio::test]
    async fn switching_cpu_is_named_in_the_question() {
        let log = Log::default();
        let dir = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        // An x64 file is not this build's CPU on ARM64 and vice versa; the other arch is named.
        let other = if super::super::arch::build_arch() == Arch::Arm64 { Arch::X64 } else { Arch::Arm64 };
        let file = UpdateFile { arch: other, ..msi() };
        let state = state_with(dir.path(), Some(checked(file)));
        let host = FakeHost::new(&log, &state, false);
        let f = BytesFetch::new(BODY, &log);
        let _ = run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await;
        assert_eq!(*host.texts.lock().unwrap(), [install_text("1.4.1", Platform::WindowsInstalled, Some(other))]);
        // The build's own CPU adds no sentence.
        let own = UpdateFile { arch: super::super::arch::build_arch(), ..msi() };
        let state = state_with(&dir.path().join("own"), Some(checked(own)));
        let host = FakeHost::new(&log, &state, false);
        let _ = run_install(&state, &f, &FakeLaunch::new(&log), &host, tmp.path()).await;
        assert_eq!(*host.texts.lock().unwrap(), [install_text("1.4.1", Platform::WindowsInstalled, None)]);
    }

    fn old_enough() -> (SystemTime, Duration) {
        (SystemTime::now() + Duration::from_secs(2 * 3600), Duration::from_secs(3600))
    }

    #[test]
    fn cleanup_removes_only_old_rak_update_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let mk = |n: &str| {
            std::fs::create_dir(t.join(n)).unwrap();
            std::fs::write(t.join(n).join("x.msi"), b"x").unwrap();
        };
        mk("rak-update-0123456789abcdef");
        mk("rak-update-89ABCDEF01234567");
        mk("rak-update-0123456789abcde");
        mk("rak-update-0123456789abcdef0");
        mk("other");
        std::fs::write(t.join("rak-update-fedcba9876543210"), b"file").unwrap();

        // Too young: nothing is touched.
        assert_eq!(cleanup_downloads(t, SystemTime::now(), Duration::from_secs(3600)), 0);
        assert!(t.join("rak-update-0123456789abcdef").exists());

        let (now, min_age) = old_enough();
        assert_eq!(cleanup_downloads(t, now, min_age), 1);
        assert!(!t.join("rak-update-0123456789abcdef").exists());
        for kept in [
            "rak-update-89ABCDEF01234567",
            "rak-update-0123456789abcde",
            "rak-update-0123456789abcdef0",
            "other",
            "rak-update-fedcba9876543210",
        ] {
            assert!(t.join(kept).exists(), "{kept}");
        }
        // A missing temp folder is not an error.
        assert_eq!(cleanup_downloads(&t.join("nope"), now, min_age), 0);
    }

    /// A link named like a download folder must never be followed: its target and the
    /// target's content stay, whether the link itself is removed or not.
    fn link_is_not_followed(make_link: impl FnOnce(&Path, &Path) -> bool) {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("precious.txt"), b"keep").unwrap();
        let link = tmp.path().join("rak-update-1111111111111111");
        if !make_link(&link, outside.path()) {
            eprintln!("skipped: link could not be created");
            return;
        }
        let (now, min_age) = old_enough();
        let _ = cleanup_downloads(tmp.path(), now, min_age);
        assert_eq!(std::fs::read(outside.path().join("precious.txt")).unwrap(), b"keep");
        assert!(outside.path().is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_does_not_follow_a_symlink() {
        link_is_not_followed(|link, target| std::os::unix::fs::symlink(target, link).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_does_not_follow_a_symlink() {
        link_is_not_followed(|link, target| std::os::windows::fs::symlink_dir(target, link).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_does_not_follow_a_junction() {
        link_is_not_followed(|link, target| {
            std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .is_ok_and(|o| o.status.success())
        });
    }

    #[test]
    fn open_page_only_for_github() {
        let log = Log::default();
        let launch = FakeLaunch::new(&log);
        assert_eq!(open_page(None, &launch).unwrap_err(), InstallError::NotChecked);
        for page in [
            "https://evil.example/rensda/remote-army-knife/releases/tag/v1.4.1",
            "http://github.com/rensda/remote-army-knife/releases/tag/v1.4.1",
            "https://api.github.com/repos/rensda/remote-army-knife/releases/1",
            "https://github.com.evil.example/x",
            "http://127.0.0.1:8787/x",
            "not a url",
        ] {
            let c = Checked { page_url: page.into(), ..checked(msi()) };
            assert_eq!(open_page(Some(&c), &launch).unwrap_err(), InstallError::PageRefused, "{page}");
        }
        assert!(log.lock().unwrap().is_empty());
        let c = checked(msi());
        open_page(Some(&c), &launch).unwrap();
        assert_eq!(*log.lock().unwrap(), [format!("page:{}", c.page_url)]);
    }
}
