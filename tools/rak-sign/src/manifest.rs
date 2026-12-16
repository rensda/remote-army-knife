//! Builds the update manifest from the release folders.
//!
//! Layout (`dist` is the `dist-release` folder; `CHANGELOG.md` sits next to it):
//!
//! ```text
//! dist-release/<v>/SHA256SUMS.txt                 RAK_<v>_x64_<lang>.msi, RAK_<v>_x64_portable.zip
//! dist-release/<v>-arm64/SHA256SUMS-arm64.txt     RAK_<v>_arm64_<lang>.msi, RAK_<v>_arm64_portable.zip
//! dist-release/<v>-macos/SHA256SUMS-macos.txt     RAK_<v>_arm64.dmg
//! dist-release/<v>-linux/SHA256SUMS-linux.txt     RAK_<v>_x64.AppImage, RAK_<v>_x64.deb
//! ```
//!
//! Every file is re-hashed and compared with its SUMS line before it goes into the
//! manifest. Other SUMS lines (sbom and the like) are skipped; an unknown
//! `.msi`/`.zip`/`.dmg`/`.AppImage`/`.deb` name is an error. `--windows-only` skips the
//! macOS and the Linux folder.

use anyhow::{anyhow, bail, Context, Result};
use rm_update::{
    Arch, Asset, AssetKind, File, Manifest, FORMAT, MAX_DOWNLOAD_BYTES, MAX_MANIFEST_BYTES, PRODUCT,
};
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::path::Path;

pub const MSI_LANGS: [&str; 5] = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];

/// Endings of the files the updater offers. A SUMS line with one of them must be a name
/// the builder knows; anything else there (sbom and the like) is skipped.
const PACKAGE_ENDINGS: [&str; 5] = [".msi", ".zip", ".dmg", ".AppImage", ".deb"];

fn is_package(name: &str) -> bool {
    PACKAGE_ENDINGS.iter().any(|e| name.ends_with(e))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn build_manifest(version: &str, dist: &Path, windows_only: bool) -> Result<Manifest> {
    let parsed = semver::Version::parse(version).context("version is not X.Y.Z")?;
    if !parsed.pre.is_empty() || !parsed.build.is_empty() {
        bail!("version must be plain X.Y.Z");
    }
    let x64_dir = dist.join(version);
    let arm_dir = dist.join(format!("{version}-arm64"));
    let mac_dir = dist.join(format!("{version}-macos"));
    let linux_dir = dist.join(format!("{version}-linux"));

    let x64 = windows_files(version, &x64_dir, "SHA256SUMS.txt", Arch::X64, "x64")?;
    let arm_sums = arm_dir.join("SHA256SUMS-arm64.txt");
    if !arm_sums.is_file() {
        bail!(
            "Windows ARM64 files not found ({}). Build the ARM64 release first (release.ps1 -Arch arm64)",
            arm_sums.display()
        );
    }
    let arm = windows_files(
        version,
        &arm_dir,
        "SHA256SUMS-arm64.txt",
        Arch::Arm64,
        "arm64",
    )?;

    // The legacy list (1.4-1.6 readers) is exactly the x64 Windows files in format 1 shape.
    let assets: Vec<Asset> = x64
        .iter()
        .map(|f| Asset {
            name: f.name.clone(),
            kind: f.kind,
            lang: f.lang.clone(),
            size: f.size,
            sha256: f.sha256.clone(),
        })
        .collect();
    let mut files = x64;
    files.extend(arm);
    if !windows_only {
        let sums = mac_dir.join("SHA256SUMS-macos.txt");
        if !sums.is_file() {
            bail!(
                "macOS files not found ({}). Build the Mac release first and copy it over, or pass --windows-only",
                sums.display()
            );
        }
        files.extend(mac_files(version, &mac_dir)?);
        let sums = linux_dir.join("SHA256SUMS-linux.txt");
        if !sums.is_file() {
            bail!(
                "Linux files not found ({}). Build the Linux release first and copy it over, or pass --windows-only",
                sums.display()
            );
        }
        files.extend(linux_files(version, &linux_dir)?);
    }

    let (released, notes) = changelog_section(&dist.join("..").join("CHANGELOG.md"), version)?;
    let m = Manifest {
        format: FORMAT,
        product: PRODUCT.to_string(),
        version: version.to_string(),
        released,
        notes,
        assets,
        files,
    };
    let size = serde_json::to_vec_pretty(&m)?.len();
    if size > MAX_MANIFEST_BYTES {
        bail!("manifest would be {size} bytes, more than the {MAX_MANIFEST_BYTES} the updater accepts");
    }
    Ok(m)
}

/// The legacy `assets` list must hold only x64 Windows files, because 1.4-1.6 readers
/// pick from it without looking at the architecture.
pub fn legacy_assets_ok(m: &Manifest) -> bool {
    let prefix = format!("RAK_{}_x64_", m.version);
    m.assets.iter().all(|a| {
        matches!(a.kind, AssetKind::WindowsMsi | AssetKind::WindowsPortable)
            && a.name.starts_with(&prefix)
    })
}

fn windows_files(
    version: &str,
    dir: &Path,
    sums_name: &str,
    arch: Arch,
    arch_name: &str,
) -> Result<Vec<File>> {
    let sums = dir.join(sums_name);
    let lines = parse_sums(&sums)?;
    let mut files: Vec<File> = Vec::new();
    let msi_prefix = format!("RAK_{version}_{arch_name}_");
    for (hash, name) in lines {
        let (kind, lang) = if let Some(rest) = name
            .strip_prefix(&msi_prefix)
            .and_then(|r| r.strip_suffix(".msi"))
        {
            if !MSI_LANGS.contains(&rest) {
                bail!("unknown installer language in {name}");
            }
            (AssetKind::WindowsMsi, Some(rest.to_string()))
        } else if name == format!("{msi_prefix}portable.zip") {
            (AssetKind::WindowsPortable, None)
        } else if is_package(&name) {
            bail!("unexpected file name in {}: {name}", sums.display());
        } else {
            continue;
        };
        if files.iter().any(|a| a.name == name) {
            bail!("{name} is listed twice in {}", sums.display());
        }
        files.push(checked_file(dir, &name, &hash, kind, arch, lang)?);
    }
    for l in MSI_LANGS {
        if !files.iter().any(|a| a.lang.as_deref() == Some(l)) {
            bail!("no MSI for {l} in {}", sums.display());
        }
    }
    if !files.iter().any(|a| a.kind == AssetKind::WindowsPortable) {
        bail!("no portable zip in {}", sums.display());
    }
    Ok(files)
}

fn mac_files(version: &str, dir: &Path) -> Result<Vec<File>> {
    let sums = dir.join("SHA256SUMS-macos.txt");
    let want = format!("RAK_{version}_arm64.dmg");
    let mut files = Vec::new();
    for (hash, name) in parse_sums(&sums)? {
        if name == want {
            if !files.is_empty() {
                bail!("{name} is listed twice in {}", sums.display());
            }
            files.push(checked_file(
                dir,
                &name,
                &hash,
                AssetKind::MacosDmg,
                Arch::Arm64,
                None,
            )?);
        } else if is_package(&name) {
            bail!("unexpected file name in {}: {name}", sums.display());
        }
    }
    if files.is_empty() {
        bail!("{want} is not listed in {}", sums.display());
    }
    Ok(files)
}

/// The Linux x64 files: exactly one AppImage and one .deb. There is no Linux ARM64 build.
fn linux_files(version: &str, dir: &Path) -> Result<Vec<File>> {
    let sums = dir.join("SHA256SUMS-linux.txt");
    let wanted = [
        (
            format!("RAK_{version}_x64.AppImage"),
            AssetKind::LinuxAppImage,
        ),
        (format!("RAK_{version}_x64.deb"), AssetKind::LinuxDeb),
    ];
    let mut files: Vec<File> = Vec::new();
    for (hash, name) in parse_sums(&sums)? {
        if let Some((_, kind)) = wanted.iter().find(|(w, _)| *w == name) {
            if files.iter().any(|f| f.name == name) {
                bail!("{name} is listed twice in {}", sums.display());
            }
            files.push(checked_file(dir, &name, &hash, *kind, Arch::X64, None)?);
        } else if is_package(&name) {
            bail!("unexpected file name in {}: {name}", sums.display());
        }
    }
    for (want, _) in &wanted {
        if !files.iter().any(|f| f.name == *want) {
            bail!("{want} is not listed in {}", sums.display());
        }
    }
    Ok(files)
}

fn checked_file(
    dir: &Path,
    name: &str,
    listed: &str,
    kind: AssetKind,
    arch: Arch,
    lang: Option<String>,
) -> Result<File> {
    let path = dir.join(name);
    let actual = sha256_file(&path)?;
    if actual != listed {
        bail!("{name}: SHA-256 of the file ({actual}) does not match the SUMS line ({listed})");
    }
    let size = std::fs::metadata(&path)?.len();
    if size > MAX_DOWNLOAD_BYTES {
        bail!("{name} is {size} bytes, more than the {MAX_DOWNLOAD_BYTES} the updater downloads");
    }
    Ok(File {
        name: name.to_string(),
        kind,
        arch,
        lang,
        size,
        sha256: actual,
    })
}

/// `sha256sum` / `shasum -a 256` output: `<64 hex>  <name>` (or `<hex> *<name>`).
fn parse_sums(path: &Path) -> Result<Vec<(String, String)>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, rest) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| anyhow!("bad line in {}: {line}", path.display()))?;
        let name = rest.trim_start().trim_start_matches('*');
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || name.is_empty() {
            bail!("bad line in {}: {line}", path.display());
        }
        if name.contains(['/', '\\']) || name.contains("..") {
            bail!("file name with a path in {}: {name}", path.display());
        }
        out.push((hash.to_ascii_lowercase(), name.to_string()));
    }
    Ok(out)
}

/// Finds `## <version> – <YYYY-MM-DD>` and returns the date and the section body
/// with leading and trailing blank lines trimmed.
fn changelog_section(path: &Path, version: &str) -> Result<(String, String)> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let text = text.replace("\r\n", "\n");
    let mut lines = text.lines();
    let mut released = None;
    for l in lines.by_ref() {
        if let Some(h) = l.strip_prefix("## ") {
            if let Some((v, d)) = h.split_once(" \u{2013} ") {
                if v.trim() == version {
                    released = Some(d.trim().to_string());
                    break;
                }
            }
        }
    }
    let released = released.ok_or_else(|| {
        anyhow!(
            "no heading `## {version} \u{2013} YYYY-MM-DD` in {}",
            path.display()
        )
    })?;
    let b = released.as_bytes();
    let shape_ok = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    if !shape_ok {
        bail!("release date `{released}` in the CHANGELOG is not YYYY-MM-DD");
    }
    let mut body: Vec<&str> = lines.take_while(|l| !l.starts_with("## ")).collect();
    while body.last().is_some_and(|l| l.trim().is_empty()) {
        body.pop();
    }
    let first = body.iter().position(|l| !l.trim().is_empty()).unwrap_or(0);
    Ok((released, body[first..].join("\n")))
}
