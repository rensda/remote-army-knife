//! Builds the update manifest from the release folders.
//!
//! Layout (`dist` is the `dist-release` folder; `CHANGELOG.md` sits next to it):
//!
//! ```text
//! dist-release/<v>/SHA256SUMS.txt          RAK_<v>_x64_<lang>.msi, RAK_<v>_x64_portable.zip
//! dist-release/<v>-macos/SHA256SUMS-macos.txt   RAK_<v>_universal.dmg
//! ```
//!
//! Every file is re-hashed and compared with its SUMS line before it goes into the
//! manifest. Other SUMS lines (sbom and the like) are skipped; an unknown
//! `.msi`/`.zip`/`.dmg` name is an error.

use anyhow::{anyhow, bail, Context, Result};
use rm_update::{Asset, AssetKind, Manifest, MAX_MANIFEST_BYTES, PRODUCT};
use sha2::{Digest, Sha256};
use std::io::Read as _;
use std::path::Path;

pub const MSI_LANGS: [&str; 5] = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];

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
    let win_dir = dist.join(version);
    let mac_dir = dist.join(format!("{version}-macos"));

    let mut assets = windows_assets(version, &win_dir)?;
    if !windows_only {
        let sums = mac_dir.join("SHA256SUMS-macos.txt");
        if !sums.is_file() {
            bail!(
                "macOS files not found ({}). Build the Mac release first and copy it over, or pass --windows-only",
                sums.display()
            );
        }
        assets.extend(mac_assets(version, &mac_dir)?);
    }

    let (released, notes) = changelog_section(&dist.join("..").join("CHANGELOG.md"), version)?;
    let m = Manifest {
        format: 1,
        product: PRODUCT.to_string(),
        version: version.to_string(),
        released,
        notes,
        assets,
    };
    let size = serde_json::to_vec_pretty(&m)?.len();
    if size > MAX_MANIFEST_BYTES {
        bail!("manifest would be {size} bytes, more than the {MAX_MANIFEST_BYTES} the updater accepts");
    }
    Ok(m)
}

fn windows_assets(version: &str, dir: &Path) -> Result<Vec<Asset>> {
    let sums = dir.join("SHA256SUMS.txt");
    let lines = parse_sums(&sums)?;
    let mut assets: Vec<Asset> = Vec::new();
    let msi_prefix = format!("RAK_{version}_x64_");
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
        } else if [".msi", ".zip", ".dmg"].iter().any(|e| name.ends_with(e)) {
            bail!("unexpected file name in {}: {name}", sums.display());
        } else {
            continue;
        };
        if assets.iter().any(|a| a.name == name) {
            bail!("{name} is listed twice in {}", sums.display());
        }
        assets.push(checked_asset(dir, &name, &hash, kind, lang)?);
    }
    for l in MSI_LANGS {
        if !assets.iter().any(|a| a.lang.as_deref() == Some(l)) {
            bail!("no MSI for {l} in {}", sums.display());
        }
    }
    if !assets.iter().any(|a| a.kind == AssetKind::WindowsPortable) {
        bail!("no portable zip in {}", sums.display());
    }
    Ok(assets)
}

fn mac_assets(version: &str, dir: &Path) -> Result<Vec<Asset>> {
    let sums = dir.join("SHA256SUMS-macos.txt");
    let want = format!("RAK_{version}_universal.dmg");
    let mut assets = Vec::new();
    for (hash, name) in parse_sums(&sums)? {
        if name == want {
            if !assets.is_empty() {
                bail!("{name} is listed twice in {}", sums.display());
            }
            assets.push(checked_asset(dir, &name, &hash, AssetKind::MacosDmg, None)?);
        } else if [".msi", ".zip", ".dmg"].iter().any(|e| name.ends_with(e)) {
            bail!("unexpected file name in {}: {name}", sums.display());
        }
    }
    if assets.is_empty() {
        bail!("{want} is not listed in {}", sums.display());
    }
    Ok(assets)
}

fn checked_asset(
    dir: &Path,
    name: &str,
    listed: &str,
    kind: AssetKind,
    lang: Option<String>,
) -> Result<Asset> {
    let path = dir.join(name);
    let actual = sha256_file(&path)?;
    if actual != listed {
        bail!("{name}: SHA-256 of the file ({actual}) does not match the SUMS line ({listed})");
    }
    Ok(Asset {
        name: name.to_string(),
        kind,
        lang,
        size: std::fs::metadata(&path)?.len(),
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
