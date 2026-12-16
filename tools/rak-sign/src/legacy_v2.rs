//! Verbatim copy of the 1.7/1.8 update reader: `FORMAT`, `Manifest`, `Asset`, `AssetKind`,
//! `Arch`, `File`, `Platform`, `msi_lang` and `select_file` from `crates/rm-update/src/lib.rs`
//! at git tag `v1.8.1` (identical in v1.7.0 to v1.8.1).
//!
//! This is what every installed RAK 1.7-1.8 runs. NEVER "update" this copy: its whole
//! purpose is to stay exactly as old releases are, so a test can prove they still read
//! the manifest `rak-sign` writes and never pick a file kind they do not know (the Linux
//! files since 1.9). Only imports, visibility, doc comments and `allow(dead_code)` differ.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};

pub(crate) const FORMAT: u32 = 2;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Manifest {
    pub format: u32,
    pub product: String,
    pub version: String,
    pub released: String,
    pub notes: String,
    /// Legacy list for 1.4-1.6 readers.
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub files: Vec<File>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Asset {
    pub name: String,
    pub kind: AssetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum AssetKind {
    WindowsMsi,
    WindowsPortable,
    MacosDmg,
    /// A kind this reader does not know; the selection skips it.
    #[serde(other)]
    Unknown,
}

/// CPU architecture of a release file or of the machine.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Arch {
    X64,
    Arm64,
    /// An architecture this reader does not know; the selection skips it.
    #[serde(other)]
    Unknown,
}

/// One release file with its architecture (format 2 `files` list).
///
/// Stability: never remove or retype these fields in later formats, only add optional ones
/// (`#[serde(default)]`); a 1.7 client rejects the whole manifest when a required field is
/// missing, even when `format` is above 2, where it should show a link.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct File {
    pub name: String,
    pub kind: AssetKind,
    pub arch: Arch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    WindowsInstalled,
    WindowsPortable,
    Macos,
}

/// Map a UI language tag to the MSI language shipped with the release.
pub(crate) fn msi_lang(ui_lang: &str) -> &'static str {
    let primary = ui_lang
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match primary.as_str() {
        "de" => "de-DE",
        "fr" => "fr-FR",
        "es" => "es-ES",
        "it" => "it-IT",
        _ => "en-US",
    }
}

/// Pick the file for this mode and the machine's native CPU. Only an Arm64
/// machine may fall back to x64 files (they run emulated); an x64 machine
/// never gets an arm64 file. `None` for another format, an unknown CPU, or
/// when nothing fits (the caller then offers the release link only).
pub(crate) fn select_file<'a>(
    m: &'a Manifest,
    platform: Platform,
    native: Arch,
    ui_lang: &str,
) -> Option<&'a File> {
    if m.format != FORMAT || native == Arch::Unknown {
        return None;
    }
    let of = |kind: AssetKind, arch: Arch| {
        m.files
            .iter()
            .filter(move |f| f.kind == kind && f.arch == arch)
    };
    let msi = |arch: Arch| {
        let want = msi_lang(ui_lang);
        of(AssetKind::WindowsMsi, arch)
            .find(|f| f.lang.as_deref() == Some(want))
            .or_else(|| {
                of(AssetKind::WindowsMsi, arch).find(|f| f.lang.as_deref() == Some("en-US"))
            })
    };
    match platform {
        Platform::Macos => of(AssetKind::MacosDmg, native).next(),
        Platform::WindowsPortable => of(AssetKind::WindowsPortable, native).next().or_else(|| {
            (native == Arch::Arm64)
                .then(|| of(AssetKind::WindowsPortable, Arch::X64).next())
                .flatten()
        }),
        Platform::WindowsInstalled => {
            let has_native = of(AssetKind::WindowsMsi, native).next().is_some();
            if has_native {
                msi(native)
            } else if native == Arch::Arm64 {
                msi(Arch::X64)
            } else {
                None
            }
        }
    }
}
