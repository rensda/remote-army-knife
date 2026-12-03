//! Verbatim copy of the 1.6.1 update reader: `Manifest`, `Asset`, `AssetKind`, `Platform`,
//! `msi_lang` and `select_asset` from `crates/rm-update/src/lib.rs` at git tag `v1.6.1`.
//!
//! This is what every installed RAK 1.4-1.6 runs. NEVER "update" this copy: its whole
//! purpose is to stay exactly as old releases are, so a test can prove they still read
//! the manifest `rak-sign` writes. Only imports, visibility and `allow(dead_code)` differ.

#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Manifest {
    pub format: u32,
    pub product: String,
    pub version: String,
    pub released: String,
    pub notes: String,
    pub assets: Vec<Asset>,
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

/// Pick the asset to install. `None` for the portable build (link only).
pub(crate) fn select_asset<'a>(
    m: &'a Manifest,
    platform: Platform,
    ui_lang: &str,
) -> Option<&'a Asset> {
    match platform {
        Platform::WindowsPortable => None,
        Platform::Macos => m.assets.iter().find(|a| a.kind == AssetKind::MacosDmg),
        Platform::WindowsInstalled => {
            let want = msi_lang(ui_lang);
            let msis = || m.assets.iter().filter(|a| a.kind == AssetKind::WindowsMsi);
            msis()
                .find(|a| a.lang.as_deref() == Some(want))
                .or_else(|| msis().find(|a| a.lang.as_deref() == Some("en-US")))
        }
    }
}
