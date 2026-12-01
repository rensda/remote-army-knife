//! Update manifest format, signature check, version rule and asset choice.

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub mod keys;

/// Product identifier every manifest must carry.
pub const PRODUCT: &str = "app.rak.remote-army-knife";
pub const MAX_MANIFEST_BYTES: usize = 65536;
pub const MAX_SIG_BYTES: usize = 1024;
pub const MAX_ASSETS: usize = 64;
pub const MAX_DOWNLOAD_BYTES: u64 = 209_715_200;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub format: u32,
    pub product: String,
    pub version: String,
    pub released: String,
    pub notes: String,
    pub assets: Vec<Asset>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Asset {
    pub name: String,
    pub kind: AssetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AssetKind {
    WindowsMsi,
    WindowsPortable,
    MacosDmg,
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum UpdateError {
    #[error("manifest or signature too large")]
    TooLarge,
    #[error("manifest is malformed")]
    Malformed,
    #[error("signature check failed")]
    BadSignature,
    #[error("manifest is for another product")]
    WrongProduct,
    #[error("manifest version does not match the release tag")]
    VersionMismatch,
    #[error("manifest version is not newer than the running version")]
    NotNewer,
}

/// Accepts only `v` + X.Y.Z, with no pre-release or build metadata.
pub fn parse_tag(tag: &str) -> Option<semver::Version> {
    let v = semver::Version::parse(tag.strip_prefix('v')?).ok()?;
    (v.pre.is_empty() && v.build.is_empty()).then_some(v)
}

/// Check size, then the signature over the raw bytes, then parse and apply
/// the product and version rules. Unknown JSON fields are ignored. An
/// all-zero key (unset placeholder) never matches.
pub fn verify_manifest(
    bytes: &[u8],
    sig_b64: &[u8],
    keys: &[[u8; 32]],
    tag: &str,
    running: &semver::Version,
) -> Result<Manifest, UpdateError> {
    if bytes.len() > MAX_MANIFEST_BYTES || sig_b64.len() > MAX_SIG_BYTES {
        return Err(UpdateError::TooLarge);
    }
    let sig_text = std::str::from_utf8(sig_b64).map_err(|_| UpdateError::BadSignature)?;
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(sig_text.trim())
        .map_err(|_| UpdateError::BadSignature)?;
    let sig = Signature::from_slice(&sig_raw).map_err(|_| UpdateError::BadSignature)?;
    let ok = keys
        .iter()
        .filter(|k| **k != [0u8; 32])
        .filter_map(|k| VerifyingKey::from_bytes(k).ok())
        .any(|vk| vk.verify_strict(bytes, &sig).is_ok());
    if !ok {
        return Err(UpdateError::BadSignature);
    }
    let m: Manifest = serde_json::from_slice(bytes).map_err(|_| UpdateError::Malformed)?;
    if m.assets.len() > MAX_ASSETS {
        return Err(UpdateError::TooLarge);
    }
    if m.product != PRODUCT {
        return Err(UpdateError::WrongProduct);
    }
    let tag_v = parse_tag(tag).ok_or(UpdateError::VersionMismatch)?;
    let man_v = semver::Version::parse(&m.version).map_err(|_| UpdateError::Malformed)?;
    if man_v != tag_v {
        return Err(UpdateError::VersionMismatch);
    }
    if man_v <= *running {
        return Err(UpdateError::NotNewer);
    }
    Ok(m)
}

/// Sign the raw manifest bytes; returns the Base64 signature line.
pub fn sign_manifest(bytes: &[u8], key: &SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.sign(bytes).to_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    WindowsInstalled,
    WindowsPortable,
    Macos,
}

/// Map a UI language tag to the MSI language shipped with the release.
pub fn msi_lang(ui_lang: &str) -> &'static str {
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
pub fn select_asset<'a>(m: &'a Manifest, platform: Platform, ui_lang: &str) -> Option<&'a Asset> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key_a() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }
    fn key_b() -> SigningKey {
        SigningKey::from_bytes(&[8u8; 32])
    }
    fn pubs() -> Vec<[u8; 32]> {
        vec![
            key_a().verifying_key().to_bytes(),
            key_b().verifying_key().to_bytes(),
        ]
    }
    fn manifest_json(version: &str) -> String {
        manifest_json_with(version, PRODUCT, 3)
    }
    fn manifest_json_with(version: &str, product: &str, count: usize) -> String {
        let mut assets = vec![
            asset("rak-de-DE.msi", "windows-msi", Some("de-DE")),
            asset("rak-en-US.msi", "windows-msi", Some("en-US")),
            asset("rak.dmg", "macos-dmg", None),
        ];
        for i in 3..count {
            assets.push(asset(&format!("x{i}.msi"), "windows-msi", Some("en-US")));
        }
        format!(
            r#"{{"format":1,"product":"{product}","version":"{version}","released":"2026-12-01","notes":"n","future":true,"assets":[{}]}}"#,
            assets.join(",")
        )
    }
    fn asset(name: &str, kind: &str, lang: Option<&str>) -> String {
        let lang = lang
            .map(|l| format!(r#","lang":"{l}""#))
            .unwrap_or_default();
        format!(
            r#"{{"name":"{name}","kind":"{kind}"{lang},"size":10,"sha256":"{}"}}"#,
            "0".repeat(64)
        )
    }
    fn running(s: &str) -> semver::Version {
        semver::Version::parse(s).unwrap()
    }

    #[test]
    fn verify_accepts_a_newer_signed_manifest_from_either_key() {
        let json = manifest_json("1.4.0");
        for k in [key_a(), key_b()] {
            let sig = sign_manifest(json.as_bytes(), &k);
            let m = verify_manifest(
                json.as_bytes(),
                sig.as_bytes(),
                &pubs(),
                "v1.4.0",
                &running("1.3.0"),
            )
            .unwrap();
            assert_eq!(m.version, "1.4.0");
        }
    }

    #[test]
    fn verify_rejects_tampering_wrong_key_product_and_versions() {
        let json = manifest_json("1.4.0");
        let sig = sign_manifest(json.as_bytes(), &key_a());
        let run = running("1.3.0");

        let mut bad = json.clone().into_bytes();
        bad[5] ^= 1;
        assert_eq!(
            verify_manifest(&bad, sig.as_bytes(), &pubs(), "v1.4.0", &run),
            Err(UpdateError::BadSignature)
        );
        let other = vec![SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes()];
        assert_eq!(
            verify_manifest(json.as_bytes(), sig.as_bytes(), &other, "v1.4.0", &run),
            Err(UpdateError::BadSignature)
        );

        let wp = manifest_json_with("1.4.0", "other", 3);
        let s = sign_manifest(wp.as_bytes(), &key_a());
        assert_eq!(
            verify_manifest(wp.as_bytes(), s.as_bytes(), &pubs(), "v1.4.0", &run),
            Err(UpdateError::WrongProduct)
        );
        assert_eq!(
            verify_manifest(json.as_bytes(), sig.as_bytes(), &pubs(), "v1.4.1", &run),
            Err(UpdateError::VersionMismatch)
        );
        assert_eq!(
            verify_manifest(
                json.as_bytes(),
                sig.as_bytes(),
                &pubs(),
                "v1.4.0",
                &running("1.4.0")
            ),
            Err(UpdateError::NotNewer)
        );
        assert_eq!(
            verify_manifest(
                json.as_bytes(),
                sig.as_bytes(),
                &pubs(),
                "v1.4.0",
                &running("1.5.0")
            ),
            Err(UpdateError::NotNewer)
        );
    }

    #[test]
    fn verify_rejects_oversize_and_malformed() {
        let run = running("1.3.0");
        let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
        let sig = sign_manifest(&big, &key_a());
        assert_eq!(
            verify_manifest(&big, sig.as_bytes(), &pubs(), "v1.4.0", &run),
            Err(UpdateError::TooLarge)
        );

        let many = manifest_json_with("1.4.0", PRODUCT, 65);
        let s = sign_manifest(many.as_bytes(), &key_a());
        assert_eq!(
            verify_manifest(many.as_bytes(), s.as_bytes(), &pubs(), "v1.4.0", &run),
            Err(UpdateError::TooLarge)
        );

        let json = manifest_json("1.4.0");
        let long_sig = vec![b'A'; MAX_SIG_BYTES + 1];
        assert_eq!(
            verify_manifest(json.as_bytes(), &long_sig, &pubs(), "v1.4.0", &run),
            Err(UpdateError::TooLarge)
        );

        let junk = b"not json";
        let s = sign_manifest(junk, &key_a());
        assert_eq!(
            verify_manifest(junk, s.as_bytes(), &pubs(), "v1.4.0", &run),
            Err(UpdateError::Malformed)
        );
        assert_eq!(
            verify_manifest(
                json.as_bytes(),
                b"!!!not base64!!!",
                &pubs(),
                "v1.4.0",
                &run
            ),
            Err(UpdateError::BadSignature)
        );
    }

    /// Forged signature for the small-order zero key: R = identity, s = 0.
    fn forged_zero_key_sig() -> String {
        let mut raw = [0u8; 64];
        raw[0] = 1;
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    #[test]
    fn zero_placeholder_key_never_verifies() {
        let sig = forged_zero_key_sig();
        for patch in 0..16 {
            let json = manifest_json(&format!("1.4.{patch}"));
            assert_eq!(
                verify_manifest(
                    json.as_bytes(),
                    sig.as_bytes(),
                    &[[0u8; 32]],
                    &format!("v1.4.{patch}"),
                    &running("1.3.0")
                ),
                Err(UpdateError::BadSignature),
                "forged signature accepted for 1.4.{patch}"
            );
        }
    }

    #[cfg(not(feature = "update-test"))]
    #[test]
    fn release_build_embeds_the_real_keys() {
        let [release, reserve] = keys::embedded();
        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);
        // The values rak-sign keygen printed on 2026-12-01.
        assert_eq!(b64(&release), "ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU=");
        assert_eq!(b64(&reserve), "zSIXf0X/8CXn42JkVfc9Ea7DVdh9w9BivmZIa1QRyOw=");
        assert_ne!(release, reserve);
        for k in [release, reserve] {
            assert_ne!(k, [0u8; 32]);
            let vk = VerifyingKey::from_bytes(&k).expect("valid curve point");
            assert!(!vk.is_weak(), "small-order key");
        }
    }

    #[cfg(not(feature = "update-test"))]
    #[test]
    fn release_build_rejects_test_and_forged_signatures() {
        let json = manifest_json("1.4.0");
        let test_key_sig = sign_manifest(json.as_bytes(), &key_a());
        for sig in [test_key_sig, forged_zero_key_sig()] {
            assert_eq!(
                verify_manifest(
                    json.as_bytes(),
                    sig.as_bytes(),
                    &keys::embedded(),
                    "v1.4.0",
                    &running("1.3.0")
                ),
                Err(UpdateError::BadSignature)
            );
        }
    }

    #[test]
    fn parse_tag_is_strict() {
        assert_eq!(parse_tag("v1.4.0"), Some(semver::Version::new(1, 4, 0)));
        for t in ["1.4.0", "v1.4", "v1.4.0-rc.1", "v1.4.0+x", "V1.4.0"] {
            assert_eq!(parse_tag(t), None, "{t}");
        }
    }

    #[test]
    fn msi_lang_maps_regions_and_falls_back() {
        for (i, o) in [
            ("de", "de-DE"),
            ("de-AT", "de-DE"),
            ("fr-CH", "fr-FR"),
            ("es", "es-ES"),
            ("it", "it-IT"),
            ("en-GB", "en-US"),
            ("pt", "en-US"),
            ("", "en-US"),
            ("xx-YY", "en-US"),
        ] {
            assert_eq!(msi_lang(i), o, "{i}");
        }
    }

    #[test]
    fn select_asset_per_platform() {
        let json = manifest_json("1.4.0");
        let m: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            select_asset(&m, Platform::WindowsInstalled, "de")
                .unwrap()
                .name,
            "rak-de-DE.msi"
        );
        assert_eq!(
            select_asset(&m, Platform::WindowsInstalled, "pt")
                .unwrap()
                .name,
            "rak-en-US.msi"
        );
        assert_eq!(
            select_asset(&m, Platform::Macos, "de").unwrap().name,
            "rak.dmg"
        );
        assert!(select_asset(&m, Platform::WindowsPortable, "de").is_none());
        let mut no_dmg = m.clone();
        no_dmg.assets.retain(|a| a.kind != AssetKind::MacosDmg);
        assert!(select_asset(&no_dmg, Platform::Macos, "de").is_none());
    }
}
