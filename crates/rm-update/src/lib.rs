//! Update manifest format 2, signature check, version rule and file choice.

// Production code handles errors; tests may unwrap. An `expect` carries the reason it cannot fail.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

#[cfg(feature = "fuzzing")]
pub mod fuzz;
pub mod keys;

/// Product identifier every manifest must carry.
pub const PRODUCT: &str = "app.rak.remote-army-knife";
/// Manifest format this reader understands.
///
/// Stability: later formats must never remove or retype fields of `Manifest`, `Asset` or `File`,
/// only add optional ones (`#[serde(default)]`). A 1.7 client rejects the whole manifest when a
/// required field is missing, even when `format` is above this value, where it should show a link.
pub const FORMAT: u32 = 2;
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
    /// Legacy list for 1.4-1.6 readers.
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub files: Vec<File>,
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
    /// Linux AppImage (since 1.9). Readers up to 1.8 see `Unknown` and skip it.
    #[serde(rename = "linux-appimage")]
    LinuxAppImage,
    /// Linux Debian package (since 1.9). Readers up to 1.8 see `Unknown` and skip it.
    LinuxDeb,
    /// A kind this reader does not know; the selection skips it.
    #[serde(other)]
    Unknown,
}

/// CPU architecture of a release file or of the machine.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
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
pub struct File {
    pub name: String,
    pub kind: AssetKind,
    pub arch: Arch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    pub size: u64,
    pub sha256: String,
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
    // Exactly 88 Base64 characters, optionally followed by one newline.
    let sig_text = match sig_b64.len() {
        88 => sig_b64,
        89 if sig_b64[88] == b'\n' => &sig_b64[..88],
        _ => return Err(UpdateError::BadSignature),
    };
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(sig_text)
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
    if m.format < FORMAT {
        return Err(UpdateError::Malformed);
    }
    if m.assets.len() > MAX_ASSETS || m.files.len() > MAX_ASSETS {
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
    /// Linux, started as an AppImage.
    LinuxAppImage,
    /// Linux, installed from the .deb (or any other way).
    LinuxDeb,
}

impl Platform {
    /// Whether RAK installs the chosen file itself. The portable build and Linux only show
    /// the release page with the signed name and SHA-256 of the chosen file.
    pub fn installs_itself(self) -> bool {
        matches!(self, Platform::WindowsInstalled | Platform::Macos)
    }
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

/// Pick the file for this mode and the machine's native CPU. Only an Arm64
/// machine may fall back to x64 files (they run emulated); an x64 machine
/// never gets an arm64 file. `None` for another format, an unknown CPU, or
/// when nothing fits (the caller then offers the release link only).
pub fn select_file<'a>(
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
        // Never another CPU: there is no emulation to fall back on.
        Platform::LinuxAppImage => of(AssetKind::LinuxAppImage, native).next(),
        Platform::LinuxDeb => of(AssetKind::LinuxDeb, native).next(),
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
        let mut files = vec![
            file("rak-de-DE.msi", "windows-msi", "x64", Some("de-DE")),
            file("rak-en-US.msi", "windows-msi", "x64", Some("en-US")),
            file("rak.dmg", "macos-dmg", "arm64", None),
        ];
        for i in 3..count {
            files.push(file(
                &format!("x{i}.msi"),
                "windows-msi",
                "x64",
                Some("en-US"),
            ));
        }
        manifest_with_files(version, product, 2, &files)
    }
    fn manifest_with_files(version: &str, product: &str, format: u32, files: &[String]) -> String {
        format!(
            r#"{{"format":{format},"product":"{product}","version":"{version}","released":"2026-12-01","notes":"n","future":true,"assets":[{}],"files":[{}]}}"#,
            asset("rak-en-US.msi", "windows-msi", Some("en-US")),
            files.join(",")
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
    fn file(name: &str, kind: &str, arch: &str, lang: Option<&str>) -> String {
        let lang = lang
            .map(|l| format!(r#","lang":"{l}""#))
            .unwrap_or_default();
        format!(
            r#"{{"name":"{name}","kind":"{kind}","arch":"{arch}"{lang},"size":10,"sha256":"{}"}}"#,
            "0".repeat(64)
        )
    }
    fn parse(files: &[String]) -> Manifest {
        serde_json::from_str(&manifest_with_files("1.4.0", PRODUCT, 2, files)).unwrap()
    }
    fn full_set() -> Vec<String> {
        let mut v = Vec::new();
        for arch in ["x64", "arm64"] {
            for l in ["de-DE", "en-US"] {
                v.push(file(
                    &format!("RAK_x_{arch}_{l}.msi"),
                    "windows-msi",
                    arch,
                    Some(l),
                ));
            }
            v.push(file(
                &format!("RAK_x_{arch}_portable.zip"),
                "windows-portable",
                arch,
                None,
            ));
        }
        v.push(file("RAK_x_arm64.dmg", "macos-dmg", "arm64", None));
        v.push(file("RAK_x_x64.AppImage", "linux-appimage", "x64", None));
        v.push(file("RAK_x_x64.deb", "linux-deb", "x64", None));
        v
    }
    fn pick(m: &Manifest, p: Platform, a: Arch, l: &str) -> Option<String> {
        select_file(m, p, a, l).map(|f| f.name.clone())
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
        assert_eq!(
            b64(&release),
            "ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU="
        );
        assert_eq!(
            b64(&reserve),
            "zSIXf0X/8CXn42JkVfc9Ea7DVdh9w9BivmZIa1QRyOw="
        );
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
    fn select_file_by_platform_and_arch() {
        use Platform::*;
        let m = parse(&full_set());
        let n = |s: &str| Some(s.to_string());
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::X64, "de"),
            n("RAK_x_x64_de-DE.msi")
        );
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "de"),
            n("RAK_x_arm64_de-DE.msi")
        );
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "pt"),
            n("RAK_x_arm64_en-US.msi")
        );
        assert_eq!(
            pick(&m, WindowsPortable, Arch::X64, "de"),
            n("RAK_x_x64_portable.zip")
        );
        assert_eq!(
            pick(&m, WindowsPortable, Arch::Arm64, "de"),
            n("RAK_x_arm64_portable.zip")
        );
        assert_eq!(pick(&m, Macos, Arch::Arm64, "de"), n("RAK_x_arm64.dmg"));
        assert_eq!(pick(&m, Macos, Arch::X64, "de"), None);
        assert_eq!(
            pick(&m, LinuxAppImage, Arch::X64, "de"),
            n("RAK_x_x64.AppImage")
        );
        assert_eq!(pick(&m, LinuxDeb, Arch::X64, "de"), n("RAK_x_x64.deb"));
        assert_eq!(
            pick(&m, LinuxAppImage, Arch::Arm64, "de"),
            None,
            "no x64 file for an ARM64 Linux"
        );
        assert_eq!(pick(&m, LinuxDeb, Arch::Arm64, "de"), None);
        for p in [
            WindowsInstalled,
            WindowsPortable,
            Macos,
            LinuxAppImage,
            LinuxDeb,
        ] {
            assert_eq!(pick(&m, p, Arch::Unknown, "de"), None);
        }
    }

    #[test]
    fn arm64_falls_back_to_x64_only_when_no_arm64_file() {
        use Platform::*;
        let no_arm_msi: Vec<String> = full_set()
            .into_iter()
            .filter(|f| !(f.contains("arm64") && f.contains("windows-msi")))
            .collect();
        let m = parse(&no_arm_msi);
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "de").as_deref(),
            Some("RAK_x_x64_de-DE.msi")
        );
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "pt").as_deref(),
            Some("RAK_x_x64_en-US.msi")
        );
        let no_arm_zip: Vec<String> = full_set()
            .into_iter()
            .filter(|f| !(f.contains("arm64") && f.contains("windows-portable")))
            .collect();
        let m = parse(&no_arm_zip);
        assert_eq!(
            pick(&m, WindowsPortable, Arch::Arm64, "de").as_deref(),
            Some("RAK_x_x64_portable.zip")
        );
        // An arm64 MSI exists, but not in the wanted language: no x64 fallback
        // while an arm64 en-US MSI is there.
        let m = parse(&full_set());
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "fr").as_deref(),
            Some("RAK_x_arm64_en-US.msi")
        );
    }

    #[test]
    fn x64_never_gets_arm64_whatever_the_order() {
        use Platform::*;
        let only_arm = vec![
            file("a_de.msi", "windows-msi", "arm64", Some("de-DE")),
            file("a_en.msi", "windows-msi", "arm64", Some("en-US")),
            file("a.zip", "windows-portable", "arm64", None),
        ];
        let m = parse(&only_arm);
        assert_eq!(pick(&m, WindowsInstalled, Arch::X64, "de"), None);
        assert_eq!(pick(&m, WindowsPortable, Arch::X64, "de"), None);
        let mut arm_first = only_arm.clone();
        arm_first.push(file("x_de.msi", "windows-msi", "x64", Some("de-DE")));
        arm_first.push(file("x.zip", "windows-portable", "x64", None));
        let m = parse(&arm_first);
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::X64, "de").as_deref(),
            Some("x_de.msi")
        );
        assert_eq!(pick(&m, WindowsInstalled, Arch::X64, "fr"), None);
        assert_eq!(
            pick(&m, WindowsPortable, Arch::X64, "de").as_deref(),
            Some("x.zip")
        );
    }

    #[test]
    fn unknown_kind_and_arch_are_skipped() {
        use Platform::*;
        let mut files = vec![
            file("x.pkg", "freebsd-pkg", "x64", None),
            file("r.msi", "windows-msi", "riscv64", Some("en-US")),
        ];
        files.extend(full_set());
        let json = manifest_with_files("1.4.0", PRODUCT, 2, &files);
        let sig = sign_manifest(json.as_bytes(), &key_a());
        let m = verify_manifest(
            json.as_bytes(),
            sig.as_bytes(),
            &pubs(),
            "v1.4.0",
            &running("1.3.0"),
        )
        .unwrap();
        assert_eq!(m.files[0].kind, AssetKind::Unknown);
        assert_eq!(m.files[1].arch, Arch::Unknown);
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::X64, "pt").as_deref(),
            Some("RAK_x_x64_en-US.msi")
        );
        assert_eq!(
            pick(&m, WindowsInstalled, Arch::Arm64, "pt").as_deref(),
            Some("RAK_x_arm64_en-US.msi")
        );
    }

    #[test]
    fn format_rules() {
        let run = running("1.3.0");
        let check = |format: u32| {
            let json = manifest_with_files("1.4.0", PRODUCT, format, &full_set());
            let sig = sign_manifest(json.as_bytes(), &key_a());
            verify_manifest(json.as_bytes(), sig.as_bytes(), &pubs(), "v1.4.0", &run)
        };
        assert_eq!(check(1), Err(UpdateError::Malformed));
        assert_eq!(check(0), Err(UpdateError::Malformed));
        assert!(check(2).is_ok());
        let m3 = check(3).unwrap();
        for p in [
            Platform::WindowsInstalled,
            Platform::WindowsPortable,
            Platform::Macos,
            Platform::LinuxAppImage,
            Platform::LinuxDeb,
        ] {
            for a in [Arch::X64, Arch::Arm64] {
                assert_eq!(pick(&m3, p, a, "de"), None);
            }
        }
    }

    #[test]
    fn linux_kinds_have_stable_names_and_only_windows_and_mac_install() {
        assert_eq!(
            serde_json::to_value(AssetKind::LinuxAppImage).unwrap(),
            "linux-appimage"
        );
        assert_eq!(
            serde_json::to_value(AssetKind::LinuxDeb).unwrap(),
            "linux-deb"
        );
        let k: AssetKind = serde_json::from_str("\"linux-appimage\"").unwrap();
        assert_eq!(k, AssetKind::LinuxAppImage);
        assert!(Platform::WindowsInstalled.installs_itself());
        assert!(Platform::Macos.installs_itself());
        for p in [
            Platform::WindowsPortable,
            Platform::LinuxAppImage,
            Platform::LinuxDeb,
        ] {
            assert!(!p.installs_itself(), "{p:?}");
        }
    }

    #[test]
    fn signature_text_is_strict() {
        let json = manifest_json("1.4.0");
        let run = running("1.3.0");
        let sig = sign_manifest(json.as_bytes(), &key_a());
        assert_eq!(sig.len(), 88);
        let v = |s: &str| verify_manifest(json.as_bytes(), s.as_bytes(), &pubs(), "v1.4.0", &run);
        assert!(v(&sig).is_ok());
        assert!(v(&format!("{sig}\n")).is_ok());
        for bad in [
            format!("{sig}\r\n"),
            format!("{sig}\n\n"),
            format!("{sig} "),
            format!(" {sig}"),
            format!("{sig}\r"),
            sig[..87].to_string(),
            format!("{sig}A"),
        ] {
            assert_eq!(v(&bad), Err(UpdateError::BadSignature), "{bad:?}");
        }
    }

    #[test]
    fn too_many_files_is_too_large() {
        let files: Vec<String> = (0..65)
            .map(|i| file(&format!("f{i}.msi"), "windows-msi", "x64", Some("en-US")))
            .collect();
        let json = manifest_with_files("1.4.0", PRODUCT, 2, &files);
        let sig = sign_manifest(json.as_bytes(), &key_a());
        assert_eq!(
            verify_manifest(
                json.as_bytes(),
                sig.as_bytes(),
                &pubs(),
                "v1.4.0",
                &running("1.3.0")
            ),
            Err(UpdateError::TooLarge)
        );
    }

    #[test]
    fn too_many_legacy_assets_is_too_large() {
        let assets: Vec<String> = (0..65)
            .map(|i| asset(&format!("a{i}.msi"), "windows-msi", Some("en-US")))
            .collect();
        let files = [file("f.msi", "windows-msi", "x64", Some("en-US"))];
        let json = format!(
            r#"{{"format":2,"product":"{PRODUCT}","version":"1.4.0","released":"2026-12-01","notes":"n","assets":[{}],"files":[{}]}}"#,
            assets.join(","),
            files.join(",")
        );
        let sig = sign_manifest(json.as_bytes(), &key_a());
        assert_eq!(
            verify_manifest(
                json.as_bytes(),
                sig.as_bytes(),
                &pubs(),
                "v1.4.0",
                &running("1.3.0")
            ),
            Err(UpdateError::TooLarge)
        );
    }
}
