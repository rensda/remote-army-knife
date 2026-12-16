//! Fuzzing entry points (feature `fuzzing`) for the update manifest: what a release on
//! GitHub (or anyone who can answer in its place) hands to `verify_manifest`. None of this
//! is part of the normal build.

use std::hint::black_box;

use ed25519_dalek::SigningKey;

use crate::{
    msi_lang, parse_tag, select_file, sign_manifest, verify_manifest, Arch, Platform, FORMAT,
};

/// Seed of the fixed fuzzing key; its public half is the only key the signed path accepts.
const SEED: [u8; 32] = [0x5a; 32];
/// The running version the signed path compares with.
const RUNNING: semver::Version = semver::Version::new(1, 0, 0);

/// `data` is the manifest file.
///
/// 1. As is, with its first bytes as the signature file: size, signature line format and
///    Base64 checks on hostile input.
/// 2. Signed with a fixed key, so every input gets past the signature and reaches the JSON
///    reader, the format, count, product and version rules; the tag is `v` + the manifest's
///    own version when it has one, so the newer-than check is reached too. An accepted
///    manifest then goes through the file choice for every platform, CPU and a few languages.
pub fn manifest(data: &[u8]) {
    let key = SigningKey::from_bytes(&SEED);
    let keys = [key.verifying_key().to_bytes(), [0; 32]];

    let sig = &data[..data.len().min(89)];
    let _ = black_box(verify_manifest(data, sig, &keys, "v1.2.3", &RUNNING));

    let sig = sign_manifest(data, &key);
    let tag = serde_json::from_slice::<serde_json::Value>(data)
        .ok()
        .and_then(|v| v.get("version")?.as_str().map(|s| format!("v{s}")))
        .unwrap_or_else(|| "v1.0.1".to_owned());
    let _ = black_box(parse_tag(&tag));
    // With and without the newline the signing tool writes.
    let _ = black_box(verify_manifest(
        data,
        format!("{sig}\n").as_bytes(),
        &keys,
        &tag,
        &RUNNING,
    ));
    let Ok(m) = verify_manifest(data, sig.as_bytes(), &keys, &tag, &RUNNING) else {
        return;
    };
    assert!(m.format >= FORMAT, "accepted an old format");
    for platform in [
        Platform::WindowsInstalled,
        Platform::WindowsPortable,
        Platform::Macos,
    ] {
        for native in [Arch::X64, Arch::Arm64, Arch::Unknown] {
            for lang in ["de-DE", "en", "", "\u{fe0f}x_Y"] {
                let Some(f) = select_file(&m, platform, native, lang) else {
                    continue;
                };
                // An x64 machine never gets a file for another CPU; nothing picks an unknown one.
                assert!(f.arch != Arch::Unknown, "picked a file for an unknown CPU");
                if native == Arch::X64 {
                    assert_eq!(f.arch, Arch::X64, "x64 machine got a file for another CPU");
                }
                black_box(msi_lang(f.lang.as_deref().unwrap_or("")));
            }
        }
    }
}

/// Seeds: a full valid format 2 manifest, a minimal one, a future format with unknown fields
/// and kinds, and a signature file on its own.
pub fn seeds_manifest() -> Vec<Vec<u8>> {
    let mut files = Vec::new();
    for arch in ["x64", "arm64"] {
        for lang in ["de-DE", "en-US", "es-ES", "fr-FR", "it-IT"] {
            files.push(format!(
                r#"{{"name":"RAK_1.9.0_{arch}_{lang}.msi","kind":"windows-msi","arch":"{arch}","lang":"{lang}","size":12345678,"sha256":"{}"}}"#,
                "ab".repeat(32)
            ));
        }
        files.push(format!(
            r#"{{"name":"RAK_1.9.0_{arch}_portable.zip","kind":"windows-portable","arch":"{arch}","size":9876543,"sha256":"{}"}}"#,
            "cd".repeat(32)
        ));
    }
    files.push(format!(
        r#"{{"name":"RAK_1.9.0_arm64.dmg","kind":"macos-dmg","arch":"arm64","size":11111111,"sha256":"{}"}}"#,
        "ef".repeat(32)
    ));
    let legacy = format!(
        r#"{{"name":"RAK_1.9.0_x64_en-US.msi","kind":"windows-msi","lang":"en-US","size":12345678,"sha256":"{}"}}"#,
        "ab".repeat(32)
    );
    let full = format!(
        "{{\n  \"format\": 2,\n  \"product\": \"{}\",\n  \"version\": \"1.9.0\",\n  \"released\": \"2026-12-16\",\n  \"notes\": \"Fixes \\u00e4 and more\",\n  \"assets\": [{legacy}],\n  \"files\": [{}]\n}}\n",
        crate::PRODUCT,
        files.join(",\n    ")
    );
    let minimal = format!(
        r#"{{"format":2,"product":"{}","version":"1.0.1","released":"","notes":""}}"#,
        crate::PRODUCT
    );
    let future = format!(
        r#"{{"format":3,"product":"{}","version":"2.0.0","released":"2027-01-01","notes":"n","files":[{{"name":"x","kind":"linux-appimage","arch":"riscv64","size":1,"sha256":"00","extra":[1,{{"a":null}}]}}],"new":true}}"#,
        crate::PRODUCT
    );
    let sig = sign_manifest(full.as_bytes(), &SigningKey::from_bytes(&SEED)) + "\n";
    vec![
        full.into_bytes(),
        minimal.into_bytes(),
        future.into_bytes(),
        sig.into_bytes(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_reach_the_file_choice() {
        let key = SigningKey::from_bytes(&SEED);
        let keys = [key.verifying_key().to_bytes()];
        let seeds = seeds_manifest();
        for (seed, tag) in seeds.iter().zip(["v1.9.0", "v1.0.1", "v2.0.0"]) {
            let sig = sign_manifest(seed, &key);
            let m = verify_manifest(seed, sig.as_bytes(), &keys, tag, &RUNNING)
                .expect("seed is accepted");
            let _ = m;
        }
        let m = verify_manifest(&seeds[0], &seeds[3], &keys, "v1.9.0", &RUNNING).unwrap();
        assert!(select_file(&m, Platform::WindowsInstalled, Arch::Arm64, "de").is_some());
        for s in &seeds {
            manifest(s);
        }
    }
}
