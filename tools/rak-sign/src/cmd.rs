//! The three subcommands.

use crate::keyfile::{Kdf, KeyFile, KEY_NAMES};
use crate::manifest::{build_manifest, legacy_assets_ok, sha256_file};
use crate::prompt::Prompt;
use anyhow::{anyhow, bail, Context, Result};
use rm_update::{sign_manifest, verify_manifest, AssetKind, Manifest};
use std::path::{Path, PathBuf};
pub struct SignOpts {
    pub version: String,
    pub key: PathBuf,
    pub dist: PathBuf,
    pub windows_only: bool,
    pub allow_unembedded: bool,
}

const MANIFEST_NAME: &str = "update-manifest.json";
const SIG_NAME: &str = "update-manifest.json.sig";
pub const MIN_PASSWORD_CHARS: usize = 12;

/// DECISION: the public keys the updater trusts come from `rm_update::keys`, the same
/// constants the RAK core compiles in (`src-tauri` re-exports that module). So rak-sign
/// can never disagree with the app about which keys are embedded.
pub fn embedded_public_keys() -> Vec<[u8; 32]> {
    rm_update::keys::embedded().to_vec()
}

pub fn keygen(name: &str, out: &Path, p: &mut dyn Prompt, kdf: Kdf) -> Result<()> {
    if !KEY_NAMES.contains(&name) {
        bail!("--name must be `release` or `reserve`");
    }
    if out.exists() {
        bail!(
            "{} already exists; refusing to overwrite a key",
            out.display()
        );
    }
    let pw = p.password("Neues Passwort fuer den Schluessel")?;
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        bail!("password must have at least {MIN_PASSWORD_CHARS} characters");
    }
    let again = p.password("Passwort wiederholen")?;
    if *pw != *again {
        bail!("the two passwords differ");
    }
    let kf = KeyFile::create(name, &pw, kdf)?;
    kf.save_new(out)?;
    let public = kf.public_bytes()?;
    println!("Key `{name}` written to {}", out.display());
    println!("Public key (Base64): {}", kf.public);
    println!("Public key (Rust):   {public:?}");
    println!("Back up the key file AND remember the password; without both the key is lost.");
    Ok(())
}

pub fn sign(o: &SignOpts, p: &mut dyn Prompt) -> Result<()> {
    // Everything that can be checked without the password is checked first.
    let m = build_manifest(&o.version, &o.dist, o.windows_only)?;
    sign_built(o, &m, p)
}

/// The rest of `sign`, for an already built manifest (split out so tests can feed one the
/// builder would never produce).
fn sign_built(o: &SignOpts, m: &Manifest, p: &mut dyn Prompt) -> Result<()> {
    let tag = format!("v{}", o.version);
    if !legacy_assets_ok(m) {
        bail!("the legacy `assets` list must hold only x64 Windows files; nothing signed");
    }
    if let Some(dmg) = m.files.iter().find(|a| a.kind == AssetKind::MacosDmg) {
        let q = format!(
            "{}\n  SHA-256: {}\nStimmt dieser Wert mit der Zeile \u{201e}DMG SHA-256\u{201c} im Log des Jobs build-macos des Release-Laufs überein? (ja/nein)",
            dmg.name, dmg.sha256
        );
        if !p.confirm(&q) {
            bail!("DMG hash not confirmed; nothing signed");
        }
    }
    let kf = KeyFile::load(&o.key)?;
    let pw = p.password(&format!("Passwort fuer den Schluessel `{}`", kf.name))?;
    let sk = kf.unlock(&pw)?;

    let mut bytes = serde_json::to_vec_pretty(m)?;
    bytes.push(b'\n');
    let sig = sign_manifest(&bytes, &sk);

    // Immediate self-verification, exactly as the updater will do it.
    let own = sk.verifying_key().to_bytes();
    let running = semver::Version::new(0, 0, 0);
    verify_manifest(&bytes, sig.as_bytes(), &[own], &tag, &running)
        .map_err(|e| anyhow!("self-check against the key's own public key failed: {e}"))?;
    match verify_manifest(&bytes, sig.as_bytes(), &embedded_public_keys(), &tag, &running) {
        Ok(_) => {}
        Err(e) if o.allow_unembedded => eprintln!(
            "WARNING: this key is not embedded in RAK ({e}); installed copies will reject this manifest."
        ),
        Err(e) => bail!(
            "this key is not embedded in RAK ({e}); the updater would reject the manifest. Nothing written. (Test builds only: --allow-unembedded)"
        ),
    }

    let dir = o.dist.join(&o.version);
    let (mp, sp) = (dir.join(MANIFEST_NAME), dir.join(SIG_NAME));
    let sig_line = format!("{sig}\n");
    write_atomic(
        &dir,
        &[(MANIFEST_NAME, &bytes), (SIG_NAME, sig_line.as_bytes())],
    )?;
    println!("Wrote {} and {}", mp.display(), sp.display());
    Ok(())
}

/// Writes all `files` into `dir` so that either all of them exist afterwards or none of
/// the ones this call touched: each goes to `<name>.tmp` first (`create_new`, so a stale
/// `.tmp` from a crash is reported, never overwritten or deleted), then they are renamed
/// in order. On any failure every `.tmp` and every already renamed target of this call is
/// removed.
fn write_atomic(dir: &Path, files: &[(&str, &[u8])]) -> Result<()> {
    use std::io::Write as _;
    let mut tmps: Vec<PathBuf> = Vec::new();
    let mut renamed: Vec<PathBuf> = Vec::new();
    let mut run = || -> Result<()> {
        for (name, data) in files {
            let tmp = dir.join(format!("{name}.tmp"));
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .with_context(|| {
                    format!(
                        "cannot create {} (a leftover from an earlier run? remove it)",
                        tmp.display()
                    )
                })?;
            tmps.push(tmp.clone());
            f.write_all(data)
                .and_then(|()| f.sync_all())
                .with_context(|| format!("cannot write {}", tmp.display()))?;
        }
        for ((name, _), tmp) in files.iter().zip(&tmps) {
            let target = dir.join(name);
            std::fs::rename(tmp, &target)
                .with_context(|| format!("cannot write {}", target.display()))?;
            renamed.push(target);
        }
        Ok(())
    };
    let result = run();
    if result.is_err() {
        for t in tmps.iter().chain(&renamed) {
            let _ = std::fs::remove_file(t);
        }
    }
    result
}

/// Check a release folder as the updater will: signature against the embedded keys,
/// then every listed file that is present against its size and SHA-256.
pub fn verify(dir: &Path, tag: &str) -> Result<()> {
    let bytes = std::fs::read(dir.join(MANIFEST_NAME)).context("cannot read manifest")?;
    let sig = std::fs::read(dir.join(SIG_NAME)).context("cannot read signature")?;
    let running = semver::Version::new(0, 0, 0);
    let m = verify_manifest(&bytes, &sig, &embedded_public_keys(), tag, &running)
        .map_err(|e| anyhow!("manifest rejected: {e}"))?;
    for a in &m.files {
        let path = dir.join(&a.name);
        if !path.is_file() {
            println!("  {}: not in this folder, not checked", a.name);
            continue;
        }
        if std::fs::metadata(&path)?.len() != a.size || sha256_file(&path)? != a.sha256 {
            bail!("{} does not match the manifest", a.name);
        }
        println!("  {}: ok", a.name);
    }
    println!("Manifest for {} is signed and valid.", m.version);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompt::Scripted;
    use rm_update::{verify_manifest, Arch, AssetKind};
    use sha2::{Digest, Sha256};
    use std::fs;

    const FAST: Kdf = Kdf {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    const LANGS: [&str; 5] = ["en-US", "de-DE", "fr-FR", "es-ES", "it-IT"];
    const PW: &str = "correct horse battery";

    fn sha(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    struct Fx {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        key: PathBuf,
        dmg_sha: String,
    }

    impl Fx {
        fn dist(&self) -> PathBuf {
            self.root.join("dist-release")
        }
        fn out(&self) -> PathBuf {
            self.dist().join("9.9.9")
        }
        fn opts(&self, windows_only: bool) -> SignOpts {
            SignOpts {
                version: "9.9.9".into(),
                key: self.key.clone(),
                dist: self.dist(),
                windows_only,
                allow_unembedded: true,
            }
        }
    }

    /// Writes fake release files plus a SUMS file into `dir`; returns the SUMS text.
    fn write_release(dir: &Path, names: &[String], sums_name: &str) {
        fs::create_dir_all(dir).unwrap();
        let mut sums = String::new();
        for n in names {
            let bytes = format!("content of {n}").into_bytes();
            fs::write(dir.join(n), &bytes).unwrap();
            sums += &format!("{}  {n}\n", sha(&bytes));
        }
        let sbom = format!("sbom-{sums_name}.json");
        fs::write(dir.join(&sbom), b"{}").unwrap();
        sums += &format!("{}  {sbom}\n", sha(b"{}"));
        fs::write(dir.join(sums_name), sums).unwrap();
    }

    fn win_names(arch: &str) -> Vec<String> {
        let mut names: Vec<String> = LANGS
            .iter()
            .map(|l| format!("RAK_9.9.9_{arch}_{l}.msi"))
            .collect();
        names.push(format!("RAK_9.9.9_{arch}_portable.zip"));
        names
    }

    fn fixture(with_mac: bool) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let d = root.join("dist-release");
        write_release(&d.join("9.9.9"), &win_names("x64"), "SHA256SUMS.txt");
        write_release(
            &d.join("9.9.9-arm64"),
            &win_names("arm64"),
            "SHA256SUMS-arm64.txt",
        );
        let dmg = b"content of RAK_9.9.9_arm64.dmg".to_vec();
        let dmg_sha = sha(&dmg);
        if with_mac {
            write_release(
                &d.join("9.9.9-macos"),
                &["RAK_9.9.9_arm64.dmg".to_string()],
                "SHA256SUMS-macos.txt",
            );
        }
        fs::write(
            root.join("CHANGELOG.md"),
            "# Changelog\n\n## 9.9.9 \u{2013} 2026-12-15\n\nFirst line.\nSecond line.\n\n## 9.9.8 \u{2013} 2026-12-01\n\nOld.\n",
        )
        .unwrap();
        let key = root.join("key.enc");
        keygen("release", &key, &mut Scripted::new(&[PW, PW], true), FAST).unwrap();
        Fx {
            _tmp: tmp,
            root,
            key,
            dmg_sha,
        }
    }

    fn pubkey(f: &Fx) -> [u8; 32] {
        KeyFile::load(&f.key).unwrap().public_bytes().unwrap()
    }

    #[test]
    fn keygen_then_sign_then_verify_round_trips() {
        let f = fixture(true);
        let mut p = Scripted::new(&[PW], true);
        sign(&f.opts(false), &mut p).unwrap();

        let bytes = fs::read(f.out().join("update-manifest.json")).unwrap();
        let sig = fs::read(f.out().join("update-manifest.json.sig")).unwrap();
        let m = verify_manifest(
            &bytes,
            &sig,
            &[pubkey(&f)],
            "v9.9.9",
            &semver::Version::new(9, 9, 8),
        )
        .unwrap();
        assert_eq!(m.format, 2);
        assert_eq!(m.assets.len(), 6);
        assert_eq!(m.files.len(), 13);
        assert_eq!(m.released, "2026-12-15");
        assert_eq!(m.notes, "First line.\nSecond line.");
        let arm_msis: Vec<_> = m
            .files
            .iter()
            .filter(|f| f.kind == AssetKind::WindowsMsi && f.arch == Arch::Arm64)
            .collect();
        assert_eq!(arm_msis.len(), 5);
        for l in LANGS {
            let f = arm_msis
                .iter()
                .find(|f| f.lang.as_deref() == Some(l))
                .unwrap_or_else(|| panic!("no arm64 MSI for {l}"));
            assert_eq!(f.name, format!("RAK_9.9.9_arm64_{l}.msi"));
        }
        let arm_zip = m
            .files
            .iter()
            .find(|f| f.kind == AssetKind::WindowsPortable && f.arch == Arch::Arm64)
            .unwrap();
        assert_eq!(arm_zip.name, "RAK_9.9.9_arm64_portable.zip");
        let dmgs: Vec<_> = m
            .files
            .iter()
            .filter(|f| f.kind == AssetKind::MacosDmg)
            .collect();
        assert_eq!(dmgs.len(), 1);
        assert_eq!(dmgs[0].arch, Arch::Arm64);
        assert_eq!(dmgs[0].name, "RAK_9.9.9_arm64.dmg");
        assert_eq!(dmgs[0].sha256, f.dmg_sha);
        assert_eq!(dmgs[0].size, 30);
        assert!(bytes.ends_with(b"\n"));
        // the verify subcommand uses the embedded release keys, not the test keys signed with here
        assert!(verify(&f.out(), "v9.9.9").is_err());
    }

    #[test]
    fn wrong_password_signs_nothing() {
        let f = fixture(true);
        let mut p = Scripted::new(&["definitely not it"], true);
        assert!(sign(&f.opts(false), &mut p).is_err());
        assert!(!f.out().join("update-manifest.json").exists());
        assert!(!f.out().join("update-manifest.json.sig").exists());
    }

    #[test]
    fn hash_confirm_no_signs_nothing() {
        let f = fixture(true);
        let mut p = Scripted::new(&[PW], false);
        assert!(sign(&f.opts(false), &mut p).is_err());
        assert!(p.questions.iter().any(|q| q.contains(&f.dmg_sha)));
        assert!(p
            .questions
            .iter()
            .any(|q| q.contains("\u{201e}DMG SHA-256\u{201c}")));
        assert!(!f.out().join("update-manifest.json").exists());
        assert!(!f.out().join("update-manifest.json.sig").exists());
    }

    #[test]
    fn missing_mac_files_needs_windows_only() {
        let f = fixture(false);
        let err = build_manifest("9.9.9", &f.dist(), false).unwrap_err();
        assert!(format!("{err:#}").contains("--windows-only"), "{err:#}");
        let m = build_manifest("9.9.9", &f.dist(), true).unwrap();
        assert_eq!(m.assets.len(), 6);
        assert_eq!(m.files.len(), 12);
        let mut p = Scripted::new(&[PW], true);
        sign(&f.opts(true), &mut p).unwrap();
        assert!(p.questions.is_empty(), "no DMG, nothing to confirm");
        assert!(f.out().join("update-manifest.json.sig").exists());
    }

    #[test]
    fn sbom_and_sums_files_are_not_assets() {
        let f = fixture(true);
        let m = build_manifest("9.9.9", &f.dist(), false).unwrap();
        for a in m
            .files
            .iter()
            .map(|f| &f.name)
            .chain(m.assets.iter().map(|a| &a.name))
        {
            assert!(!a.starts_with("sbom"), "{a}");
            assert!(!a.starts_with("SHA256SUMS"), "{a}");
        }
        assert_eq!(m.files.len(), 13);
    }

    #[test]
    fn sums_mismatch_is_refused() {
        let f = fixture(true);
        fs::write(f.out().join("RAK_9.9.9_x64_de-DE.msi"), b"tampered").unwrap();
        let err = build_manifest("9.9.9", &f.dist(), false).unwrap_err();
        assert!(
            format!("{err:#}").contains("RAK_9.9.9_x64_de-DE.msi"),
            "{err:#}"
        );
        let mut p = Scripted::new(&[PW], true);
        assert!(sign(&f.opts(false), &mut p).is_err());
        assert!(!f.out().join("update-manifest.json").exists());
    }

    #[test]
    fn unknown_installer_name_is_an_error() {
        let f = fixture(true);
        let sums = f.out().join("SHA256SUMS.txt");
        let mut s = fs::read_to_string(&sums).unwrap();
        s += &format!("{}  RAK_9.9.9_x64_xx-XX.msi\n", sha(b"x"));
        fs::write(&sums, s).unwrap();
        fs::write(f.out().join("RAK_9.9.9_x64_xx-XX.msi"), b"x").unwrap();
        assert!(build_manifest("9.9.9", &f.dist(), false).is_err());
    }

    #[test]
    fn missing_arm64_folder_is_an_error() {
        let f = fixture(true);
        fs::remove_dir_all(f.dist().join("9.9.9-arm64")).unwrap();
        for windows_only in [false, true] {
            let err = build_manifest("9.9.9", &f.dist(), windows_only).unwrap_err();
            assert!(format!("{err:#}").contains("ARM64"), "{err:#}");
        }
        let mut p = Scripted::new(&[PW], true);
        assert!(sign(&f.opts(false), &mut p).is_err());
        assert!(!f.out().join("update-manifest.json").exists());
    }

    #[test]
    fn universal_dmg_is_an_error() {
        let f = fixture(true);
        let mac = f.dist().join("9.9.9-macos");
        fs::write(mac.join("RAK_9.9.9_universal.dmg"), b"u").unwrap();
        let sums = mac.join("SHA256SUMS-macos.txt");
        let mut s = fs::read_to_string(&sums).unwrap();
        s += &format!("{}  RAK_9.9.9_universal.dmg\n", sha(b"u"));
        fs::write(&sums, s).unwrap();
        let err = build_manifest("9.9.9", &f.dist(), false).unwrap_err();
        assert!(
            format!("{err:#}").contains("RAK_9.9.9_universal.dmg"),
            "{err:#}"
        );
    }

    #[test]
    fn legacy_reader_sees_only_x64_files() {
        use crate::legacy_v1 as old;
        let f = fixture(true);
        let mut p = Scripted::new(&[PW], true);
        sign(&f.opts(false), &mut p).unwrap();
        let bytes = fs::read(f.out().join("update-manifest.json")).unwrap();

        let m: old::Manifest = serde_json::from_slice(&bytes).expect("1.6.1 must parse format 2");
        assert_eq!(m.assets.len(), 6);
        for (ui, want) in [
            ("de", "de-DE"),
            ("fr", "fr-FR"),
            ("es", "es-ES"),
            ("it", "it-IT"),
            ("en", "en-US"),
            ("pt", "en-US"),
        ] {
            let a = old::select_asset(&m, old::Platform::WindowsInstalled, ui)
                .unwrap_or_else(|| panic!("no asset for {ui}"));
            assert_eq!(a.name, format!("RAK_9.9.9_x64_{want}.msi"));
        }
        assert!(old::select_asset(&m, old::Platform::Macos, "en").is_none());
        assert!(old::select_asset(&m, old::Platform::WindowsPortable, "en").is_none());
        for a in &m.assets {
            assert!(!a.name.contains("arm64"), "{}", a.name);
            assert!(!a.name.contains(".dmg"), "{}", a.name);
        }
    }

    #[test]
    fn legacy_list_invariant_blocks_signing() {
        let f = fixture(true);
        let mut m = build_manifest("9.9.9", &f.dist(), false).unwrap();
        assert!(legacy_assets_ok(&m));
        let arm = m.files.iter().find(|x| x.arch == Arch::Arm64).unwrap();
        m.assets.push(rm_update::Asset {
            name: arm.name.clone(),
            kind: arm.kind,
            lang: arm.lang.clone(),
            size: arm.size,
            sha256: arm.sha256.clone(),
        });
        assert!(!legacy_assets_ok(&m));
        let mut p = Scripted::new(&[PW], true);
        let err = sign_built(&f.opts(false), &m, &mut p).unwrap_err();
        assert!(format!("{err:#}").contains("legacy"), "{err:#}");
        assert_eq!(p.passwords.len(), 1, "the password must not be asked");
        assert!(p.questions.is_empty(), "no question before the invariant");
        assert!(!f.out().join("update-manifest.json").exists());
        assert!(!f.out().join("update-manifest.json.sig").exists());

        let mut dmg_in_assets = build_manifest("9.9.9", &f.dist(), false).unwrap();
        dmg_in_assets.assets[0].kind = AssetKind::MacosDmg;
        assert!(!legacy_assets_ok(&dmg_in_assets));
    }

    #[test]
    fn terminal_read_error_signs_nothing() {
        let f = fixture(true);
        let mut p = Scripted::new(&[PW], true);
        p.password_error = true;
        assert!(sign(&f.opts(false), &mut p).is_err());
        assert!(!f.out().join("update-manifest.json").exists());
        assert!(!f.out().join("update-manifest.json.sig").exists());

        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("k.enc");
        let mut p = Scripted::new(&["twelve chars!"], true);
        p.password_error = true;
        assert!(keygen("release", &out, &mut p, FAST).is_err());
        assert!(!out.exists());
    }

    fn names_in(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn write_atomic_leaves_nothing_on_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        // the second target exists as a folder, so its rename fails after the first succeeded
        fs::create_dir(dir.join(SIG_NAME)).unwrap();
        let err = write_atomic(dir, &[(MANIFEST_NAME, b"m"), (SIG_NAME, b"s")]).unwrap_err();
        assert!(format!("{err:#}").contains(SIG_NAME), "{err:#}");
        assert_eq!(names_in(dir), vec![SIG_NAME.to_string()]);

        // a stale .tmp is reported and left alone; nothing else is created
        let tmp2 = tempfile::tempdir().unwrap();
        let d2 = tmp2.path();
        fs::write(d2.join(format!("{SIG_NAME}.tmp")), b"stale").unwrap();
        let err = write_atomic(d2, &[(MANIFEST_NAME, b"m"), (SIG_NAME, b"s")]).unwrap_err();
        assert!(format!("{err:#}").contains(".tmp"), "{err:#}");
        assert_eq!(names_in(d2), vec![format!("{SIG_NAME}.tmp")]);
        assert_eq!(
            fs::read(d2.join(format!("{SIG_NAME}.tmp"))).unwrap(),
            b"stale"
        );

        // success leaves exactly the targets
        let tmp3 = tempfile::tempdir().unwrap();
        write_atomic(tmp3.path(), &[(MANIFEST_NAME, b"m"), (SIG_NAME, b"s")]).unwrap();
        assert_eq!(
            names_in(tmp3.path()),
            vec![MANIFEST_NAME.to_string(), SIG_NAME.to_string()]
        );
        assert_eq!(fs::read(tmp3.path().join(SIG_NAME)).unwrap(), b"s");
    }

    #[test]
    fn keygen_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("k.enc");
        let ok = "twelve chars!";
        assert!(keygen(
            "release",
            &out,
            &mut Scripted::new(&["short", "short"], true),
            FAST
        )
        .is_err());
        assert!(keygen(
            "release",
            &out,
            &mut Scripted::new(&[ok, "twelve chars?"], true),
            FAST
        )
        .is_err());
        assert!(keygen("other", &out, &mut Scripted::new(&[ok, ok], true), FAST).is_err());
        assert!(!out.exists());
        keygen("reserve", &out, &mut Scripted::new(&[ok, ok], true), FAST).unwrap();
        // never overwrites an existing key
        assert!(keygen("reserve", &out, &mut Scripted::new(&[ok, ok], true), FAST).is_err());
        let kf = KeyFile::load(&out).unwrap();
        assert_eq!(kf.name, "reserve");
        assert_eq!(kf.format, 1);
        assert!(kf.unlock(ok).is_ok());
        assert!(kf.unlock("twelve chars?").is_err());
    }

    #[test]
    fn key_name_is_bound_as_aad() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("k.enc");
        let ok = "twelve chars!";
        keygen("release", &out, &mut Scripted::new(&[ok, ok], true), FAST).unwrap();
        let mut kf = KeyFile::load(&out).unwrap();
        kf.name = "reserve".into();
        assert!(kf.unlock(ok).is_err());
    }

    #[test]
    fn unembedded_key_is_refused_without_the_flag() {
        let f = fixture(true);
        let mut o = f.opts(false);
        o.allow_unembedded = false;
        let mut p = Scripted::new(&[PW], true);
        assert!(sign(&o, &mut p).is_err());
        assert!(!f.out().join("update-manifest.json").exists());
    }
}
