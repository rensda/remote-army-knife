//! The three subcommands.

use crate::keyfile::{Kdf, KeyFile, KEY_NAMES};
use crate::manifest::{build_manifest, sha256_file};
use crate::prompt::Prompt;
use anyhow::{anyhow, bail, Context, Result};
use rm_update::{sign_manifest, verify_manifest, AssetKind};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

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
    let pw = Zeroizing::new(p.password("Neues Passwort fuer den Schluessel"));
    if pw.chars().count() < MIN_PASSWORD_CHARS {
        bail!("password must have at least {MIN_PASSWORD_CHARS} characters");
    }
    let again = Zeroizing::new(p.password("Passwort wiederholen"));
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
    let tag = format!("v{}", o.version);
    // Everything that can be checked without the password is checked first.
    let m = build_manifest(&o.version, &o.dist, o.windows_only)?;
    if let Some(dmg) = m.assets.iter().find(|a| a.kind == AssetKind::MacosDmg) {
        let q = format!(
            "{}\n  SHA-256: {}\nStimmt dieser Wert mit dem überein, den der Mac nach dem Build angezeigt hat? (ja/nein)",
            dmg.name, dmg.sha256
        );
        if !p.confirm(&q) {
            bail!("DMG hash not confirmed; nothing signed");
        }
    }
    let kf = KeyFile::load(&o.key)?;
    let pw = Zeroizing::new(p.password(&format!("Passwort fuer den Schluessel `{}`", kf.name)));
    let sk = kf.unlock(&pw)?;

    let mut bytes = serde_json::to_vec_pretty(&m)?;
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
    std::fs::write(&mp, &bytes).with_context(|| format!("cannot write {}", mp.display()))?;
    if let Err(e) = std::fs::write(&sp, format!("{sig}\n")) {
        let _ = std::fs::remove_file(&mp);
        return Err(anyhow!(e).context(format!("cannot write {}", sp.display())));
    }
    println!("Wrote {} and {}", mp.display(), sp.display());
    Ok(())
}

/// Check a release folder as the updater will: signature against the embedded keys,
/// then every listed file that is present against its size and SHA-256.
pub fn verify(dir: &Path, tag: &str) -> Result<()> {
    let bytes = std::fs::read(dir.join(MANIFEST_NAME)).context("cannot read manifest")?;
    let sig = std::fs::read(dir.join(SIG_NAME)).context("cannot read signature")?;
    let running = semver::Version::new(0, 0, 0);
    let m = verify_manifest(&bytes, &sig, &embedded_public_keys(), tag, &running)
        .map_err(|e| anyhow!("manifest rejected: {e}"))?;
    for a in &m.assets {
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
    use rm_update::{verify_manifest, AssetKind};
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

    fn fixture(with_mac: bool) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let win = root.join("dist-release/9.9.9");
        let mac = root.join("dist-release/9.9.9-macos");
        fs::create_dir_all(&win).unwrap();
        let mut sums = String::new();
        let mut names: Vec<String> = LANGS
            .iter()
            .map(|l| format!("RAK_9.9.9_x64_{l}.msi"))
            .collect();
        names.push("RAK_9.9.9_x64_portable.zip".into());
        for n in &names {
            let bytes = format!("content of {n}").into_bytes();
            fs::write(win.join(n), &bytes).unwrap();
            sums += &format!("{}  {n}\n", sha(&bytes));
        }
        fs::write(win.join("sbom-9.9.9.json"), b"{}").unwrap();
        sums += &format!("{}  sbom-9.9.9.json\n", sha(b"{}"));
        fs::write(win.join("SHA256SUMS.txt"), sums).unwrap();
        let dmg = b"dmg bytes".to_vec();
        let dmg_sha = sha(&dmg);
        if with_mac {
            fs::create_dir_all(&mac).unwrap();
            fs::write(mac.join("RAK_9.9.9_universal.dmg"), &dmg).unwrap();
            fs::write(mac.join("sbom-macos.json"), b"[]").unwrap();
            fs::write(
                mac.join("SHA256SUMS-macos.txt"),
                format!(
                    "{dmg_sha}  RAK_9.9.9_universal.dmg\n{}  sbom-macos.json\n",
                    sha(b"[]")
                ),
            )
            .unwrap();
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
        assert_eq!(m.assets.len(), 7);
        assert_eq!(m.released, "2026-12-15");
        assert_eq!(m.notes, "First line.\nSecond line.");
        let msi_langs: Vec<_> = m
            .assets
            .iter()
            .filter(|a| a.kind == AssetKind::WindowsMsi)
            .map(|a| a.lang.clone().unwrap())
            .collect();
        assert_eq!(msi_langs.len(), 5);
        for l in LANGS {
            assert!(msi_langs.contains(&l.to_string()), "{l}");
        }
        assert_eq!(
            m.assets
                .iter()
                .filter(|a| a.kind == AssetKind::WindowsPortable)
                .count(),
            1
        );
        let dmg = m
            .assets
            .iter()
            .find(|a| a.kind == AssetKind::MacosDmg)
            .unwrap();
        assert_eq!(dmg.name, "RAK_9.9.9_universal.dmg");
        assert_eq!(dmg.sha256, f.dmg_sha);
        assert_eq!(dmg.size, 9);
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
            .any(|q| q.contains("Stimmt dieser Wert mit dem")));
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
        let mut p = Scripted::new(&[PW], true);
        sign(&f.opts(true), &mut p).unwrap();
        assert!(p.questions.is_empty(), "no DMG, nothing to confirm");
        assert!(f.out().join("update-manifest.json.sig").exists());
    }

    #[test]
    fn sbom_and_sums_files_are_not_assets() {
        let f = fixture(true);
        let m = build_manifest("9.9.9", &f.dist(), false).unwrap();
        for a in &m.assets {
            assert!(!a.name.starts_with("sbom"), "{}", a.name);
            assert!(!a.name.starts_with("SHA256SUMS"), "{}", a.name);
        }
        assert_eq!(m.assets.len(), 7);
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
