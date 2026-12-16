//! rak-sign: release signing tool for RAK - Remote Army Knife.
//!
//! ```text
//! rak-sign keygen --name <release|reserve> --out <file>
//! rak-sign sign <version> [--key <file>] [--windows-only] [--dist <dir>] [--allow-unembedded]
//! rak-sign verify <dir> --tag <vX.Y.Z>
//! ```
//!
//! Passwords are only read from the terminal (hidden), never from arguments or the
//! environment. `--allow-unembedded` is for tests and for the time before the real public
//! keys are compiled into RAK: it lets `sign` write a manifest although the key is not
//! one the updater trusts yet. Real releases must not use it.

// Production code handles errors; tests may unwrap. An `expect` carries the reason it cannot fail.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod cmd;
mod keyfile;
#[cfg(test)]
mod legacy_v1;
#[cfg(test)]
mod legacy_v2;
mod manifest;
mod prompt;

use anyhow::{bail, Result};
use std::path::PathBuf;

const USAGE: &str = "usage:
  rak-sign keygen --name <release|reserve> --out <file>
  rak-sign sign <version> [--key <file>] [--windows-only] [--dist <dir>] [--allow-unembedded]
  rak-sign verify <dir> --tag <vX.Y.Z>";

fn default_key_path() -> Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|h| !h.is_empty());
    match home {
        Some(h) => Ok(PathBuf::from(h).join(".rak-release").join("update-key.enc")),
        None => bail!("no USERPROFILE/HOME; pass --key"),
    }
}

/// Splits `args` into positionals, `--flag value` pairs and bare flags.
struct Args {
    positional: Vec<String>,
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

fn parse(args: &[String], value_opts: &[&str], flag_opts: &[&str]) -> Result<Args> {
    let mut a = Args {
        positional: vec![],
        values: vec![],
        flags: vec![],
    };
    let mut it = args.iter();
    while let Some(x) = it.next() {
        if value_opts.contains(&x.as_str()) {
            let Some(v) = it.next() else {
                bail!("{x} needs a value\n{USAGE}");
            };
            a.values.push((x.clone(), v.clone()));
        } else if flag_opts.contains(&x.as_str()) {
            a.flags.push(x.clone());
        } else if x.starts_with("--") {
            bail!("unknown option {x}\n{USAGE}");
        } else {
            a.positional.push(x.clone());
        }
    }
    Ok(a)
}

impl Args {
    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn run(argv: &[String]) -> Result<()> {
    let Some((sub, rest)) = argv.split_first() else {
        bail!("{USAGE}");
    };
    let mut prompt = prompt::TerminalPrompt;
    match sub.as_str() {
        "keygen" => {
            let a = parse(rest, &["--name", "--out"], &[])?;
            let (Some(name), Some(out)) = (a.value("--name"), a.value("--out")) else {
                bail!("{USAGE}");
            };
            cmd::keygen(
                name,
                &PathBuf::from(out),
                &mut prompt,
                keyfile::Kdf::DEFAULT,
            )
        }
        "sign" => {
            let a = parse(
                rest,
                &["--key", "--dist"],
                &["--windows-only", "--allow-unembedded"],
            )?;
            let [version] = a.positional.as_slice() else {
                bail!("{USAGE}");
            };
            let key = match a.value("--key") {
                Some(k) => PathBuf::from(k),
                None => default_key_path()?,
            };
            cmd::sign(
                &cmd::SignOpts {
                    version: version.clone(),
                    key,
                    dist: PathBuf::from(a.value("--dist").unwrap_or("dist-release")),
                    windows_only: a.flag("--windows-only"),
                    allow_unembedded: a.flag("--allow-unembedded"),
                },
                &mut prompt,
            )
        }
        "verify" => {
            let a = parse(rest, &["--tag"], &[])?;
            let ([dir], Some(tag)) = (a.positional.as_slice(), a.value("--tag")) else {
                bail!("{USAGE}");
            };
            cmd::verify(&PathBuf::from(dir), tag)
        }
        _ => bail!("{USAGE}"),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&argv) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
