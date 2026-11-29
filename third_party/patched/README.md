# Patched third-party crates

Temporary local copies of three crates, used through `[patch.crates-io]` in the root
`Cargo.toml`. All three are MIT OR Apache-2.0 (Devolutions).

| Crate | Version | Pulled in by |
|---|---|---|
| `picky` | 7.0.0-rc.26 | `ironrdp-connector` 0.12 (NLA / CredSSP) |
| `sspi` | 0.23.0 | `ironrdp-connector` 0.12 (NTLM) |
| `winscard` | 0.4.0 | `sspi` (smart-card emulation, not used by us) |

## Why

These releases pin pre-release crypto crates exactly: `rsa = "=0.10.0-rc.18"` and
`pkcs1 = "=0.8.0-rc.4"`. `russh` 0.65.4 needs the final `rsa` 0.10 and `pkcs1` 0.8. Cargo
allows only one of them per binary, so IronRDP and russh cannot be linked together.

Downgrading russh to 0.65.1, the newest compatible release, is not an option: 0.65.3 and
0.65.4 fix client-side vulnerabilities, for example GHSA-66vf-xq4p-pg7q and
GHSA-7qgr-cjxw-6vjf.

## What was changed (complete list)

The copies are the crates.io sources, unchanged except for:

1. `Cargo.toml` of all three crates:
   - `version = "=0.10.0-rc.18"` → `"0.10"` (rsa)
   - `version = "=0.8.0-rc.4"` → `"0.8"` (pkcs1)
   - The `[[test]]`, `[[example]]` and `[[bench]]` sections are removed, because their files
     are not copied.
   - The crates' own `[lints]` tables are replaced by `warnings = "allow"` and clippy
     `all = "allow"`. Cargo lints local path dependencies, unlike crates.io ones; this only
     silences warnings in their code and changes nothing in what is compiled.
2. `picky/src/key/mod.rs:687` (`PrivateKey::generate_rsa`, which we never call): rsa 0.10
   returns the primes as `Odd<BoxedUint>`, so they are converted to `BoxedUint` before
   calling `from_rsa_components`.

To check the copies against crates.io, run
`diff -r ~/.cargo/registry/src/*/picky-7.0.0-rc.26/src third_party/patched/picky-7.0.0-rc.26/src`
(and the same for the other two).

## When to remove

Remove this directory and the `[patch.crates-io]` entries as soon as an IronRDP release
depends on picky/sspi versions that accept `rsa` 0.10 and `pkcs1` 0.8. Check this on every
IronRDP update.
