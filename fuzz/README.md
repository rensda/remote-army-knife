# Fuzzing

Fuzz targets for the parsers that read untrusted data (spec 8):

| Target | What it fuzzes |
|--------|----------------|
| `vault_header` | `.rmvault` header parser (`rm_vault::fuzz::header`) |
| `vault_payload` | decrypted vault payload: length prefix + msgpack (fixed key, no Argon2) |
| `telnet` | Telnet option/subnegotiation state machine, input encoding, resize |
| `rfb_messages` | RFB (VNC) handshake parsers and server message stream |
| `zrle` | ZRLE rectangles incl. the zlib stream kept across rectangles |
| `scp_listing` | the `ls -lan` parser used for SCP listings |
| `sessions_xml` | the strict session list XML reader (`sessions_xml::parse`) |
| `update_manifest` | update manifest and signature file: size and signature checks, then (signed with a fixed key) the JSON reader, the format/product/version rules and the file choice (`rm_update::fuzz`) |
| `ard_auth` | Apple Screen Sharing sign-in (RFB security type 30): the server's DH parameters and the client's answer |
| `kdc_reply` | a KDC's TCP answer (length prefix, size cap), the KRB-ERROR rejection check, AS-REP/TGS-REP decoding |

The entry points live behind the `fuzzing` feature (`src-tauri/src/fuzz.rs`,
`crates/rm-vault/src/fuzz.rs`, `crates/rm-update/src/fuzz.rs`) and are never part of a
release build.

`fuzz/Cargo.lock` is a copy of the workspace `Cargo.lock` plus the fuzzing crates; after a
dependency update, refresh it the same way: copy `Cargo.lock` here and run
`cargo metadata --manifest-path fuzz/Cargo.toml > /dev/null`.

## Every test run: stable smoke fuzzer

```powershell
cargo test --release -p remote-manager --features fuzzing --test fuzz_smoke
```

200 000 seeded mutations per target (or 20 s), part of `npm run check`.

## Every week: `.github/workflows/fuzz.yml`

Runs every target 10 minutes with AddressSanitizer on Linux (nightly pinned in the
workflow); a finding fails the run and its inputs are uploaded as the `fuzz-artifacts`
artifact. Start it by hand (Actions, "Fuzzing", Run workflow) with another duration.

## Deep runs: cargo-fuzz (nightly)

```powershell
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
cd fuzz
$env:PATH = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\<version>\bin\Hostx64\x64;$env:PATH"
cargo +nightly fuzz run zrle -- -max_total_time=600
```

- Windows needs the MSVC AddressSanitizer runtime (`clang_rt.asan_dynamic-x86_64.dll`)
  on `PATH`, otherwise the target exits with `STATUS_DLL_NOT_FOUND`.
- `corpus/<target>/` holds the seeds; refresh them with
  `cargo test --release -p remote-manager --features fuzzing --test fuzz_smoke -- --ignored export_seeds`.
- `cargo fuzz cmin` fails on Windows when the path contains a space (libFuzzer splits
  `-artifact_prefix`) and then leaves the corpus empty: run it from a path without spaces,
  or re-export the seeds afterwards.

## Results before 1.0.0 (2026-11-29)

Every target ran 10 minutes with AddressSanitizer, about 150 million inputs in total:
no crash, no leak report, no timeout.
