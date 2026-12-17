//! Stable, seeded mutation fuzzing of every own parser (plan 7, task 5). Runs in the normal
//! test run when the `fuzzing` feature is on:
//!   cargo test --release --features fuzzing --test fuzz_smoke
//! Each target gets up to INPUTS mutated inputs or BUDGET of time, whichever ends first.
//! A panic or a single input taking longer than SLOW fails with the input in hex.
#![cfg(feature = "fuzzing")]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use remote_manager_lib::fuzz;

const INPUTS: usize = 200_000;
const BUDGET: Duration = Duration::from_secs(20);
const SLOW: Duration = Duration::from_secs(2);

/// xorshift64*: deterministic, good enough for mutations.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const INTERESTING: [u8; 8] = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x10, 0x20];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut d = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(8) {
            0 if !d.is_empty() => {
                let i = rng.below(d.len());
                d[i] ^= 1 << rng.below(8);
            }
            1 if !d.is_empty() => {
                let i = rng.below(d.len());
                d[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            2 if d.len() >= 4 => {
                // a length-like field at a random spot set to an extreme
                let i = rng.below(d.len() - 3);
                let v: [u8; 4] = match rng.below(4) {
                    0 => [0xff; 4],
                    1 => [0; 4],
                    2 => [0x7f, 0xff, 0xff, 0xff],
                    _ => [0, 0, 0x10, 0],
                };
                d[i..i + 4].copy_from_slice(&v);
            }
            3 if !d.is_empty() => d.truncate(rng.below(d.len())),
            4 if !d.is_empty() && d.len() < 1 << 16 => {
                let i = rng.below(d.len());
                let j = i + rng.below(d.len() - i);
                let chunk = d[i..=j.min(d.len() - 1)].to_vec();
                d.splice(i..i, chunk);
            }
            5 => {
                let i = rng.below(d.len() + 1);
                d.insert(i, rng.next() as u8);
            }
            6 if !d.is_empty() => {
                let i = rng.below(d.len());
                d.remove(i);
            }
            _ => {
                let n = rng.below(16);
                d.extend((0..n).map(|_| rng.next() as u8));
            }
        }
    }
    d
}

fn hex(d: &[u8]) -> String {
    d.iter().take(4096).map(|b| format!("{b:02x}")).collect()
}

fn run(name: &str, seeds: &[Vec<u8>], target: fn(&[u8])) {
    assert!(!seeds.is_empty(), "{name}: no seeds");
    // the seeds themselves must be accepted without panicking
    for s in seeds {
        target(s);
    }
    let mut rng = Rng(0x5EED_0000_0000_0000 ^ name.bytes().fold(0u64, |a, b| a.wrapping_mul(31) + u64::from(b)));
    let start = Instant::now();
    let mut n = 0;
    while n < INPUTS && start.elapsed() < BUDGET {
        let seed = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed);
        let t = Instant::now();
        let r = catch_unwind(AssertUnwindSafe(|| target(&input)));
        if r.is_err() {
            panic!("{name}: panic on input {}", hex(&input));
        }
        assert!(t.elapsed() < SLOW, "{name}: {:?} for input {}", t.elapsed(), hex(&input));
        n += 1;
    }
    eprintln!("{name}: {n} inputs in {:?}", start.elapsed());
}

/// Writes the seeds as the starting corpus of the cargo-fuzz targets:
///   cargo test --release --features fuzzing --test fuzz_smoke -- --ignored export_seeds
#[test]
#[ignore]
fn export_seeds() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/corpus");
    let sets: [(&str, Vec<Vec<u8>>); 10] = [
        ("vault_header", rm_vault::fuzz::seeds_header()),
        ("vault_payload", rm_vault::fuzz::seeds_payload()),
        ("telnet", fuzz::seeds_telnet()),
        ("rfb_messages", fuzz::seeds_rfb()),
        ("zrle", fuzz::seeds_zrle()),
        ("scp_listing", fuzz::seeds_scp_listing()),
        ("sessions_xml", fuzz::seeds_sessions_xml()),
        ("update_manifest", rm_update::fuzz::seeds_manifest()),
        ("ard_auth", fuzz::seeds_ard()),
        ("kdc_reply", fuzz::seeds_kdc_reply()),
    ];
    for (name, seeds) in sets {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, s) in seeds.iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{i}")), s).unwrap();
        }
    }
}

#[test]
fn fuzz_vault_header() {
    run("vault_header", &rm_vault::fuzz::seeds_header(), rm_vault::fuzz::header);
}

#[test]
fn fuzz_vault_payload() {
    run("vault_payload", &rm_vault::fuzz::seeds_payload(), rm_vault::fuzz::payload);
}

#[test]
fn fuzz_telnet() {
    run("telnet", &fuzz::seeds_telnet(), fuzz::telnet);
}

#[test]
fn fuzz_rfb_messages() {
    run("rfb", &fuzz::seeds_rfb(), fuzz::rfb);
}

#[test]
fn fuzz_zrle() {
    run("zrle", &fuzz::seeds_zrle(), fuzz::zrle);
}

#[test]
fn fuzz_scp_listing() {
    run("scp_listing", &fuzz::seeds_scp_listing(), fuzz::scp_listing);
}

#[test]
fn fuzz_sessions_xml() {
    run("sessions_xml", &fuzz::seeds_sessions_xml(), fuzz::sessions_xml);
}

#[test]
fn fuzz_update_manifest() {
    run("update_manifest", &rm_update::fuzz::seeds_manifest(), rm_update::fuzz::manifest);
}

#[test]
fn fuzz_ard_auth() {
    run("ard_auth", &fuzz::seeds_ard(), fuzz::ard);
}

#[test]
fn fuzz_kdc_reply() {
    run("kdc_reply", &fuzz::seeds_kdc_reply(), fuzz::kdc_reply);
}
