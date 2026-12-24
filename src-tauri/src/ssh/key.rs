//! Private keys: what a key may cost, then decoding it. The key itself says how much memory and
//! time its passphrase takes, and in a team vault a colleague can have put it there.

use data_encoding::BASE64_MIME;
use pkcs8::pkcs5::pbes2::Kdf;
use pkcs8::EncryptedPrivateKeyInfoRef;
use russh::keys::{decode_secret_key, ssh_key, PrivateKey};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use rm_vault::Secret;

use super::client::SshError;

// All limits are far above what programs write on their own. Nothing can stop a decoding that
// has begun, so together they also keep it to a minute or two on a slow PC. The longest one
// measured took 37 seconds (scrypt, N = 2^23, r = 1, p = 8).

/// An RSA key of 16,384 bits, the largest russh takes, has about 13,000 characters. Checking the
/// numbers of one takes four times as long at twice the size.
const MAX_TEXT: usize = 64 * 1024;
/// `ssh-keygen` writes 16 to 32 rounds; with `-a` some choose 100 or a few hundred.
const MAX_BCRYPT_ROUNDS: u32 = 2048;
/// OpenSSL writes 2,048; RFC 8018 names this number for especially critical keys.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
/// scrypt and Argon2: 1 GiB as for the vault (`KdfParams::MAX`), so that the allocation does not
/// abort RAK. OpenSSL writes 16 MiB, PuTTY 8 MiB.
const MAX_MEMORY: u128 = 1 << 30;
/// scrypt and Argon2: memory times passes.
const MAX_MEMORY_PASSES: u128 = 8 << 30;

/// `None`: no key, or its passphrase is missing or wrong.
type Decoded = Result<Option<PrivateKey>, SshError>;

/// Decode a private key, at most two at a time: each can take 1 GiB.
pub(super) async fn decode(text: &Secret, passphrase: Option<Zeroizing<String>>) -> Decoded {
    let text = text.clone();
    let decoding = move || {
        if too_costly(text.expose()) {
            return Err(SshError::KeyTooCostly);
        }
        Ok(decode_secret_key(text.expose(), passphrase.as_ref().map(|p| p.as_str())).ok())
    };
    off_runtime(decoding).await
}

/// Run `decoding` on a thread of its own, because the runtime's threads serve all tabs. It goes on
/// when its tab is closed, so its turn ends with it and not with the tab. Closing a tab that still
/// waits for a turn ends the waiting.
async fn off_runtime(decoding: impl FnOnce() -> Decoded + Send + 'static) -> Decoded {
    static TURNS: Semaphore = Semaphore::const_new(2);
    // No error: it is never closed.
    let turn = TURNS.acquire().await;
    let decoding = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        decoding()
    });
    // A panic in the decoder: a broken key.
    decoding.await.unwrap_or(Ok(None))
}

/// Whether decoding would take more than the limits. Goes by the content, because russh does not
/// always go by the label either. A legacy key ("Proc-Type: 4,ENCRYPTED") costs one MD5.
fn too_costly(text: &str) -> bool {
    if text.len() > MAX_TEXT {
        return true;
    }
    if text.trim_start().starts_with("PuTTY-User-Key-File-") {
        return ppk_too_costly(text);
    }
    // Not decodable here: neither for russh.
    let Some(body) = pem_body(text) else { return false };
    if let Ok(k) = PrivateKey::from_bytes(&body) {
        return matches!(k.kdf(), ssh_key::Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS);
    }
    let Ok(k) = EncryptedPrivateKeyInfoRef::try_from(&body[..]) else { return false };
    match k.encryption_algorithm.pbes2().map(|p| &p.kdf) {
        Some(Kdf::Pbkdf2(p)) => p.iteration_count > MAX_PBKDF2_ITERATIONS,
        Some(Kdf::Scrypt(s)) => {
            let (n, r, p) = (u128::from(s.cost_parameter), u128::from(s.block_size), u128::from(s.parallelization));
            // One buffer has N blocks, the other p. The decoder panics at N = 0.
            n < 2 || !n.is_power_of_two() || 128 * r * n.max(p) > MAX_MEMORY || 128 * r * n * p > MAX_MEMORY_PASSES
        }
        Some(_) => true,
        // PBES1: russh refuses it.
        None => false,
    }
}

/// The content of a PEM key, read line by line exactly as russh does: the limits do not hold for
/// a key that only russh finds.
fn pem_body(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    const BEGIN: [&str; 5] = [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ];
    let mut base64 = Zeroizing::new(String::with_capacity(text.len()));
    for l in text.lines().skip_while(|l| !BEGIN.contains(l)).skip(1).take_while(|l| !l.starts_with("-----END ")) {
        if l.bytes().all(|b| b.is_ascii_alphanumeric() || b"/+=".contains(&b)) {
            base64.push_str(l);
        }
    }
    BASE64_MIME.decode(base64.as_bytes()).ok().map(Zeroizing::new)
}

/// Counts the largest number a line names, so it does not matter which of several lines the
/// decoder takes.
fn ppk_too_costly(text: &str) -> bool {
    let largest = |key: &str| {
        let numbers = text.lines().filter_map(|l| l.strip_prefix(key)?.strip_prefix(": ")?.parse::<u32>().ok());
        numbers.max().map_or(0, u128::from)
    };
    let memory = 1024 * largest("Argon2-Memory");
    memory > MAX_MEMORY || memory * largest("Argon2-Passes") > MAX_MEMORY_PASSES
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::time::Duration;

    use pkcs8::der::{asn1::OctetStringRef, Encode};
    use pkcs8::pkcs5::pbes2::{EncryptionScheme, Parameters, Pbkdf2Params, Pbkdf2Prf, Salt, ScryptParams};
    use russh::keys::ssh_key::Cipher;

    use super::*;

    const PLAIN: &str = include_str!("../../tests/support/id_ed25519");
    const PPK: &str = include_str!("../../tests/support/ppk_ed25519_enc.ppk");
    const PKCS8: &str = include_str!("../../tests/support/pkcs8_scrypt_enc.pem");
    const LEGACY: &str = include_str!("../../tests/support/legacy_rsa_enc.pem");

    fn pem(label: &str, body: &[u8]) -> String {
        format!("-----BEGIN {label}-----\n{}-----END {label}-----\n", BASE64_MIME.encode(body).replace('\r', ""))
    }

    fn pkcs8(kdf: impl Into<Kdf>) -> Vec<u8> {
        let scheme = Parameters { kdf: kdf.into(), encryption: EncryptionScheme::Aes256Cbc { iv: [0; 16] } };
        EncryptedPrivateKeyInfoRef { encryption_algorithm: scheme.into(), encrypted_data: OctetStringRef::new(&[0; 64]).unwrap() }
            .to_der()
            .unwrap()
    }

    fn scrypt(n: u64, r: u16, p: u16) -> Vec<u8> {
        let salt = Salt::new(b"saltsalt").unwrap();
        pkcs8(ScryptParams { salt, cost_parameter: n, block_size: r, parallelization: p, key_length: None })
    }

    fn pbkdf2(iteration_count: u32) -> Vec<u8> {
        let salt = Salt::new(b"saltsalt").unwrap();
        pkcs8(Pbkdf2Params { salt, iteration_count, key_length: None, prf: Pbkdf2Prf::HmacWithSha256 })
    }

    /// `PLAIN` with the passphrase "123" and one round, then `rounds` written in its place.
    fn openssh(rounds: u32) -> Vec<u8> {
        let salt = b"saltsaltsaltsalt".to_vec();
        let kdf = ssh_key::Kdf::Bcrypt { salt: salt.clone(), rounds: 1 };
        let key = decode_secret_key(PLAIN, None).unwrap().encrypt_with(Cipher::Aes256Ctr, kdf, 1, "123").unwrap();
        let mut bytes = key.to_bytes().unwrap().to_vec();
        let at = bytes.windows(salt.len()).position(|w| w == salt).unwrap() + salt.len();
        bytes[at..at + 4].copy_from_slice(&rounds.to_be_bytes());
        bytes
    }

    fn ppk(memory: &str, passes: &str) -> String {
        let costs = [("Argon2-Memory: ", memory), ("Argon2-Passes: ", passes)];
        let line = |l: &str| match costs.iter().find(|(key, _)| l.starts_with(key)) {
            Some((key, value)) => format!("{key}{value}\n"),
            None => format!("{l}\n"),
        };
        PPK.lines().map(line).collect()
    }

    #[test]
    fn costs_far_above_usual_ones_are_refused() {
        let keys = [
            // Aborts the process (32 PiB); the decoder panics; too much memory in one buffer or
            // the other; little memory, but 60,000 times.
            ("N = 2^45", scrypt(1 << 45, 8, 1)),
            ("N = 0", scrypt(0, 8, 1)),
            ("N = 1", scrypt(1, 8, 1)),
            ("N = 16385", scrypt(16_385, 8, 1)),
            ("N = 2^64 - 1", scrypt(u64::MAX, u16::MAX, u16::MAX)),
            ("N = 2^21", scrypt(1 << 21, 8, 1)),
            ("r and p", scrypt(2, u16::MAX, u16::MAX)),
            ("p = 60000", scrypt(1 << 14, 8, 60_000)),
            ("PBKDF2", pbkdf2(MAX_PBKDF2_ITERATIONS + 1)),
            ("bcrypt", openssh(MAX_BCRYPT_ROUNDS + 1)),
            ("bcrypt, OpenSSH's limit", openssh(1 << 20)),
        ];
        for (what, key) in keys {
            // russh takes every label for every content.
            for label in ["OPENSSH PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY"] {
                assert!(too_costly(&pem(label, &key)), "{what} as {label}");
            }
        }
        // ssh-key itself takes up to 1 GiB and 1024 passes.
        for (memory, passes) in
            [("1048576", "1024"), ("1048576", "9"), ("1048577", "1"), ("4294967295", "4294967295"), ("+1048576", "+9")]
        {
            assert!(too_costly(&ppk(memory, passes)), "{memory} KiB, {passes} passes");
        }
        assert!(too_costly(&format!("{PLAIN}{}", "\n".repeat(MAX_TEXT))));
    }

    #[test]
    fn usual_costs_and_ones_raised_by_hand_are_accepted() {
        // The default of OpenSSL, twice what it can write itself, and an often copied example.
        for (n, r, p) in [(1 << 14, 8, 1), (1 << 16, 8, 1), (1 << 20, 8, 1), (1 << 17, 8, 16)] {
            assert!(!too_costly(&pem("ENCRYPTED PRIVATE KEY", &scrypt(n, r, p))), "scrypt {n} {r} {p}");
        }
        for iterations in [2048, 600_000, MAX_PBKDF2_ITERATIONS] {
            assert!(!too_costly(&pem("ENCRYPTED PRIVATE KEY", &pbkdf2(iterations))), "{iterations} iterations");
        }
        for rounds in [16, 24, 100, 500, 1000, MAX_BCRYPT_ROUNDS] {
            assert!(!too_costly(&pem("OPENSSH PRIVATE KEY", &openssh(rounds))), "{rounds} rounds");
        }
        for (memory, passes) in [("8192", "13"), ("8192", "1024"), ("65536", "50"), ("1048576", "8")] {
            assert!(!too_costly(&ppk(memory, passes)), "{memory} KiB, {passes} passes");
        }
        for key in [PLAIN, PPK, PKCS8, LEGACY] {
            assert!(!too_costly(key));
        }
    }

    /// Wherever russh finds a key in a text, its costs are counted.
    #[test]
    fn a_costly_key_cannot_hide() {
        let costly = pem("ENCRYPTED PRIVATE KEY", &scrypt(0, 8, 1));
        let cheap = pem("ENCRYPTED PRIVATE KEY", &scrypt(2, 1, 1));
        let body = costly.lines().nth(1).unwrap();
        let hidden = [
            costly.replace('\n', "\r\n"),
            format!("\n note\n{costly}"),
            // Labels and lines russh skips.
            costly.replace("-----BEGIN ENC", " -----BEGIN ENC").replace("KEY-----\n", "KEY-----\n-----BEGIN PRIVATE KEY-----\n"),
            format!("-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n{costly}"),
            format!("-----END X-----\n{costly}{cheap}"),
            costly.replace(body, &format!("a: b\n{}\n?\n{}", &body[..5], &body[5..])),
            // No end, two labels.
            costly.split("-----END").next().unwrap().to_string(),
            format!("-----BEGIN RSA PRIVATE KEY-----\n{costly}"),
        ];
        for text in hidden {
            assert!(too_costly(&text), "{text}");
        }
        // The first key counts, for russh too.
        assert!(!too_costly(&format!("{cheap}{costly}")));

        let costly = ppk("8192", "4294967295");
        assert!(too_costly(&format!("\n{costly}")));
        assert!(too_costly(&costly.replace('\n', "\r\n")));
        // ssh-key takes the last of several lines.
        let lines = |a: &str, b: &str| {
            ppk("8192", "13").replace("Argon2-Memory: 8192\n", &format!("Argon2-Memory: {a}\nArgon2-Memory: {b}\n"))
        };
        assert!(too_costly(&lines("8192", "1048577")));
        assert!(too_costly(&lines("1048577", "8192")));
        assert!(!too_costly(&lines("x", "8192")));
    }

    #[test]
    fn broken_keys_do_no_harm() {
        let texts = [pem("ENCRYPTED PRIVATE KEY", &scrypt(1 << 14, 8, 1)), pem("OPENSSH PRIVATE KEY", &openssh(16)), PPK.to_string()];
        for text in &texts {
            for cut in 0..text.len() {
                too_costly(&text[..cut]);
                too_costly(&text[cut..]);
                too_costly(&format!("{}A{}", &text[..cut], &text[cut + 1..]));
            }
        }
        for text in [
            "",
            "x",
            "PuTTY-User-Key-File-",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n=\n",
            "Argon2-Memory: 9999999",
        ] {
            assert!(!too_costly(text), "{text}");
        }
    }

    fn secret(text: &str) -> Secret {
        Secret::new(text.into())
    }

    fn pass(p: &str) -> Option<Zeroizing<String>> {
        Some(Zeroizing::new(p.into()))
    }

    #[tokio::test]
    async fn every_format_is_decoded() {
        assert!(decode(&secret(PLAIN), None).await.unwrap().is_some());
        for key in [PPK, PKCS8, LEGACY, &pem("OPENSSH PRIVATE KEY", &openssh(1))] {
            let key = secret(key);
            assert!(decode(&key, pass("123")).await.unwrap().is_some());
            assert!(decode(&key, pass("wrong")).await.unwrap().is_none());
            assert!(decode(&key, None).await.unwrap().is_none());
        }
        assert!(decode(&secret("no key"), pass("123")).await.unwrap().is_none());
    }

    /// A test runtime has only this one thread: decoding on it would leave nothing to wait for.
    #[tokio::test]
    async fn decoding_leaves_the_threads_of_the_tabs_free() {
        let key = secret(&ppk("8192", "100"));
        let decoding = tokio::spawn(async move { decode(&key, pass("123")).await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!decoding.is_finished());
        // Other costs than the key was made with: a wrong passphrase to the decoder.
        assert!(decoding.await.unwrap().unwrap().is_none());
    }

    /// Generous: the other tests decode keys as well.
    async fn in_time<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(30), f).await.expect("no turn")
    }

    #[tokio::test]
    async fn at_most_two_keys_are_decoded_at_a_time() {
        let (tell, mut started) = tokio::sync::mpsc::unbounded_channel();
        let tab = |n| {
            let (tell, (end, wait)) = (tell.clone(), std::sync::mpsc::channel::<()>());
            let decoding = off_runtime(move || {
                tell.send(n).unwrap();
                let _ = wait.recv();
                Ok(None)
            });
            (tokio::spawn(decoding), end)
        };
        let [(first, end_first), (_second, _end_second), (third, _end_third), (fourth, end_fourth)] = [1, 2, 3, 4].map(tab);
        let mut running = [in_time(started.recv()).await, in_time(started.recv()).await];
        running.sort();
        assert_eq!(running, [Some(1), Some(2)]);
        // Two closed tabs: the decoding of the first one goes on, the third one waits no longer.
        first.abort();
        third.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(started.try_recv().is_err(), "more than two");
        drop(end_first);
        assert_eq!(in_time(started.recv()).await, Some(4));
        drop(end_fourth);
        assert!(fourth.await.unwrap().unwrap().is_none());
    }

    #[tokio::test]
    async fn a_panic_in_the_decoder_means_a_broken_key() {
        // One more than can run at a time: a panic ends the turn too.
        for _ in 0..3 {
            assert!(in_time(off_runtime(|| panic!("broken key"))).await.unwrap().is_none());
        }
    }
}
