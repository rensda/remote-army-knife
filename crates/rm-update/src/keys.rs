//! Embedded release public keys.
//!
//! Release builds embed the two real Ed25519 public keys made with
//! `rak-sign keygen` (2026-12-01). Their secret halves never enter the
//! repository: the release key is a secret of the GitHub environment
//! `release-signing`, with an encrypted copy on the maintainer's computer for
//! emergencies; the reserve key lives encrypted offline with its own password
//! and never on GitHub. A manifest is accepted if either key signed it. The
//! `update-test` feature swaps in the throw-away test keys below. Only debug
//! builds may have it, whoever turns it on; release scripts refuse it as well.

// The app has the same check for its own feature `update-test`, but this one can also be turned on
// alone, by the line in src-tauri/Cargo.toml that names this crate.
#[cfg(all(feature = "update-test", not(debug_assertions)))]
compile_error!("update-test builds must be debug builds; release builds never include the test keys");

/// Primary release signing key (public half).
/// Base64: `ARG2Dgj6gHFBZZth3iI5TUC9UXMqYDpBayiF3hCqvAU=`
#[cfg(not(feature = "update-test"))]
pub const RELEASE: [u8; 32] = [
    1, 17, 182, 14, 8, 250, 128, 113, 65, 101, 155, 97, 222, 34, 57, 77, 64, 189, 81, 115, 42, 96, 58, 65, 107, 40, 133, 222, 16,
    170, 188, 5,
];
/// Reserve signing key (public half), for when the release key is lost or stolen.
/// Base64: `zSIXf0X/8CXn42JkVfc9Ea7DVdh9w9BivmZIa1QRyOw=`
#[cfg(not(feature = "update-test"))]
pub const RESERVE: [u8; 32] = [
    205, 34, 23, 127, 69, 255, 240, 37, 231, 227, 98, 100, 85, 247, 61, 17, 174, 195, 85, 216, 125, 195, 208, 98, 190, 102, 72, 107,
    84, 17, 200, 236,
];

/// Public key of the test signing key with seed `[0x11; 32]`.
#[cfg(feature = "update-test")]
pub const RELEASE: [u8; 32] = [
    208, 74, 178, 50, 116, 43, 180, 171, 58, 19, 104, 189, 70, 21, 228, 230, 208, 34, 74, 183, 26, 1, 107, 175, 133, 32, 163, 50,
    201, 119, 135, 55,
];
/// Public key of the test signing key with seed `[0x22; 32]`.
#[cfg(feature = "update-test")]
pub const RESERVE: [u8; 32] = [
    160, 154, 165, 244, 122, 103, 89, 128, 47, 249, 85, 248, 220, 45, 42, 20, 165, 201, 157, 35, 190, 151, 248, 100, 18, 127, 249,
    56, 52, 85, 164, 240,
];

/// Both embedded keys, release first.
pub fn embedded() -> [[u8; 32]; 2] {
    [RELEASE, RESERVE]
}

#[cfg(all(test, feature = "update-test"))]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn test_keys_match_their_seeds() {
        let a = SigningKey::from_bytes(&[0x11; 32]).verifying_key().to_bytes();
        let b = SigningKey::from_bytes(&[0x22; 32]).verifying_key().to_bytes();
        assert_eq!(RELEASE, a);
        assert_eq!(RESERVE, b);
    }
}
