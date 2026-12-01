//! Embedded release public keys.
//!
//! PLACEHOLDER: without the `update-test` feature both keys are all-zero. An
//! all-zero key never verifies anything (see `verify_manifest`), so a build
//! without real keys can never accept an update. The real release and reserve
//! public keys are filled in later, before the first updater release.

/// Primary release signing key (public half).
#[cfg(not(feature = "update-test"))]
pub const RELEASE: [u8; 32] = [0; 32];
/// Reserve signing key (public half).
#[cfg(not(feature = "update-test"))]
pub const RESERVE: [u8; 32] = [0; 32];

/// Public key of the test signing key with seed `[0x11; 32]`.
#[cfg(feature = "update-test")]
pub const RELEASE: [u8; 32] = [
    208, 74, 178, 50, 116, 43, 180, 171, 58, 19, 104, 189, 70, 21, 228, 230, 208, 34, 74, 183, 26,
    1, 107, 175, 133, 32, 163, 50, 201, 119, 135, 55,
];
/// Public key of the test signing key with seed `[0x22; 32]`.
#[cfg(feature = "update-test")]
pub const RESERVE: [u8; 32] = [
    160, 154, 165, 244, 122, 103, 89, 128, 47, 249, 85, 248, 220, 45, 42, 20, 165, 201, 157, 35,
    190, 151, 248, 100, 18, 127, 249, 56, 52, 85, 164, 240,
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
        let a = SigningKey::from_bytes(&[0x11; 32])
            .verifying_key()
            .to_bytes();
        let b = SigningKey::from_bytes(&[0x22; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(RELEASE, a);
        assert_eq!(RESERVE, b);
    }
}
