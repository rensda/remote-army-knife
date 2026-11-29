//! Master password → key-encryption key (KEK) with Argon2id.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::VaultError;

/// Argon2id cost parameters, stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub const DEFAULT: KdfParams = KdfParams { m_cost_kib: 262_144, t_cost: 3, p_cost: 4 };
    pub const MIN: KdfParams = KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 };
    /// Upper bounds protect against a crafted file that would make us allocate
    /// unbounded memory or spin forever before the password is even checked.
    /// 1 GiB: 4x the default and far above anything calibration produces (it only goes
    /// down from the default), yet small enough not to abort the app on allocation.
    pub const MAX: KdfParams = KdfParams { m_cost_kib: 1_048_576, t_cost: 10, p_cost: 16 };

    pub fn validate(&self) -> Result<(), VaultError> {
        let ok = (Self::MIN.m_cost_kib..=Self::MAX.m_cost_kib).contains(&self.m_cost_kib)
            && (Self::MIN.t_cost..=Self::MAX.t_cost).contains(&self.t_cost)
            && (Self::MIN.p_cost..=Self::MAX.p_cost).contains(&self.p_cost);
        if ok {
            Ok(())
        } else {
            Err(VaultError::UnsupportedKdfParams)
        }
    }

    /// Start from [`KdfParams::DEFAULT`] and halve the memory cost until one
    /// derivation takes at most `target`, never going below [`KdfParams::MIN`].
    pub fn calibrate(target: Duration) -> KdfParams {
        let mut p = Self::DEFAULT;
        let salt = [0u8; 32];
        loop {
            let start = Instant::now();
            let _ = derive_kek("calibration", &salt, &p);
            if start.elapsed() <= target || p.m_cost_kib / 2 < Self::MIN.m_cost_kib {
                return p;
            }
            p.m_cost_kib /= 2;
        }
    }
}

/// Derive the 256-bit KEK. The password is NFC-normalised first so the same
/// visible password gives the same key on every platform.
pub(crate) fn derive_kek(
    password: &str,
    salt: &[u8; 32],
    p: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    p.validate()?;
    // Pre-sized so the normalised copy is not reallocated (an old buffer would keep a
    // copy of the password that Zeroizing cannot wipe).
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3 + 16));
    normalized.extend(password.nfc());
    let params = Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32))
        .map_err(|_| VaultError::UnsupportedKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normalized.as_bytes(), salt, out.as_mut())
        .map_err(|_| VaultError::UnsupportedKdfParams)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_min_are_valid() {
        assert!(KdfParams::DEFAULT.validate().is_ok());
        assert!(KdfParams::MIN.validate().is_ok());
        assert_eq!(KdfParams::DEFAULT, KdfParams { m_cost_kib: 262_144, t_cost: 3, p_cost: 4 });
        assert_eq!(KdfParams::MIN, KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 1 });
    }

    #[test]
    fn out_of_range_params_are_rejected() {
        for p in [
            KdfParams { m_cost_kib: 65_535, t_cost: 3, p_cost: 1 },
            KdfParams { m_cost_kib: 4_194_305, t_cost: 3, p_cost: 1 },
            // 1 GiB + 1 KiB: a crafted header must not make us allocate more than 1 GiB
            KdfParams { m_cost_kib: 1_048_577, t_cost: 3, p_cost: 1 },
            KdfParams { m_cost_kib: 65_536, t_cost: 2, p_cost: 1 },
            KdfParams { m_cost_kib: 65_536, t_cost: 11, p_cost: 1 },
            KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 0 },
            KdfParams { m_cost_kib: 65_536, t_cost: 3, p_cost: 17 },
        ] {
            assert!(matches!(p.validate(), Err(VaultError::UnsupportedKdfParams)), "{p:?}");
        }
    }

    #[test]
    fn empty_password_is_rejected() {
        assert!(matches!(
            derive_kek("", &[0u8; 32], &KdfParams::MIN),
            Err(VaultError::EmptyPassword)
        ));
    }

    #[test]
    fn derivation_is_deterministic_and_salted() {
        let a = derive_kek("pw", &[1u8; 32], &KdfParams::MIN).unwrap();
        let b = derive_kek("pw", &[1u8; 32], &KdfParams::MIN).unwrap();
        let c = derive_kek("pw", &[2u8; 32], &KdfParams::MIN).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }

    #[test]
    fn nfc_and_nfd_derive_the_same_key() {
        let nfc = derive_kek("M\u{fc}ller", &[3u8; 32], &KdfParams::MIN).unwrap();
        let nfd = derive_kek("Mu\u{308}ller", &[3u8; 32], &KdfParams::MIN).unwrap();
        assert_eq!(*nfc, *nfd);
    }

    #[test]
    fn calibrate_respects_floor() {
        let p = KdfParams::calibrate(Duration::from_millis(1));
        assert!(p.m_cost_kib >= KdfParams::MIN.m_cost_kib && p.t_cost >= 3);
        assert!(p.validate().is_ok());
    }
}
