//! On-disk format of a `.rmvault` file (all integers little-endian):
//!
//! ```text
//! off  len  field
//! 0    8    magic          b"RMVAULT\0"
//! 8    2    version        = 1..5 (4 = 1.5: audit log and folder icons, 5 = 1.6: serial/Hyper-V sessions)
//! 10   1    kdf_id         = 1 (Argon2id v1.3)
//! 11   4    m_cost_kib
//! 15   4    t_cost
//! 19   4    p_cost
//! 23   32   salt
//! 55   24   wrap_nonce
//! 79   48   wrapped_dek    XChaCha20-Poly1305(KEK, wrap_nonce, DEK, aad = bytes[0..55])
//! 127  8    revision
//! 135  24   payload_nonce
//! 159  ..   ciphertext     XChaCha20-Poly1305(DEK, payload_nonce, P, aad = bytes[0..159])
//! P = u32 len(m) || m = msgpack(VaultData) || zero padding to a multiple of 4096 bytes
//! ```
//!
//! The whole header is authenticated: it is the AAD of the payload.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::kdf::derive_kek;
use crate::store::MAX_VAULT_BYTES;
use crate::{KdfParams, Protocol, VaultData, VaultError};

pub(crate) const MAGIC: &[u8; 8] = b"RMVAULT\0";
/// 1: original format. 2: same layout, used for vaults with central credentials so that
/// RAK 1.0 (which knows only 1) refuses them instead of dropping data on save.
/// 3: team vaults (`vault_id` set), so that older versions refuse them.
/// 4: 1.5: audit log and folder icons. Every save writes 4, so that 1.4 refuses the file
/// instead of dropping the new fields.
/// 5: 1.6: serial and Hyper-V sessions. Written only when the vault holds one (see
/// [`needs_v5`]), so that a vault without them stays readable by 1.5.
pub(crate) const FORMAT_VERSION: u16 = 5;
/// The version every save writes unless [`needs_v5`].
const BASE_VERSION: u16 = 4;
/// The format version of team vaults (1.4); files at this version are still recognised
/// as team files when reading and merging.
pub(crate) const TEAM_VERSION: u16 = 3;
const KDF_ARGON2ID: u8 = 1;
const PREFIX_LEN: usize = 55;
const REVISION_OFFSET: usize = 127;
pub(crate) const PAYLOAD_OFFSET: usize = 159;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const PAD_BLOCK: usize = 4096;

/// The highest revision a write gives a vault file. Each write adds one, so no real file ever gets
/// near any of these three limits: a file above the other two is refused before any PC remembers it
/// as the newest state it saw ([`crate::Floor::check`]).
pub const MAX_REVISION: u64 = 1 << 62;
/// The highest revision a PC takes that never saw the vault before.
pub const MAX_FIRST_REVISION: u64 = 1 << 40;
/// How far above the newest state it saw a PC takes a file at most. Enough for one that was away
/// for years, and so little that nobody gets near [`MAX_REVISION`] step by step: each step
/// has to be taken over first.
pub const MAX_REVISION_STEP: u64 = 1 << 32;

/// The revision of the write after `revision`. An error from [`MAX_REVISION`] on: a PC that knows
/// such a vault can still open it and write a copy, which starts again.
pub(crate) fn next_revision(revision: u64) -> Result<u64, VaultError> {
    revision.checked_add(1).filter(|r| *r <= MAX_REVISION).ok_or(VaultError::Corrupt)
}

/// The data key wrapped with the KEK for one format version (the version is part of the
/// wrap's AAD). Not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wrap {
    pub nonce: [u8; 24],
    pub wrapped: [u8; 48],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub version: u16,
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub revision: u64,
    /// Wrap per format version (index = version - 1). The one of `version` is always
    /// present; the others only where the KEK was known (create, open, password change).
    pub wraps: [Option<Wrap>; 5],
}

/// Whether `data` holds something a 1.5 reader would drop: a serial or Hyper-V session.
pub(crate) fn needs_v5(data: &VaultData) -> bool {
    data.sessions.iter().any(|s| {
        matches!(s.protocol, Protocol::Serial | Protocol::HyperV) || s.options.serial.is_some() || s.options.hyperv_vm.is_some()
    })
}

impl Header {
    pub(crate) fn wrap(&self) -> &Wrap {
        self.wraps[usize::from(self.version) - 1].as_ref().expect("wrap of the header's own version")
    }

    /// The header to write `data` with: version 4 (1.5), or 5 when `data` holds a serial or
    /// Hyper-V session; for team and personal vaults alike.
    pub(crate) fn for_data(&self, data: &VaultData) -> Result<Header, VaultError> {
        let version = if needs_v5(data) { FORMAT_VERSION } else { BASE_VERSION };
        if self.wraps[usize::from(version) - 1].is_none() {
            return Err(VaultError::Corrupt);
        }
        Ok(Header { version, ..self.clone() })
    }

    /// Parse and validate the header without any key derivation.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Header, VaultError> {
        Self::parse_with_max(bytes, FORMAT_VERSION)
    }

    /// As [`Self::parse`], for a reader that knows versions up to `max` (tests: RAK 1.0).
    pub(crate) fn parse_with_max(bytes: &[u8], max: u16) -> Result<Header, VaultError> {
        if bytes.len() < PAYLOAD_OFFSET + TAG_LEN {
            return Err(VaultError::Corrupt);
        }
        if &bytes[0..8] != MAGIC {
            return Err(VaultError::Corrupt);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version > max {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if version == 0 {
            return Err(VaultError::Corrupt);
        }
        if bytes[10] != KDF_ARGON2ID {
            return Err(VaultError::UnsupportedKdfParams);
        }
        let u32_at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().expect("a 4-byte range"));
        let kdf = KdfParams { m_cost_kib: u32_at(11), t_cost: u32_at(15), p_cost: u32_at(19) };
        kdf.validate()?;
        let revision = u64::from_le_bytes(bytes[127..135].try_into().expect("an 8-byte range"));
        let mut wraps = [None, None, None, None, None];
        wraps[usize::from(version) - 1] = Some(Wrap {
            nonce: bytes[55..79].try_into().expect("a 24-byte range"),
            wrapped: bytes[79..127].try_into().expect("a 48-byte range"),
        });
        Ok(Header { version, kdf, salt: bytes[23..55].try_into().expect("a 32-byte range"), revision, wraps })
    }
}

/// Header bytes 0..55: the AAD of the wrapped data key (and the start of the payload AAD).
fn prefix_for(version: u16, kdf: &KdfParams, salt: &[u8; 32]) -> [u8; PREFIX_LEN] {
    let mut b = [0u8; PREFIX_LEN];
    b[0..8].copy_from_slice(MAGIC);
    b[8..10].copy_from_slice(&version.to_le_bytes());
    b[10] = KDF_ARGON2ID;
    b[11..15].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    b[15..19].copy_from_slice(&kdf.t_cost.to_le_bytes());
    b[19..23].copy_from_slice(&kdf.p_cost.to_le_bytes());
    b[23..55].copy_from_slice(salt);
    b
}

/// Wrap `dek` with `kek` for one format version, with a fresh nonce.
fn wrap_for(version: u16, kek: &[u8; 32], dek: &[u8; 32], kdf: &KdfParams, salt: &[u8; 32]) -> Result<Wrap, VaultError> {
    let nonce = random::<24>();
    let ct = cipher(kek)
        .encrypt(&XNonce::from(nonce), Payload { msg: dek.as_ref(), aad: &prefix_for(version, kdf, salt) })
        .map_err(|_| VaultError::Corrupt)?;
    let mut wrapped = [0u8; 48];
    wrapped.copy_from_slice(&ct);
    Ok(Wrap { nonce, wrapped })
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system RNG unavailable");
    b
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key).into())
}

/// New header (version 1) with fresh random salt and DEK, wrapped for all versions;
/// revision 0.
pub(crate) fn new_header(password: &str, kdf: KdfParams) -> Result<(Header, Zeroizing<[u8; 32]>), VaultError> {
    let dek = Zeroizing::new(random::<32>());
    let salt = random::<32>();
    let kek = derive_kek(password, &salt, &kdf)?;
    let wraps = [
        Some(wrap_for(1, &kek, &dek, &kdf, &salt)?),
        Some(wrap_for(2, &kek, &dek, &kdf, &salt)?),
        Some(wrap_for(3, &kek, &dek, &kdf, &salt)?),
        Some(wrap_for(4, &kek, &dek, &kdf, &salt)?),
        Some(wrap_for(5, &kek, &dek, &kdf, &salt)?),
    ];
    Ok((Header { version: 1, kdf, salt, revision: 0, wraps }, dek))
}

/// The first `PAYLOAD_OFFSET` bytes of a file: header fields and the payload nonce.
pub(crate) fn header_bytes(header: &Header, payload_nonce: &[u8; 24]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD_OFFSET + PAD_BLOCK + TAG_LEN);
    out.extend_from_slice(&prefix_for(header.version, &header.kdf, &header.salt));
    out.extend_from_slice(&header.wrap().nonce);
    out.extend_from_slice(&header.wrap().wrapped);
    out.extend_from_slice(&header.revision.to_le_bytes());
    out.extend_from_slice(payload_nonce);
    debug_assert_eq!(out.len(), PAYLOAD_OFFSET);
    out
}

/// Counts bytes written, keeps none.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialise, pad and encrypt `data`. Every call uses a fresh payload nonce. A file above
/// [`MAX_VAULT_BYTES`], which no RAK would read again, is refused: [`VaultError::Io`].
pub(crate) fn encode(header: &Header, dek: &[u8; 32], data: &VaultData) -> Result<Vec<u8>, VaultError> {
    let mut out = header_bytes(header, &random::<24>());

    // Measure first, then serialise into a buffer of exactly that size: growing a Vec
    // would leave earlier, unwiped copies of the plaintext on the heap.
    let mut counter = ByteCounter(0);
    rmp_serde::encode::write_named(&mut counter, data).map_err(|_| VaultError::Serialization)?;
    let padded_len = (4 + counter.0).div_ceil(PAD_BLOCK) * PAD_BLOCK;
    if (PAYLOAD_OFFSET + padded_len + TAG_LEN) as u64 > MAX_VAULT_BYTES {
        return Err(std::io::Error::from(std::io::ErrorKind::FileTooLarge).into());
    }
    let mut msg = Zeroizing::new(Vec::with_capacity(counter.0));
    rmp_serde::encode::write_named(&mut *msg, data).map_err(|_| VaultError::Serialization)?;
    debug_assert_eq!(msg.len(), counter.0);
    let len = u32::try_from(msg.len()).map_err(|_| VaultError::Serialization)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(padded_len));
    plain.extend_from_slice(&len.to_le_bytes());
    plain.extend_from_slice(&msg);
    plain.resize(padded_len, 0);

    let nonce: [u8; 24] = out[REVISION_OFFSET + 8..PAYLOAD_OFFSET].try_into().expect("the 24-byte nonce range");
    let ct = cipher(dek)
        .encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: &out[..PAYLOAD_OFFSET] })
        .map_err(|_| VaultError::Corrupt)?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a vault file with the master password.
pub(crate) fn decode(bytes: &[u8], password: &str) -> Result<(Header, Zeroizing<[u8; 32]>, VaultData), VaultError> {
    let header = Header::parse(bytes)?;
    let kek = derive_kek(password, &header.salt, &header.kdf)?;
    decode_with_kek(bytes, &kek)
}

/// The data key `wrap` holds for the header prefix `version`, `kdf`, `salt`, unwrapped with
/// `kek`. [`VaultError::WrongPasswordOrCorrupt`] if `kek` is not the key it was wrapped with.
pub(crate) fn unwrap_dek(
    kek: &[u8; 32],
    version: u16,
    kdf: &KdfParams,
    salt: &[u8; 32],
    wrap: &Wrap,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let dek_vec = Zeroizing::new(
        cipher(kek)
            .decrypt(&XNonce::from(wrap.nonce), Payload { msg: &wrap.wrapped, aad: &prefix_for(version, kdf, salt) })
            .map_err(|_| VaultError::WrongPasswordOrCorrupt)?,
    );
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);
    Ok(dek)
}

/// Open a vault file with its key-encryption key (the Argon2id output of the master
/// password): [`decode`] after the key derivation.
pub(crate) fn decode_with_kek(bytes: &[u8], kek: &[u8; 32]) -> Result<(Header, Zeroizing<[u8; 32]>, VaultData), VaultError> {
    let header = Header::parse(bytes)?;
    // The AAD is the file's own prefix, as written (bytes[..PREFIX_LEN]).
    let dek = unwrap_dek(kek, header.version, &header.kdf, &header.salt, header.wrap())?;
    let (mut header, data) = decode_with_dek(bytes, &dek)?;
    // The KEK is known only now: prepare the wraps of the other versions, so a later save
    // can switch between 1 to 5 without asking for the password.
    for other in (1..=FORMAT_VERSION).filter(|v| *v != header.version) {
        header.wraps[usize::from(other) - 1] = Some(wrap_for(other, kek, &dek, &header.kdf, &header.salt)?);
    }
    Ok((header, dek, data))
}

/// Open a vault file with an already known DEK (re-reading after a save).
pub(crate) fn decode_with_dek(bytes: &[u8], dek: &[u8; 32]) -> Result<(Header, VaultData), VaultError> {
    let header = Header::parse(bytes)?;
    let nonce: [u8; 24] = bytes[REVISION_OFFSET + 8..PAYLOAD_OFFSET].try_into().expect("the 24-byte nonce range");
    let plain = Zeroizing::new(
        cipher(dek)
            .decrypt(&XNonce::from(nonce), Payload { msg: &bytes[PAYLOAD_OFFSET..], aad: &bytes[..PAYLOAD_OFFSET] })
            .map_err(|_| VaultError::Corrupt)?,
    );
    if plain.len() < 4 {
        return Err(VaultError::Corrupt);
    }
    let len = u32::from_le_bytes(plain[0..4].try_into().expect("a 4-byte range")) as usize;
    if len > plain.len() - 4 {
        return Err(VaultError::Corrupt);
    }
    let data: VaultData = rmp_serde::from_slice(&plain[4..4 + len]).map_err(|_| VaultError::Serialization)?;
    Ok((header, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use crate::Secret;
    use std::time::{Duration, Instant};

    fn fast() -> KdfParams {
        KdfParams::MIN
    }

    fn session(host: &str, pw: &str) -> Session {
        Session {
            id: Uuid::new_v4(),
            folder: None,
            name: "s".into(),
            protocol: Protocol::Ssh,
            host: host.into(),
            port: 22,
            username: None,
            auth: Auth::Password { password: Secret::new(pw.into()) },
            favorite: false,
            notes: String::new(),
            options: SessionOptions::default(),
            modified_ms: 0,
            modified_by: None,
        }
    }

    fn data_with(n: usize) -> VaultData {
        let mut d = VaultData::default();
        for i in 0..n {
            d.sessions.push(session(&format!("host{i}.example"), "pw"));
        }
        d
    }

    fn sealed(password: &str, data: &VaultData) -> Vec<u8> {
        let (header, dek) = new_header(password, fast()).unwrap();
        encode(&header, &dek, data).unwrap()
    }

    #[test]
    fn roundtrip() {
        let d = data_with(2);
        let b = sealed("pw", &d);
        let (_, _, back) = decode(&b, "pw").unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn roundtrip_with_dek() {
        let d = data_with(1);
        let (header, dek) = new_header("pw", fast()).unwrap();
        let b = encode(&header, &dek, &d).unwrap();
        let (h2, back) = decode_with_dek(&b, &dek).unwrap();
        assert_eq!(back, d);
        assert_eq!(h2.salt, header.salt);
    }

    #[test]
    fn wrong_password_rejected() {
        let b = sealed("pw", &data_with(1));
        assert!(matches!(decode(&b, "falsch"), Err(VaultError::WrongPasswordOrCorrupt)));
    }

    #[test]
    fn empty_password_rejected() {
        assert!(matches!(new_header("", fast()), Err(VaultError::EmptyPassword)));
    }

    #[test]
    fn tamper_any_region_rejected() {
        let b = sealed("pw", &data_with(1));
        let mid = PAYLOAD_OFFSET + (b.len() - PAYLOAD_OFFSET) / 2;
        for off in [0, 9, 10, 12, 30, 60, 100, 130, 140, mid, b.len() - 1] {
            let mut t = b.clone();
            t[off] ^= 0x01;
            assert!(decode(&t, "pw").is_err(), "offset {off} accepted");
        }
    }

    #[test]
    fn truncated_rejected() {
        let b = sealed("pw", &data_with(1));
        for n in [0, 8, 100, 158, 159, b.len() - 1] {
            assert!(decode(&b[..n], "pw").is_err(), "len {n} accepted");
        }
    }

    #[test]
    fn old_reader_rejects_v2_with_unsupported_version() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        let mut data = VaultData::default();
        data.credentials.push(crate::Credential {
            id: Uuid::new_v4(),
            name: "c".into(),
            username: "u".into(),
            password: Secret::new("p".into()),
            notes: String::new(),
            modified_ms: 0,
            modified_by: None,
        });
        let bytes = encode(&Header { version: 2, ..h.clone() }, &dek, &data).unwrap();
        assert!(matches!(Header::parse_with_max(&bytes, 1), Err(VaultError::UnsupportedVersion(2))));
        assert!(Header::parse(&bytes).is_ok());
    }

    #[test]
    fn v1_vault_without_credentials_field_loads() {
        #[derive(serde::Serialize)]
        struct OldData {
            schema: u32,
            folders: Vec<Folder>,
            sessions: Vec<Session>,
            known_hosts: Vec<KnownHost>,
        }
        let old = OldData { schema: 1, folders: vec![], sessions: vec![], known_hosts: vec![] };
        let msg = rmp_serde::to_vec_named(&old).unwrap();
        let data: VaultData = rmp_serde::from_slice(&msg).unwrap();
        assert!(data.credentials.is_empty());
    }

    #[test]
    fn credential_auth_roundtrips() {
        let a = Auth::Credential { id: Uuid::from_u128(7) };
        let b: Auth = rmp_serde::from_slice(&rmp_serde::to_vec_named(&a).unwrap()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn future_version_rejected() {
        let mut b = sealed("pw", &data_with(1));
        b[8] = 6;
        assert!(matches!(decode(&b, "pw"), Err(VaultError::UnsupportedVersion(6))));
    }

    fn version_of(bytes: &[u8]) -> u16 {
        Header::parse(bytes).unwrap().version
    }

    fn team_data() -> VaultData {
        let mut d = data_with(1);
        d.vault_id = Some(Uuid::from_u128(9));
        d
    }

    #[test]
    fn vault_id_round_trips_in_a_v4_file() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        let d = team_data();
        let b = encode(&h.for_data(&d).unwrap(), &dek, &d).unwrap();
        assert_eq!(version_of(&b), 4);
        let (_, _, back) = decode(&b, "pw").unwrap();
        assert_eq!(back.vault_id, d.vault_id);
    }

    #[test]
    fn v3_refused_by_a_reader_that_knows_only_2() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        let d = team_data();
        let b = encode(&Header { version: 3, ..h.clone() }, &dek, &d).unwrap();
        assert!(matches!(Header::parse_with_max(&b, 2), Err(VaultError::UnsupportedVersion(3))));
    }

    #[test]
    fn v1_file_becomes_a_team_vault_at_v4() {
        let old = sealed("pw", &data_with(1));
        assert_eq!(version_of(&old), 1);
        let (h, dek, mut data) = decode(&old, "pw").unwrap();
        data.vault_id = Some(Uuid::from_u128(5));
        let b = encode(&h.for_data(&data).unwrap(), &dek, &data).unwrap();
        assert_eq!(version_of(&b), 4);
        let (_, _, back) = decode(&b, "pw").unwrap();
        assert_eq!(back.vault_id, Some(Uuid::from_u128(5)));
    }

    #[test]
    fn old_payload_without_new_fields_loads() {
        #[derive(serde::Serialize)]
        struct OldFolder {
            id: Uuid,
            parent: Option<Uuid>,
            name: String,
            modified_ms: i64,
        }
        #[derive(serde::Serialize)]
        struct OldData {
            schema: u32,
            folders: Vec<OldFolder>,
            sessions: Vec<Session>,
            known_hosts: Vec<KnownHost>,
        }
        let old = OldData {
            schema: 1,
            folders: vec![OldFolder { id: Uuid::from_u128(1), parent: None, name: "f".into(), modified_ms: 1 }],
            sessions: vec![],
            known_hosts: vec![],
        };
        let data: VaultData = rmp_serde::from_slice(&rmp_serde::to_vec_named(&old).unwrap()).unwrap();
        assert_eq!(data.vault_id, None);
        assert_eq!(data.last_writer, None);
        assert_eq!(data.folders[0].modified_by, None);
    }

    #[test]
    fn kdf_params_out_of_range_rejected_before_derivation() {
        let mut b = sealed("pw", &data_with(1));
        b[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
        let t = Instant::now();
        assert!(matches!(decode(&b, "pw"), Err(VaultError::UnsupportedKdfParams)));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn padding_hides_entry_count() {
        let a = sealed("pw", &data_with(1));
        let b = sealed("pw", &data_with(5));
        assert_eq!(a.len(), b.len());
        assert_eq!((a.len() - PAYLOAD_OFFSET - TAG_LEN) % PAD_BLOCK, 0);
    }

    #[test]
    fn each_encode_uses_fresh_nonce() {
        let d = data_with(1);
        let (header, dek) = new_header("pw", fast()).unwrap();
        let a = encode(&header, &dek, &d).unwrap();
        let b = encode(&header, &dek, &d).unwrap();
        assert_ne!(a[135..159], b[135..159]);
        assert_ne!(a[PAYLOAD_OFFSET..], b[PAYLOAD_OFFSET..]);
    }

    #[test]
    fn no_plaintext_in_output() {
        let mut d = VaultData::default();
        d.sessions.push(session("geheim.example", "Sup3rGeheim!"));
        let b = sealed("pw", &d);
        for needle in [&b"geheim.example"[..], &b"Sup3rGeheim!"[..]] {
            assert!(!b.windows(needle.len()).any(|w| w == needle));
        }
    }

    #[test]
    fn nfc_and_nfd_passwords_are_equivalent() {
        let b = sealed("M\u{fc}ller", &data_with(1));
        assert!(decode(&b, "Mu\u{308}ller").is_ok());
    }

    #[test]
    fn every_save_writes_version_4() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        for d in [data_with(1), team_data()] {
            assert_eq!(h.for_data(&d).unwrap().version, 4);
            assert_eq!(version_of(&encode(&h.for_data(&d).unwrap(), &dek, &d).unwrap()), 4);
        }
    }

    fn data_with_protocol(protocol: Protocol) -> VaultData {
        let mut d = data_with(1);
        d.sessions[0].protocol = protocol;
        d
    }

    fn written(d: &VaultData) -> Vec<u8> {
        let (h, dek) = new_header("pw", fast()).unwrap();
        encode(&h.for_data(d).unwrap(), &dek, d).unwrap()
    }

    #[test]
    fn plain_vault_stays_format_4() {
        let mut d = VaultData::default();
        for p in [Protocol::Ssh, Protocol::Telnet, Protocol::Sftp, Protocol::Rdp, Protocol::Vnc] {
            d.sessions.push(data_with_protocol(p).sessions.remove(0));
        }
        d.sessions[4].username = Some("admin".into()); // VNC with a username
        assert!(!needs_v5(&d));
        assert_eq!(version_of(&written(&d)), 4);
        assert_eq!(version_of(&written(&team_data())), 4);
    }

    #[test]
    fn serial_session_writes_format_5() {
        let d = data_with_protocol(Protocol::Serial);
        assert!(needs_v5(&d));
        assert_eq!(version_of(&written(&d)), 5);
        assert_eq!(version_of(&written(&data_with_protocol(Protocol::HyperV))), 5);
    }

    #[test]
    fn hyperv_vm_writes_format_5() {
        let mut d = data_with(1);
        d.sessions[0].options.hyperv_vm = Some("vm01".into());
        assert_eq!(version_of(&written(&d)), 5);
        let mut d = data_with(1);
        d.sessions[0].options.serial = Some(SerialLine::default());
        assert_eq!(version_of(&written(&d)), 5);
    }

    #[test]
    fn rak_15_reader_refuses_format_5() {
        let b = written(&data_with_protocol(Protocol::Serial));
        assert!(matches!(Header::parse_with_max(&b, 4), Err(VaultError::UnsupportedVersion(5))));
        let b = written(&data_with(1));
        assert!(Header::parse_with_max(&b, 4).is_ok());
    }

    #[test]
    fn v4_file_is_refused_by_a_version3_reader() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        let d = data_with(1);
        let b = encode(&h.for_data(&d).unwrap(), &dek, &d).unwrap();
        assert!(matches!(Header::parse_with_max(&b, 3), Err(VaultError::UnsupportedVersion(4))));
    }

    #[test]
    fn v1_v2_v3_files_still_open_and_save_as_v4() {
        let (h, dek) = new_header("pw", fast()).unwrap();
        for version in 1..=3u16 {
            let mut d = data_with(1);
            if version == 3 {
                d.vault_id = Some(Uuid::from_u128(9));
            }
            let old = encode(&Header { version, ..h.clone() }, &dek, &d).unwrap();
            assert_eq!(version_of(&old), version);
            let (h2, dek2, data) = decode(&old, "pw").unwrap();
            assert_eq!(data, d);
            let b = encode(&h2.for_data(&data).unwrap(), &dek2, &data).unwrap();
            assert_eq!(version_of(&b), 4);
            assert_eq!(decode(&b, "pw").unwrap().2, d);
        }
    }

    #[test]
    fn folder_icon_and_color_round_trip_and_unknown_keys_survive() {
        let mut d = data_with(1);
        d.folders.push(Folder {
            id: Uuid::from_u128(3),
            parent: None,
            name: "f".into(),
            modified_ms: 1,
            modified_by: None,
            icon: Some("rocket".into()),
            color: Some("magenta".into()),
        });
        let b = sealed("pw", &d);
        let (_, _, back) = decode(&b, "pw").unwrap();
        assert_eq!(back.folders[0].icon.as_deref(), Some("rocket"));
        assert_eq!(back.folders[0].color.as_deref(), Some("magenta"));
    }

    #[test]
    fn folder_without_icon_fields_reads_as_none() {
        #[derive(serde::Serialize)]
        struct OldFolder {
            id: Uuid,
            parent: Option<Uuid>,
            name: String,
            modified_ms: i64,
            modified_by: Option<String>,
        }
        let old = OldFolder { id: Uuid::from_u128(1), parent: None, name: "f".into(), modified_ms: 1, modified_by: None };
        let f: Folder = rmp_serde::from_slice(&rmp_serde::to_vec_named(&old).unwrap()).unwrap();
        assert_eq!((f.icon, f.color), (None, None));
    }
}
