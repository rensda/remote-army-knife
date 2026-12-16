//! Fuzzing entry points (feature `fuzzing`): no Argon2, a fixed key instead, so every
//! input reaches the parsers quickly. None of this is part of the normal build.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::format::{self, Header, Wrap, FORMAT_VERSION, PAYLOAD_OFFSET};
use crate::model::*;
use crate::{KdfParams, Secret};

const DEK: [u8; 32] = [7; 32];

/// The file header parser alone.
pub fn header(data: &[u8]) {
    std::hint::black_box(Header::parse(std::hint::black_box(data)).is_ok());
}

/// `data` is the decrypted payload (length prefix + msgpack + padding) of a vault: it is
/// encrypted with a fixed key into a well-formed file and opened again, so the length
/// check and the msgpack decoder see arbitrary content.
pub fn payload(data: &[u8]) {
    let file = seal(data);
    std::hint::black_box(format::decode_with_dek(&file, &DEK).is_ok());
}

fn fixed_header() -> Header {
    header_v(FORMAT_VERSION)
}

fn header_v(version: u16) -> Header {
    Header {
        version,
        kdf: KdfParams::MIN,
        salt: [1; 32],
        revision: 3,
        wraps: [
            Some(Wrap { nonce: [2; 24], wrapped: [3; 48] }),
            Some(Wrap { nonce: [5; 24], wrapped: [6; 48] }),
            Some(Wrap { nonce: [8; 24], wrapped: [9; 48] }),
            Some(Wrap { nonce: [11; 24], wrapped: [12; 48] }),
            Some(Wrap { nonce: [14; 24], wrapped: [15; 48] }),
        ],
    }
}

/// A file whose payload is exactly `plain`, encrypted with the fixed key.
fn seal(plain: &[u8]) -> Vec<u8> {
    let mut out = format::header_bytes(&fixed_header(), &[4; 24]);
    debug_assert_eq!(out.len(), PAYLOAD_OFFSET);
    let ct = XChaCha20Poly1305::new(&DEK.into())
        .encrypt(&XNonce::from([4; 24]), Payload { msg: plain, aad: &out[..PAYLOAD_OFFSET] })
        .expect("encrypting with a 32-byte key cannot fail");
    out.extend_from_slice(&ct);
    out
}

fn sample() -> VaultData {
    let mut data = VaultData::default();
    let folder = Folder {
        id: Uuid::from_u128(1),
        parent: None,
        name: "Kunden".into(),
        modified_ms: 1,
        modified_by: None,
        icon: None,
        color: None,
    };
    data.sessions.push(Session {
        id: Uuid::from_u128(2),
        folder: Some(folder.id),
        name: "web01".into(),
        protocol: Protocol::Ssh,
        host: "web01.example".into(),
        port: 22,
        username: Some("admin".into()),
        auth: Auth::Password { password: Secret::new("pw".into()) },
        favorite: true,
        notes: "notes".into(),
        options: SessionOptions::default(),
        modified_ms: 1,
        modified_by: None,
    });
    data.folders.push(folder);
    // a central credential and a session using it (format version 2)
    let cred = Credential {
        id: Uuid::from_u128(3),
        name: "Domain-Admin".into(),
        username: "CORP\\admin".into(),
        password: Secret::new("pw2".into()),
        notes: String::new(),
        modified_ms: 1,
        modified_by: None,
    };
    let mut via = data.sessions[0].clone();
    via.id = Uuid::from_u128(4);
    via.auth = Auth::Credential { id: cred.id };
    data.sessions.push(via);
    data.credentials.push(cred);
    data
}

/// Seeds: valid files of version 2 and 3, and one with an unknown version (6).
pub fn seeds_header() -> Vec<Vec<u8>> {
    let file = format::encode(&header_v(2), &DEK, &sample()).expect("the fixed sample encodes");
    let mut team = sample();
    team.vault_id = Some(Uuid::from_u128(5));
    team.last_writer = Some(Writer { who: "anna@PC1".into(), at_ms: 1 });
    team.folders[0].modified_by = Some("anna@PC1".into());
    let v3 = format::encode(&header_v(3), &DEK, &team).expect("the fixed sample encodes");
    let mut newer = file.clone();
    newer[8] = 6;
    vec![file, v3, newer]
}

/// Seeds: the plaintext payload of a valid vault, and of an empty one.
pub fn seeds_payload() -> Vec<Vec<u8>> {
    [sample(), VaultData::default()]
        .iter()
        .map(|d| {
            let msg = rmp_serde::to_vec_named(d).expect("the fixed sample serializes");
            let mut p = (msg.len() as u32).to_le_bytes().to_vec();
            p.extend_from_slice(&msg);
            p
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_are_valid() {
        let file = &seeds_header()[0];
        assert!(Header::parse(file).is_ok());
        for p in seeds_payload() {
            let (_, data) = format::decode_with_dek(&seal(&p), &DEK).expect("seed payload opens");
            let _ = data;
        }
        let data = format::decode_with_dek(&seal(&seeds_payload()[0]), &DEK).unwrap().1;
        assert_eq!(data.sessions.len(), 2);
        assert_eq!(data.credentials.len(), 1);
    }
}
