//! Fixtures shared by the command tests.

use super::*;
use rm_vault::KdfParams;

pub(super) fn state() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
    (dir, state)
}

pub(super) fn target(
    host: &str,
    user: Option<&str>,
    protocol: rm_vault::Protocol,
    kind: crate::dto::SecretKind,
    name: Option<&str>,
) -> crate::dto::TargetDto {
    crate::dto::TargetDto {
        host: host.into(),
        port: protocol.default_port(),
        username: user.map(String::from),
        protocol: Some(protocol),
        secret_kind: kind,
        secret_name: name.map(String::from),
        tunnel_name: None,
        tunnel_target: None,
        vm: None,
    }
}

/// A new session of `protocol` at `host.example`, without a stored secret.
pub(super) fn session_input(protocol: rm_vault::Protocol) -> SessionInput {
    SessionInput {
        id: None,
        folder_id: None,
        name: "s".into(),
        protocol,
        host: "host.example".into(),
        port: protocol.default_port(),
        username: None,
        favorite: false,
        notes: String::new(),
        auth: AuthInput { kind: AuthKind::None, password: None, private_key: None, passphrase: None, credential_id: None },
        options: SessionOptionsDto::default(),
        base_modified_ms: None,
        overwrite: false,
        shown: None,
        picked_jump: None,
    }
}

/// A new team vault with a [`session_input`] in it: its id and the address the "unencrypted"
/// warning names for it.
pub(super) fn unencrypted_session(dir: &tempfile::TempDir, state: &AppState, protocol: rm_vault::Protocol) -> (String, AddressDto) {
    state.svc().vault_create(&dir.path().join("v.rmvault"), "master").unwrap();
    let id = state.svc().session_save(session_input(protocol)).unwrap();
    (id, AddressDto::new("host.example", protocol.default_port(), None))
}
