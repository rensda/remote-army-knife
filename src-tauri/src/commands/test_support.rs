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
    }
}
