//! Fixtures shared by the command tests.

use super::*;
use rm_vault::KdfParams;

pub(super) fn state() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(VaultService::new(dir.path().join("data"), Some(KdfParams::MIN)));
    (dir, state)
}
