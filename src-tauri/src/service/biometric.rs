//! Biometric unlock (spec 21; the logic is in crate::biometric).

use super::*;

impl VaultService {
    /// Open the vault file at `path` with its unlock key: the way of [`Self::vault_open`]
    /// (settings-reset refusal, back-off, mark, epoch, lock file, bindings, audit), only
    /// without the key derivation. Never takes over an older file.
    pub fn vault_open_with_key(&mut self, path: &Path, key: &rm_vault::UnlockKey) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        Self::open_with_key_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, key)
    }

    /// [`Self::vault_open_with_key`] with the service behind `svc`, as
    /// [`Self::open_outside`]: the back-off runs without its lock.
    pub fn open_with_key_outside<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        key: &rm_vault::UnlockKey,
    ) -> Res<OpenResult> {
        let canonical = canonical_path(path);
        unlock_outside(
            svc,
            |s| s.open_begin(&canonical),
            |plan| {
                std::thread::sleep(plan.delay);
                UnlockedVault::open_above_with_key(path, key, plan.mark, None)
            },
            |s, plan, opened| s.open_finish(path, &canonical, None, plan, opened),
        )
    }

    /// The open vault for biometric enrolment: its file, its mark key ([`mark_key`]) and
    /// what checks the master password against its key. `vault.locked` if none is open.
    pub fn biometric_target(&self) -> Res<(PathBuf, String, rm_vault::KeyCheck)> {
        let v = self.vault()?;
        let canonical = self.mark_path.clone().unwrap_or_else(|| canonical_path(v.path()));
        Ok((v.path().to_path_buf(), mark_key(v.data.vault_id, &canonical), v.key_check()))
    }

    /// Change the biometric enrolments in the settings and write them. The core alone
    /// changes them; `settings_set` keeps them.
    pub fn biometric_update<R>(&mut self, change: impl FnOnce(&mut Settings) -> R) -> (R, std::io::Result<()>) {
        let r = change(&mut self.settings);
        let saved = self.settings.save(&self.data_dir);
        (r, saved)
    }

    /// Where the wrapped unlock keys are kept: `<data dir>/biometric`.
    pub fn biometric_dir(&self) -> PathBuf {
        self.data_dir.join("biometric")
    }
}
