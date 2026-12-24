//! Biometric unlock (spec 21; the logic is in crate::biometric).

use super::*;

/// What an enrolment needs of the open vault: its file, its `vault_id` and names (together the
/// settings keys of the enrolment), and what checks the master password against its key.
pub struct BiometricTarget {
    pub path: PathBuf,
    pub vault_id: Option<Uuid>,
    pub names: VaultNames,
    pub check: rm_vault::KeyCheck,
}

impl VaultService {
    /// Open the vault file at `path` with its unlock key: the way of [`Self::vault_open`]
    /// (settings-reset refusal, back-off, mark, epoch, lock file, bindings, audit), only
    /// without the key derivation. Never takes over an older file.
    pub fn vault_open_with_key(&mut self, path: &Path, key: &rm_vault::UnlockKey) -> Res<OpenResult> {
        let cell = RefCell::new(self);
        let names = VaultNames::resolve_patiently(path);
        Self::open_with_key_outside(|| RefMut::map(cell.borrow_mut(), |s| &mut **s), path, names, key)
    }

    /// [`Self::vault_open_with_key`] with the service behind `svc`, as
    /// [`Self::open_outside`]: the back-off runs without its lock. `names`: those of the file at
    /// `path` ([`VaultNames::resolve`]).
    pub fn open_with_key_outside<G: DerefMut<Target = VaultService>>(
        svc: impl Fn() -> G,
        path: &Path,
        names: std::io::Result<VaultNames>,
        key: &rm_vault::UnlockKey,
    ) -> Res<OpenResult> {
        let open = |marks: &FileMarks| UnlockedVault::open_above_with_key(path, key, |file| marks.floor_for(&file.key), None);
        Self::open_outside_by(svc, path, names, None, open)
    }

    /// The open vault for biometric enrolment. `vault.locked` if none is open.
    pub fn biometric_target(&self) -> Res<BiometricTarget> {
        let v = self.vault()?;
        let names = self.mark_names.clone().unwrap_or_else(|| VaultNames::given(v.path()));
        Ok(BiometricTarget { path: v.path().to_path_buf(), vault_id: v.data.vault_id, names, check: v.key_check() })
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
