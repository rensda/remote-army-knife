//! App settings.

use super::*;

impl VaultService {
    pub fn settings_get(&self) -> Settings {
        self.settings.clone()
    }

    /// Settings from the UI. The list of recent vaults belongs to the core (it changes on
    /// every open): a dialog opened earlier must not reset it with its old copy.
    pub fn settings_set(&mut self, mut settings: Settings) -> Res<()> {
        settings.recent_vaults = self.settings.recent_vaults.clone();
        settings.pending_recovery = self.settings.pending_recovery.clone();
        // Personal session values are set through their own commands only.
        settings.personal = self.settings.personal.clone();
        // High-water marks only rise, and only the core raises them.
        settings.marks = self.settings.marks.clone();
        // So do the audit chain marks: they move only after a check (plan 13).
        settings.audit_marks = self.settings.audit_marks.clone();
        // What the user acknowledged goes through the core's own question.
        settings.audit_acks = self.settings.audit_acks.clone();
        // What this PC confirmed (M5) is the core's alone, as are the targets in `personal`.
        settings.binding_baseline = self.settings.binding_baseline.clone();
        settings.insecure_acks_read = self.settings.insecure_acks_read.clone();
        // So are the serial ports it may open: the core asks natively first.
        settings.approved_serial_ports = self.settings.approved_serial_ports.clone();
        settings.key_pins = self.settings.key_pins.clone();
        // When the core last asked GitHub; the UI only switches the start check on or off.
        settings.update_last_check_ms = self.settings.update_last_check_ms;
        // The collapsed folders change through their own command; a UI copy is only as new as its load.
        settings.tree_collapsed = self.settings.tree_collapsed.clone();
        // Biometric enrolments change through their own commands, after the master password.
        settings.biometric = self.settings.biometric.clone();
        // A file that could not be read is not replaced by the UI's copy either: `vault.io`.
        settings.unreadable = self.settings.unreadable;
        // Only the user's acknowledgement ends the notice (`settings_reset_acknowledge`).
        settings.settings_reset = self.settings.settings_reset.clone();
        settings.save(&self.data_dir).map_err(|_| CommandError::new("vault.io"))?;
        self.settings = settings;
        Ok(())
    }

    /// Remember when the core last asked GitHub for updates (ms since 1970). A failed save
    /// only means the next start checks again.
    pub fn note_update_check(&mut self, now_ms: i64) {
        self.settings.update_last_check_ms = Some(now_ms);
        let _ = self.settings.save(&self.data_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::test_support::*;
    use std::fs;

    #[test]
    fn settings_from_the_ui_do_not_overwrite_recent_vaults() {
        let mut f = unlocked();
        let stale = Settings { recent_vaults: vec![], language: Some("fr".into()), ..f.svc.settings_get() };
        f.svc.settings_set(stale).unwrap();
        let s = f.svc.settings_get();
        assert_eq!(s.language.as_deref(), Some("fr"));
        assert_eq!(s.recent_vaults, vec![f.vault_dir.join("main.rmvault")]);
        assert_eq!(Settings::load(&f.data_dir).recent_vaults, s.recent_vaults);
    }

    #[test]
    fn settings_that_could_not_be_read_stay_on_disk_and_the_vault_still_opens() {
        let f = fixture();
        let file = f.data_dir.join("settings.json");
        let kept = r#"{"language":"fr"}"#;
        // Unreadable when RAK starts (a folder in its place stands in for a held file)…
        fs::create_dir_all(&file).unwrap();
        let mut svc = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        // …and readable again once whatever held it lets go.
        fs::remove_dir(&file).unwrap();
        fs::write(&file, kept).unwrap();
        svc.vault_create(&f.path(), "master").unwrap();
        svc.session_save(ssh("web")).unwrap();
        svc.vault_lock();
        assert_eq!(svc.vault_open(&f.path(), "master").unwrap_err().code, "vault.settings_reset_unconfirmed");
        svc.settings_reset_acknowledge();
        svc.vault_open(&f.path(), "master").unwrap();
        assert_eq!(svc.tree().unwrap().sessions.len(), 1);
        assert_eq!(fs::read_to_string(&file).unwrap(), kept, "create, save, lock and open do not replace it");
        // The settings dialog sends its copy as JSON: the change is reported as not saved.
        let mut from_ui: Settings = serde_json::from_value(serde_json::to_value(svc.settings_get()).unwrap()).unwrap();
        from_ui.language = Some("de".into());
        assert_eq!(svc.settings_set(from_ui).unwrap_err().code, "vault.io");
        assert_eq!(fs::read_to_string(&file).unwrap(), kept);
    }

    #[test]
    fn the_time_of_the_last_update_check_belongs_to_the_core() {
        let mut f = unlocked();
        f.svc.note_update_check(1_800_000_000_000);
        assert_eq!(Settings::load(&f.data_dir).update_last_check_ms, Some(1_800_000_000_000));
        let stale = Settings { update_last_check_ms: None, update_check_on_start: false, ..f.svc.settings_get() };
        f.svc.settings_set(stale).unwrap();
        let s = f.svc.settings_get();
        assert_eq!(s.update_last_check_ms, Some(1_800_000_000_000), "a UI copy does not reset it");
        assert!(!s.update_check_on_start, "the switch is the user's");
    }

    #[test]
    fn the_trusted_keys_belong_to_the_core() {
        let mut f = team();
        let stale = f.svc.settings_get();
        let web = f.svc.session_save(input("web", Protocol::Ssh, keep(AuthKind::None))).unwrap();
        f.svc.session_key_seen(&web, TrustKind::SshHostKey, "host.example", 22, "SHA256:a").unwrap();
        f.svc.settings_set(Settings { favorites_collapsed: true, ..stale }).unwrap();
        let mine = |svc: &VaultService| svc.connect_params(&web, 80, 24, false).unwrap().confirmed_key;
        assert_eq!(mine(&f.svc).as_deref(), Some("SHA256:a"), "a UI copy does not make it forget them");
        let mut next_run = VaultService::new(f.data_dir.clone(), Some(KdfParams::MIN));
        next_run.vault_open(&f.path(), "master").unwrap();
        assert_eq!(mine(&next_run).as_deref(), Some("SHA256:a"));
    }

    #[test]
    fn the_collapsed_folders_belong_to_the_core() {
        let mut f = team();
        let f1 = f.svc.folder_save(None, None, "F1".into(), None, None).unwrap();
        let stale = f.svc.settings_get();
        f.svc.tree_set_collapsed(vec![f1.clone()]).unwrap();
        f.svc.settings_set(Settings { favorites_collapsed: true, ..stale }).unwrap();
        assert!(f.svc.settings_get().favorites_collapsed, "the UI's own field is taken");
        assert_eq!(f.svc.tree_collapsed().unwrap(), [f1], "a UI copy does not reset it");
        assert_eq!(Settings::load(&f.data_dir).tree_collapsed.len(), 1);
    }

    #[test]
    fn settings_from_the_ui_keep_personal_values() {
        let mut f = team();
        let id = f.svc.session_save(ssh("web")).unwrap();
        f.svc.session_set_favorite(&id, true).unwrap();
        let baseline = f.svc.settings_get().binding_baseline;
        let names = f.svc.mark_names.as_ref().unwrap().iter().count();
        assert_eq!(baseline.len(), names, "M5: taken over when it was created");
        assert_eq!(f.svc.settings_get().insecure_acks_read, baseline, "so is what the file holds of confirmed warnings");
        let from_ui = Settings {
            personal: Default::default(),
            binding_baseline: Default::default(),
            insecure_acks_read: Default::default(),
            approved_serial_ports: ["/dev/pts/3".to_string()].into(),
            ..f.svc.settings_get()
        };
        f.svc.settings_set(from_ui).unwrap();
        assert!(f.svc.settings_get().approved_serial_ports.is_empty(), "the UI approves no serial port");
        assert!(f.svc.tree().unwrap().sessions[0].favorite);
        assert_eq!(Settings::load(&f.data_dir).personal, f.svc.settings_get().personal);
        assert_eq!(Settings::load(&f.data_dir).binding_baseline, baseline, "only the core changes it");
        assert_eq!(Settings::load(&f.data_dir).insecure_acks_read, baseline);
    }

    #[test]
    fn mark_key_is_the_canonical_path() {
        use crate::settings::canonical_path;
        let mut f = team();
        let older = fs::read(f.path()).unwrap();
        f.svc.session_save(ssh("web")).unwrap();
        let canon = canonical_path(&f.path());
        #[cfg(windows)]
        assert_eq!(canon, canon.to_lowercase());
        assert!(!canon.starts_with(r"\\?\"));
        let id = f.svc.team_id().unwrap().unwrap();
        let key = crate::settings::mark_key(Some(id), &canon);
        assert_eq!(key, format!("{id}|{canon}"));
        assert_eq!(crate::settings::mark_key(None, &canon), format!("|{canon}"));
        assert_eq!(f.svc.settings_get().marks.get(&key).map(|m| m.revision), Some(revision(&f.path())));
        f.svc.vault_lock();
        fs::write(f.path(), &older).unwrap();

        let plain = f.path().to_string_lossy().into_owned();
        #[allow(unused_mut)]
        let mut spellings = vec![plain.clone()];
        #[cfg(windows)]
        spellings.extend([plain.to_uppercase(), format!(r"\\?\{plain}"), format!("{plain}.")]);
        for s in spellings {
            assert_eq!(canonical_path(Path::new(&s)), canon, "{s}");
            assert_eq!(f.svc.vault_open(Path::new(&s), "master").unwrap_err().code, "vault.rolled_back", "{s}");
        }
        // A path that does not resolve: as given, without the prefix, on Windows in lower case.
        #[cfg(windows)]
        {
            assert_eq!(canonical_path(Path::new(r"\\?\Q:\Gibt\Es\Nicht.rmvault")), r"q:\gibt\es\nicht.rmvault");
            assert_eq!(canonical_path(Path::new(r"\\?\UNC\Server\Freigabe\T.rmvault")), r"\\server\freigabe\t.rmvault");
        }
        let missing = if cfg!(windows) { "gibt/es/nicht.rmvault" } else { "Gibt/Es/Nicht.RMVAULT" };
        assert_eq!(canonical_path(Path::new("Gibt/Es/Nicht.RMVAULT")), missing);
    }
}
