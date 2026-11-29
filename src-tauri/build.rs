/// App commands the UI may call. Each gets an `allow-<name>` permission that must be
/// granted explicitly in `capabilities/default.json`; anything not listed is rejected.
const COMMANDS: &[&str] = &[
    "vault_status",
    "vault_create",
    "vault_open",
    "vault_lock",
    "vault_change_password",
    "vault_export",
    "vault_save_as_copy",
    "vault_reload",
    "vault_save",
    "tree",
    "session_get",
    "session_save",
    "session_delete",
    "session_duplicate",
    "session_move",
    "folder_save",
    "folder_delete",
    "reveal_secret",
    "copy_secret",
    "settings_get",
    "settings_set",
    "activity_ping",
    "autolock_remaining",
    "ssh_connect",
    "ssh_input",
    "ssh_resize",
    "ssh_ack",
    "ssh_close",
    "prompt_answer",
    "known_hosts_list",
    "known_host_delete",
    "files_connect",
    "files_list",
    "files_mkdir",
    "files_rename",
    "files_delete",
    "files_upload_pick",
    "files_upload_drop",
    "files_download",
    "files_cancel",
    "files_close",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to run tauri-build");
}
