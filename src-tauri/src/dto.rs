//! Data sent between the UI and the core. Nothing in here ever carries a stored secret,
//! except the explicit return value of `reveal_secret`. Input types that contain
//! secrets typed by the user wipe them on drop and have no `Debug`.

use rm_vault::{Protocol, VaultError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    None,
    Password,
    Key,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretField {
    Password,
    PrivateKey,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub favorite: bool,
    pub auth_kind: AuthKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetail {
    #[serde(flatten)]
    pub summary: SessionSummary,
    pub notes: String,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderDto {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeDto {
    pub folders: Vec<FolderDto>,
    pub sessions: Vec<SessionSummary>,
}

/// Credentials as edited in the UI. For each field: `None` = keep the stored value
/// (only if the auth kind did not change), `Some("")` = clear it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthInput {
    pub kind: AuthKind,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
}

impl Drop for AuthInput {
    fn drop(&mut self) {
        self.password.zeroize();
        self.private_key.zeroize();
        self.passphrase.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInput {
    pub id: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub favorite: bool,
    pub notes: String,
    pub auth: AuthInput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatus {
    pub unlocked: bool,
    pub path: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockHolderDto {
    pub host: String,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenResult {
    pub status: VaultStatus,
    pub lock_holder: Option<LockHolderDto>,
}

/// Error returned to the UI: only a stable code that the UI translates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommandError {
    pub code: String,
}

impl CommandError {
    pub fn new(code: &str) -> Self {
        CommandError { code: code.to_string() }
    }
    pub fn locked() -> Self {
        Self::new("vault.locked")
    }
    pub fn invalid() -> Self {
        Self::new("input.invalid")
    }
    pub fn session_not_found() -> Self {
        Self::new("session.not_found")
    }
    pub fn folder_not_found() -> Self {
        Self::new("folder.not_found")
    }
}

impl From<VaultError> for CommandError {
    fn from(e: VaultError) -> Self {
        CommandError::new(e.code())
    }
}
