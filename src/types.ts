// Mirrors src-tauri/src/dto.rs and settings.rs (serde camelCase).

export type Protocol = "ssh" | "telnet" | "sftp" | "rdp" | "vnc" | "serial" | "hyperv";
export type AuthKind = "none" | "password" | "key" | "agent" | "credential";
export type SecretField = "password" | "privateKey" | "passphrase";

/** The protocols the session editor offers. */
export const PROTOCOLS: Protocol[] = ["ssh", "sftp", "telnet", "rdp", "vnc", "serial", "hyperv"];

export const DEFAULT_PORT: Record<Protocol, number> = {
  ssh: 22,
  sftp: 22,
  telnet: 23,
  rdp: 3389,
  vnc: 5900,
  /** No network port: the serial port is picked per PC. */
  serial: 0,
  /** RDP to the Hyper-V host (VM Connect port). */
  hyperv: 2179,
};

/** Short protocol labels used in the tree and on tabs. */
export const PROTOCOL_BADGE: Record<Protocol, string> = {
  ssh: "SSH",
  sftp: "SCP",
  telnet: "TEL",
  rdp: "RDP",
  vnc: "VNC",
  serial: "SER",
  hyperv: "HV",
};

export interface SessionSummary {
  id: string;
  folderId: string | null;
  name: string;
  protocol: Protocol;
  host: string;
  port: number;
  username: string | null;
  favorite: boolean;
  authKind: AuthKind;
  /** Set when authKind is "credential". */
  credentialId?: string | null;
  /** Connects in a window of its own (session option). */
  openInWindow?: boolean;
  /** Serial sessions: the line settings (the tree shows them instead of a host). */
  serial?: SerialLine;
  /** VNC session reached through an SSH tunnel (no "Ping" for it). */
  vncTunnel?: boolean;
}

/** Line settings of a serial session (src-tauri dto `SerialLineDto`). */
export interface SerialLine {
  baud: number;
  dataBits: 5 | 6 | 7 | 8;
  parity: "none" | "even" | "odd";
  stopBits: 1 | 2;
  flow: "none" | "rtscts" | "xonxoff";
  lineEnd: "cr" | "crlf";
  localEcho: boolean;
}

export const DEFAULT_SERIAL: SerialLine = {
  baud: 9600,
  dataBits: 8,
  parity: "none",
  stopBits: 1,
  flow: "none",
  lineEnd: "cr",
  localEcho: false,
};

/** One entry of the serial port picker. */
export interface PortInfo {
  name: string;
  /** USB manufacturer and product; `null` for a port without one (Rust `Option<String>`). */
  label: string | null;
}

/** Short form of the line: "9600 8N1". */
export function serialLabel(line: SerialLine | undefined): string {
  const l = line ?? DEFAULT_SERIAL;
  return `${l.baud} ${l.dataBits}${l.parity === "even" ? "E" : l.parity === "odd" ? "O" : "N"}${l.stopBits}`;
}

export type TerminalTheme = "dark" | "light" | "solarized";
export type Charset = "utf-8" | "iso-8859-1" | "windows-1252";

export interface SessionOptions {
  legacyAlgorithms: boolean;
  fontSize: number;
  theme: TerminalTheme;
  charset: Charset;
  /** Telnet, VNC: the vault's own note that the "unencrypted" warning was confirmed (set only by
   *  the core). Whether to warn this user tells `PersonalSession.insecureAck`. */
  insecureAck?: boolean;
  /** RDP (missing in older data → core defaults: fit, 32, on). */
  rdpResolution?: RdpResolution;
  rdpColorDepth?: 16 | 24 | 32;
  rdpClipboard?: boolean;
  /** VNC (missing in older data → core defaults: high, off, on, none). */
  vncQuality?: "high" | "low";
  vncViewOnly?: boolean;
  vncClipboard?: boolean;
  /** SSH session id used as tunnel host. */
  vncTunnel?: string | null;
  /** SSH/Telnet: record every connection as readable text. */
  logEnabled?: boolean;
  /** Absolute folder for recordings; null = default folder. */
  logDir?: string | null;
  /** Connect in a window of its own instead of a tab in the main window. */
  openInWindow?: boolean;
  /** Serial sessions (missing otherwise → core defaults 9600 8N1). */
  serial?: SerialLine;
  /** Hyper-V VM id (GUID, `Get-VM | Select-Object Name, Id`). */
  hypervVm?: string;
}

/** Event of a ping tab, sent by the core over a channel. */
export type PingEvent =
  | { kind: "resolved"; ip: string }
  | { kind: "unresolved"; atMs: number }
  /** The system refuses ICMP for this user (Linux `net.ipv4.ping_group_range`): TCP only. */
  | { kind: "icmpDenied" }
  | {
      kind: "attempt";
      atMs: number;
      method: "icmp" | "tcp";
      port: number | null;
      outcome: "reply" | "refused" | "lost";
      ms: number | null;
      mode: "icmp" | "tcp";
    };

/** What a separate tab window shows (it connects on its own). */
export interface TabWindowSpec {
  protocol: Protocol;
  title: string;
  sessionId: string | null;
  target: { host: string; port: number; user?: string } | null;
  /** `"ping"` for a ping tab; absent for a protocol tab. */
  kind?: "ping";
}

/** Header data of a recording (the folder is decided by the core). */
export interface LogTarget {
  sessionId: string | null;
  sessionName?: string | null;
  protocol: string;
  host: string;
  port: number;
  user: string | null;
}

/**
 * A line of a recording. One that is cut out of a longer text comes with what stands around it
 * there: not written, but a stored password that goes over the cut is masked.
 */
export type LogLine = string | { before: string; text: string; after: string };

export const DEFAULT_OPTIONS: SessionOptions = {
  legacyAlgorithms: false,
  fontSize: 14,
  theme: "dark",
  charset: "utf-8",
  rdpResolution: { mode: "fit" },
  rdpColorDepth: 32,
  rdpClipboard: true,
  vncQuality: "high",
  vncViewOnly: false,
  vncClipboard: true,
  vncTunnel: null,
};

export interface SessionDetail extends SessionSummary {
  notes: string;
  options: SessionOptions;
  hasPassword: boolean;
  hasPrivateKey: boolean;
  hasPassphrase: boolean;
  /** The state shown; sent back as `SessionInput.baseModifiedMs`. */
  modifiedMs: number;
  /** `Benutzer@Rechner` of the last change (team vaults). */
  modifiedBy: string | null;
  personal: PersonalSession;
}

/** A session's values that belong to this user (team vault: local settings). */
export interface PersonalSession {
  favorite: boolean;
  /** Zoom saved from the tab menu; null = `options.fontSize`. */
  fontSize: number | null;
  /** The "unencrypted" warning was confirmed for where the session points now. */
  insecureAck: boolean;
}

export interface FolderDto {
  id: string;
  parentId: string | null;
  name: string;
  /** Stored icon key (may be unknown to this version); absent = default. */
  icon?: string | null;
  /** Stored colour key; absent = none. */
  color?: string | null;
}

export interface TreeDto {
  folders: FolderDto[];
  sessions: SessionSummary[];
}

/** `null` = keep the stored value, `""` = clear it. */
export interface AuthInput {
  kind: AuthKind;
  password: string | null;
  privateKey: string | null;
  passphrase: string | null;
  credentialId?: string | null;
}

/** A central credential (never contains the password). */
export interface CredentialDto {
  id: string;
  name: string;
  username: string;
  notes: string;
  hasPassword: boolean;
  usedBy: string[];
  /** The state shown; sent back as `CredentialInput.baseModifiedMs`. */
  modifiedMs: number;
  modifiedBy: string | null;
}

export interface CredentialInput {
  id: string | null;
  name: string;
  username: string;
  /** null keeps the stored password. */
  password: string | null;
  notes: string;
  allowDuplicate: boolean;
  /** `modifiedMs` when the form showed the entry; changed since → `credential.changed_elsewhere`. */
  baseModifiedMs?: number | null;
  /** Save even though it was changed elsewhere (after asking). */
  overwrite?: boolean;
}

export type CredentialSaveResult = { kind: "saved"; id: string } | { kind: "duplicate"; id: string; name: string };

export interface MergeGroup {
  username: string;
  sessions: { id: string; name: string }[];
  /** An entry with this login exists: merging links to it. */
  existing?: { id: string; name: string } | null;
}

export interface SessionInput {
  id: string | null;
  folderId: string | null;
  name: string;
  protocol: Protocol;
  host: string;
  port: number;
  username: string | null;
  favorite: boolean;
  notes: string;
  auth: AuthInput;
  options: SessionOptions;
  /** `modifiedMs` when the editor opened the session; changed since → `session.changed_elsewhere`. */
  baseModifiedMs?: number | null;
  /** Save even though it was changed elsewhere (after asking). */
  overwrite?: boolean;
  /**
   * The session as the editor got it when it opened, unchanged; null: a new one. The core tells by
   * it what the user set in the form: only that target and recording folder count as confirmed.
   */
  shown?: SessionDetail | null;
  /** Where the SSH session picked as VNC tunnel logged in when it was picked: as the list showed it. */
  pickedJump?: TargetDto["tunnelTarget"];
}

// ----- shared vault (src-tauri/src/dto.rs, rm-vault merge.rs) ------------------------------

export type RecordKind = "Folder" | "Session" | "Credential" | "KnownHost" | "AuditPolicy";
export type ChangeKind = "Modified" | "Deleted";
export type Side = "Mine" | "Theirs";

/** A record both sides changed differently (`vault_conflicts`). */
export interface MergeConflict {
  kind: RecordKind;
  key: string;
  name: string;
  mine: ChangeKind;
  theirs: ChangeKind;
  /** Who wrote the other version, if known. */
  theirsBy: string | null;
}

/** The choice for one conflicting record (`vault_resolve`). */
export interface MergePick {
  kind: RecordKind;
  key: string;
  side: Side;
}

export interface VaultStatus {
  unlocked: boolean;
  path: string | null;
  name: string | null;
  /** Copy holding changes a lock could not save (opens with the master password, or with an earlier one), or null. */
  recovery: string | null;
  /** A change waits in memory for a save (its dialog was closed); missing = false. */
  unsaved?: boolean;
  /** The audit log failed its integrity check (plan 13); stays until "Hinweis gesehen". */
  auditWarning?: AuditWarning | null;
  /** settings.json could not be read: this PC's rollback protection and confirmed targets
   *  were reset. No vault opens until it is acknowledged; missing = none. */
  settingsReset?: SettingsReset | null;
}

/** How settings.json failed to read, and where the file as read was kept (or null). */
export interface SettingsReset {
  kind: "damaged" | "entries" | "unreadable";
  copy: string | null;
}

/** `broken`: an entry does not match its hash or predecessor, or the entries before it were deleted; `markMissing`: the entry this PC last saw is gone or changed. */
export interface AuditWarning {
  kind: "broken" | "markMissing";
  seq: number;
}

export type AuditAction =
  | "Created"
  | "Changed"
  | "Deleted"
  | "Moved"
  | "PasswordChanged"
  | "Restored"
  | "WrittenBack"
  | "FormatUpgraded"
  | "Imported"
  | "Pruned"
  | "PolicyChanged"
  | "CheckAcknowledged";
export type AuditKind = "Folder" | "Session" | "Credential" | "KnownHost" | "Vault";

/** One changed field; a secret field never carries values. */
export interface AuditField {
  field: string;
  old: string | null;
  new: string | null;
  secret: boolean;
}

/** An entry of the change log (`audit_list`), newest first. */
export interface AuditEntry {
  seq: number;
  atMs: number;
  who: string;
  action: AuditAction;
  kind: AuditKind;
  record: string | null;
  name: string;
  fields: AuditField[];
  note: string | null;
  prev: string;
  hash: string;
}

/** Narrows the log down; every part is optional (`audit_list`, `audit_export`). */
export interface AuditFilter {
  who?: string;
  fromMs?: number;
  toMs?: number;
  record?: string;
}

/** Retention in force and its lowest values (`audit_policy_get`). */
export interface AuditPolicy {
  maxAgeDays: number;
  maxEntries: number;
  minAgeDays: number;
  minEntries: number;
  modifiedMs: number;
  modifiedBy: string | null;
}

/** A backup picked for "Aus Sicherung wiederherstellen", shown before the user confirms. */
export interface BackupInfo {
  revision: number;
  /** Unix ms; null if unknown. */
  savedAtMs: number | null;
  /** `Benutzer@Rechner` of its last writer. */
  by: string | null;
  sessions: number;
}

export interface LockHolder {
  host: string;
  pid: number;
  /** open: renewed recently; stale: left behind; legacy: written by RAK 1.7 or older. */
  state: "open" | "stale" | "legacy";
  /** Unix ms: last renewal, or for legacy when the lock file was written. */
  at: number | null;
}

export interface OpenResult {
  status: VaultStatus;
  lockHolder: LockHolder | null;
}

/** Unlock with Windows Hello or Touch ID (spec 21). */
export type BiometricMethod = "windowsHello" | "touchId";

/** `biometric_status`: `method` null = not on this system (the option is hidden). */
export interface BiometricStatus {
  method: BiometricMethod | null;
  /** `notSetUp`: no Windows Hello PIN / no fingerprint yet. */
  availability: "available" | "notSetUp" | "unsupported";
  /** The vault in question unlocks biometrically on this PC. */
  enrolled: boolean;
}

import type { PromptEvent } from "./stores/sshPrompts";

/**
 * Where a tab really connects, told by the core with every attempt (and again once logged in, if
 * the login settles the user). A serial port stands where the host does, with port 0.
 */
export interface ConnAddress {
  host: string;
  port: number;
  username?: string;
}

export const sameAddress = (a: ConnAddress | null, b: ConnAddress) => a !== null && a.host === b.host && a.port === b.port;

/** Where a session sends its stored secret (`session.target_unconfirmed`); the UI words it. */
export interface TargetDto {
  host: string;
  port: number;
  username: string | null;
  protocol: Protocol | null;
  secretKind: "own" | "credential" | "none";
  secretName: string | null;
  tunnelName: string | null;
  /** Where the tunnel's SSH session logs in; null or absent: no tunnel, or not recorded yet. */
  tunnelTarget?: { host: string; port: number; username?: string } | null;
  /** Hyper-V: the VM on the host; null or absent: another protocol, or not recorded yet. */
  vm?: string | null;
}

/** Payload of `session.target_unconfirmed`. `old`: null for a session this PC never confirmed. */
export interface TargetChange {
  by: string;
  old: TargetDto | null;
  new: TargetDto;
  token: string;
}

/** Events of an SSH tab (see src-tauri/src/ssh/tauri_ui.rs). */
export type SshEvent =
  | { type: "connecting"; address: ConnAddress }
  | PromptEvent
  | { type: "connected"; legacy: boolean; mode?: FileMode }
  | { type: "closed"; reason: "server" | "network" | "user"; exitStatus?: number | null; message?: string | null }
  | { type: "error"; code: string };

export type PromptAnswer =
  | { kind: "credentials"; values: string[]; save: boolean }
  | { kind: "conflict"; choice: ConflictChoice; all: boolean }
  | { kind: "cancelled" };

export interface KnownHost {
  id: string;
  host: string;
  port: number;
  kind: "ssh" | "rdp";
  algorithm: string;
  fingerprint: string;
  addedMs: number;
}

export interface Settings {
  language: string | null;
  recentVaults: string[];
  /** Owned by the core: recovery copy not yet opened or dismissed. */
  pendingRecovery?: string | null;
  autolockMinutes: number | null;
  copyOnSelect: boolean;
  /** Colour scheme of this PC; absent = follow the system. */
  appearance?: "system" | "light" | "dark";
  /** Check for a new version shortly after the start (default on; absent = on). */
  updateCheckOnStart?: boolean;
  /** Owned by the core: unix ms of the last start check. Sent back unchanged. */
  updateLastCheckMs?: number | null;
  /** The sidebar is shown (default on; absent = on). */
  sidebarVisible?: boolean;
  /** The virtual Favorites folder is collapsed (default off). */
  favoritesCollapsed?: boolean;
  /** "Kerberos-Server" for RDP and Hyper-V (`host` or `host:port`); null = DNS SRV. */
  kerberosKdc?: string | null;
}

/** Result of `update_check` and payload of the `update-available` event (src-tauri/src/update). */
export interface UpdateCheck {
  status: "upToDate" | "available" | "invalid" | "error";
  /** The running version. */
  current: string;
  version?: string | null;
  /** Release date of the new version (from the signed manifest). */
  released?: string | null;
  /** Plain text from the signed manifest; never HTML or Markdown. */
  notes?: string | null;
  /** `install`: the core can install it; `link`: only the release page can be opened. */
  action?: "install" | "link" | null;
  /** With `action: "link"`: the signed ZIP chosen for this CPU (portable copies). */
  file?: { name: string; sha256: string } | null;
}

/** Result of `build_info`. */
export interface BuildInfo {
  /** True for a build with the `update-test` feature. */
  testBuild: boolean;
}

/** Payload of the `update-progress` event. */
export interface UpdateProgress {
  received: number;
  /** Absent or 0 while the size is unknown. */
  total?: number;
}

// ----- file tabs (src-tauri/src/files) ---------------------------------------------------

export type EntryKind = "file" | "dir" | "symlink" | "other";

export interface Entry {
  name: string;
  kind: EntryKind;
  size: number;
  /** Unix seconds; `null` in SCP mode. */
  modified: number | null;
  /** POSIX mode including type bits. */
  mode: number | null;
  linkTargetKind: EntryKind | null;
}

export interface Listing {
  path: string;
  entries: Entry[];
}

export type FileMode = "sftp" | "scp";

export type TransferEvent =
  | { type: "queued"; id: number; direction: "up" | "down"; label: string }
  | { type: "progress"; id: number; doneBytes: number; totalBytes: number; file: string }
  /** `linksOut`: how many of the skipped are links that lead out of the uploaded folder; `linkNames`: the first of them. */
  | { type: "finished"; id: number; files: number; skipped: number; linksOut: number; linkNames: string[] }
  | { type: "failed"; id: number; code: string; file: string | null }
  | { type: "cancelled"; id: number }
  | { type: "conflict"; promptId: number; id: number; name: string; isDir: boolean };

export type ConflictChoice = "overwrite" | "skip" | "keepboth" | "cancel";

/** RDP desktop size: follow the tab, or fixed (only scaled). */
export type RdpResolution = { mode: "fit" } | { mode: "fixed"; width: number; height: number };

/** Events of an RDP tab (core → UI). */
export type RdpEvent =
  /** `vm`: the VM a Hyper-V session names to the host. */
  | { type: "connecting"; address: ConnAddress; vm?: string }
  | { type: "credentials"; promptId: number; username: string; failed: number }
  | { type: "connected"; width: number; height: number; cert: "ca" | "pinned"; address: ConnAddress }
  | { type: "resizable" }
  | { type: "resized"; width: number; height: number }
  | { type: "pointer"; visible: boolean }
  | { type: "error"; code: string }
  | { type: "closed" };

/** Input of an RDP tab (UI → core). Coordinates in remote desktop pixels. */
export type RdpInput =
  | { type: "move"; x: number; y: number }
  | { type: "button"; button: number; down: boolean }
  | { type: "wheel"; delta: number; horizontal: boolean }
  | { type: "key"; scancode: number; down: boolean }
  | { type: "unicode"; ch: string; down: boolean }
  | { type: "releaseAll" }
  | { type: "ctrlAltDel" };

/** Events of a VNC tab (core → UI). */
export type VncEvent =
  /** `tunnel`: where the SSH session logs in that it tunnels through. */
  | { type: "connecting"; address: ConnAddress; tunnel?: ConnAddress }
  /** `username`: not null = the prompt also asks for the user (Mac sign-in), pre-filled. */
  | { type: "credentials"; promptId: number; failed: number; username: string | null }
  | { type: "connected"; width: number; height: number; name: string; encrypted: boolean; tunnel: string | null }
  | { type: "keyboard"; physical: boolean }
  | { type: "resized"; width: number; height: number }
  | { type: "error"; code: string }
  | { type: "closed" };

/** Input of a VNC tab (UI → core). */
export type VncInput =
  | { type: "move"; x: number; y: number }
  | { type: "button"; button: number; down: boolean }
  | { type: "wheel"; delta: number; horizontal: boolean }
  | { type: "key"; keysym: number; scancode: number; down: boolean }
  | { type: "releaseAll" }
  | { type: "ctrlAltDel" };

/** How an import treats what the file does not mention (`sessions_import_preview`). */
export type ImportMode = "merge" | "sync";

/** A warning or error of an import: `key` is a translation key (`import.error.*`, `import.warning.*`). */
export interface ImportNote {
  line: number;
  key: string;
  detail: string;
}

/** One session or folder an import changes, with the fields it changes. */
export interface ImportChange {
  line: number;
  name: string;
  fields: string[];
}

/** What an import would do. `deleted`: names (folders end in `/`). Any error: `token` is empty. */
export interface ImportPreview {
  created: number;
  changed: number;
  deleted: string[];
  unchanged: number;
  changes: ImportChange[];
  warnings: ImportNote[];
  errors: ImportNote[];
  token: string;
}

export interface ImportResult {
  created: number;
  changed: number;
  deleted: number;
}

// Native Mac menu bar sent to `app_menu_set` (mirrors `app_menu.rs`). `checked`/`shortcut`
// may be omitted.
export type MenuEntry =
  { kind: "item"; id: string; label: string; enabled: boolean; checked?: boolean; shortcut?: string } | { kind: "separator" };
export interface MenuDto {
  title: string;
  entries: MenuEntry[];
}
export interface AppMenuModel {
  lang: string;
  app: MenuEntry[];
  menus: MenuDto[];
}
