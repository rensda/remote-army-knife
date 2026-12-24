// The only module that talks to the Rust core.
import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  ConnAddress,
  AppMenuModel,
  TabWindowSpec,
  AuditEntry,
  AuditFilter,
  AuditPolicy,
  ImportMode,
  ImportPreview,
  ImportResult,
  LogLine,
  LogTarget,
  PortInfo,
  CredentialDto,
  CredentialInput,
  CredentialSaveResult,
  MergeConflict,
  MergeGroup,
  MergePick,
  KnownHost,
  Listing,
  OpenResult,
  TransferEvent,
  PromptAnswer,
  RdpEvent,
  RdpInput,
  PingEvent,
  VncEvent,
  VncInput,
  SshEvent,
  SecretField,
  SessionDetail,
  SessionInput,
  BackupInfo,
  BiometricStatus,
  Settings,
  TreeDto,
  VaultStatus,
  TargetChange,
  TargetDto,
  UpdateCheck,
  BuildInfo,
} from "./types";

/** `vault.rolled_back`: the file's revision, the newest revision this PC saw, and whether the
 *  file uses another key (an earlier master password). */
export interface RolledBackInfo {
  file: number;
  mark: number;
  otherKey: boolean;
}

/** Error from the core; `code` is translated via `errors.<code>`. `who` (`Benutzer@Rechner`):
 *  who holds the write lock (`vault.busy`) or changed the record (`*.changed_elsewhere`).
 *  `file`, `mark`, `otherKey`: only with `vault.rolled_back`. */
export class ApiError extends Error {
  constructor(
    public readonly code: string,
    public readonly who: string | null = null,
    public readonly file: number | null = null,
    public readonly mark: number | null = null,
    public readonly otherKey: boolean | null = null,
    /** `session.target_unconfirmed` only: who changed the session, the confirmed and the new target. */
    public readonly targetChange: TargetChange | null = null,
  ) {
    super(code);
    this.name = "ApiError";
  }

  /** The values of `vault.rolled_back`, null for any other error. */
  get rolledBack(): RolledBackInfo | null {
    if (this.code !== "vault.rolled_back" || this.file === null || this.mark === null) return null;
    return { file: this.file, mark: this.mark, otherKey: this.otherKey === true };
  }
}

function isTarget(v: unknown): v is TargetDto {
  return typeof v === "object" && v !== null && typeof (v as { host?: unknown }).host === "string";
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    const err =
      typeof e === "object" && e !== null
        ? (e as {
            code?: unknown;
            who?: unknown;
            file?: unknown;
            mark?: unknown;
            otherKey?: unknown;
            by?: unknown;
            old?: unknown;
            new?: unknown;
            token?: unknown;
          })
        : {};
    const code = typeof err.code === "string" ? err.code : "unknown";
    throw new ApiError(
      code,
      typeof err.who === "string" ? err.who : null,
      typeof err.file === "number" ? err.file : null,
      typeof err.mark === "number" ? err.mark : null,
      typeof err.otherKey === "boolean" ? err.otherKey : null,
      code === "session.target_unconfirmed" && typeof err.token === "string" && isTarget(err.new)
        ? {
            by: typeof err.by === "string" ? err.by : "?",
            old: isTarget(err.old) ? err.old : null,
            new: err.new,
            token: err.token,
          }
        : null,
    );
  }
}

export const api = {
  vaultStatus: () => call<VaultStatus>("vault_status"),
  vaultCreate: (path: string, password: string) => call<VaultStatus>("vault_create", { path, password }),
  vaultOpen: (path: string, password: string) => call<OpenResult>("vault_open", { path, password }),
  /** Windows Hello / Touch ID (spec 21). `path` null: the open vault. */
  biometricStatus: (path: string | null) => call<BiometricStatus>("biometric_status", { path }),
  /** `lang` only picks one of the core's fixed prompt texts. */
  biometricUnlock: (path: string, lang: string) => call<OpenResult>("biometric_unlock", { path, lang }),
  /** For the open vault; the core checks `password` against it. */
  biometricEnable: (password: string, lang: string) => call<void>("biometric_enable", { password, lang }),
  biometricDisable: () => call<void>("biometric_disable"),
  vaultLock: () => call<void>("vault_lock"),
  vaultRecoveryDismiss: () => call<void>("vault_recovery_dismiss"),
  settingsResetAcknowledge: () => call<void>("settings_reset_acknowledge"),
  vaultChangePassword: (old: string, newPassword: string) => call<void>("vault_change_password", { old, new: newPassword }),
  vaultExport: (dest: string) => call<void>("vault_export", { dest }),
  vaultSaveAsCopy: (dest: string) => call<void>("vault_save_as_copy", { dest }),
  /** The core opens the file dialogs; only paths chosen there work in the commands that take one. */
  vaultPickExisting: () => call<string | null>("vault_pick_existing"),
  vaultPickNew: (purpose: "create" | "export" | "copy" | "audit-export" | "sessions-export" | "sessions-import", defaultName: string) =>
    call<string | null>("vault_pick_new", { purpose, defaultName }),
  vaultReload: (password: string) => call<void>("vault_reload", { password }),
  vaultSave: () => call<void>("vault_save"),
  // Answers to a change waiting in the core (never resend the original command).
  vaultConflicts: () => call<MergeConflict[]>("vault_conflicts"),
  vaultResolve: (picks: MergePick[]) => call<void>("vault_resolve", { picks }),
  vaultTeamUpgrade: (accept: boolean) => call<void>("vault_team_upgrade", { accept }),
  vaultFormat4Upgrade: (accept: boolean) => call<void>("vault_format4_upgrade", { accept }),
  auditList: (filter: AuditFilter) => call<AuditEntry[]>("audit_list", { filter }),
  auditWho: () => call<string[]>("audit_who"),
  /** `dest` only from the core picker with purpose "audit-export". */
  auditExport: (filter: AuditFilter, format: "csv" | "json", dest: string) => call<void>("audit_export", { filter, format, dest }),
  /** `dest` only from the core picker with purpose "sessions-export"; `folderId` null: the whole tree. */
  sessionsExport: (dest: string, folderId: string | null) => call<void>("sessions_export", { dest, folderId }),
  /** `path` only from the core picker with purpose "sessions-import". */
  sessionsImportPreview: (path: string, mode: ImportMode, scopeFolderId: string | null) =>
    call<ImportPreview>("sessions_import_preview", { path, mode, scopeFolderId }),
  /** Asks natively when it deletes or removes secrets; declined: error `import.cancelled`. */
  sessionsImportApply: (token: string) => call<ImportResult>("sessions_import_apply", { token }),
  /** The folders collapsed in the tree of the open vault (this PC only). */
  treeCollapsed: () => call<string[]>("tree_collapsed"),
  /** Ids that are no folder of the open vault are dropped by the core. */
  treeSetCollapsed: (ids: string[]) => call<void>("tree_set_collapsed", { ids }),
  auditPolicyGet: () => call<AuditPolicy>("audit_policy_get"),
  /** Lowering asks natively in the core; declined: error `audit.cancelled`. */
  auditPolicySet: (maxAgeDays: number, maxEntries: number) => call<void>("audit_policy_set", { maxAgeDays, maxEntries }),
  /** "Hinweis gesehen": the core asks natively; declined: error `audit.cancelled`. */
  auditAcknowledge: () => call<void>("audit_acknowledge"),
  vaultReopen: (password: string) => call<void>("vault_reopen", { password }),
  /** "Meinen Stand zurückschreiben" after `vault.rolled_back` while the vault is open. */
  vaultWriteBack: () => call<void>("vault_write_back"),
  /**
   * After `vault.rolled_back` with `otherKey: false` at open: `path` is the one just tried. The
   * core asks natively (the second confirmation); `null`: the user said no, nothing changed.
   */
  vaultOpenAcceptOlder: (path: string, password: string, expectedRevision: number) =>
    call<OpenResult | null>("vault_open_accept_older", { path, password, expectedRevision }),
  /** The core opens the file dialog; `null`: cancelled. A backup of another vault: `vault.backup_foreign`. */
  vaultRestorePick: (password: string) => call<BackupInfo | null>("vault_restore_pick", { password }),
  /** `false`: the native confirmation was declined, the pick stays. */
  vaultRestoreConfirm: (expectedRevision: number) => call<boolean>("vault_restore_confirm", { expectedRevision }),
  /** Whenever the restore dialog is dismissed: drops a pick that was not confirmed. */
  vaultRestoreCancel: () => call<void>("vault_restore_cancel"),
  /** Locked open screen only, after `vault.rolled_back` with `otherKey`; the core warns natively. */
  vaultForgetMark: (path: string) => call<boolean>("vault_forget_mark", { path }),
  vaultProblemCleared: (origin: string) => call<void>("vault_problem_cleared", { origin }),

  tree: () => call<TreeDto>("tree"),
  sessionGet: (id: string) => call<SessionDetail>("session_get", { id }),
  sessionSave: (input: SessionInput) => call<string>("session_save", { input }),
  /** The text of the key file picked in the core's dialog; null: cancelled. */
  keyFileLoad: () => call<string | null>("key_file_load"),
  sessionDelete: (id: string) => call<void>("session_delete", { id }),
  sessionDuplicate: (id: string) => call<string>("session_duplicate", { id }),
  sessionMove: (id: string, folderId: string | null) => call<void>("session_move", { id, folderId }),
  folderSave: (id: string | null, parentId: string | null, name: string, icon: string | null, color: string | null) =>
    call<string>("folder_save", { id, parentId, name, icon, color }),
  folderDelete: (id: string) => call<void>("folder_delete", { id }),
  revealSecret: (id: string, field: SecretField) => call<string>("reveal_secret", { id, field }),
  copySecret: (id: string, field: SecretField) => call<void>("copy_secret", { id, field }),
  /** Clipboard text for pasting into a terminal (no WebView paste prompt on macOS). */
  clipboardReadText: () => call<string>("clipboard_read_text"),
  sessionSetFontSize: (id: string, size: number) => call<void>("session_set_font_size", { id, size }),
  /** The star in the tree; personal in a team vault. */
  sessionSetFavorite: (sessionId: string, favorite: boolean) => call<void>("session_set_favorite", { sessionId, favorite }),
  /** `chooseFolder`: the core asks for the folder (native dialog); cancel → "log.cancelled". */
  terminalLogStart: (tabId: string, target: LogTarget, chooseFolder: boolean) =>
    call<string>("terminal_log_start", { tabId, target, chooseFolder }),
  terminalLogWrite: (tabId: string, lines: LogLine[]) => call<void>("terminal_log_write", { tabId, lines }),
  terminalLogStop: (tabId: string, reason: "disconnected" | "closed" | "stopped") => call<void>("terminal_log_stop", { tabId, reason }),
  /** Open a window that shows only this tab (the core creates it). */
  openTabWindow: (spec: TabWindowSpec) => call<void>("open_tab_window", { spec }),
  /** In such a window: which tab it shows. */
  windowTabSpec: () => call<TabWindowSpec | null>("window_tab_spec"),
  credentialsList: () => call<CredentialDto[]>("credentials_list"),
  credentialSave: (input: CredentialInput) => call<CredentialSaveResult>("credential_save", { input }),
  credentialDelete: (id: string) => call<void>("credential_delete", { id }),
  credentialReveal: (id: string) => call<string>("credential_reveal", { id }),
  credentialCopy: (id: string) => call<void>("credential_copy", { id }),
  credentialMergeCandidates: () => call<MergeGroup[]>("credential_merge_candidates"),
  credentialMerge: (sessionIds: string[], name: string) => call<string>("credential_merge", { sessionIds, name }),

  sshConnect: (args: {
    tabId: string;
    sessionId: string | null;
    quick: { host: string; port: number; user: string | null } | null;
    cols: number;
    rows: number;
    data: Channel<ArrayBuffer>;
    events: Channel<SshEvent>;
    /** The user declined the confirmation question: nothing stored is sent, the connection asks. */
    withoutStoredSecret?: boolean;
  }) => call<void>("ssh_connect", { ...args }),
  sshInput: (tabId: string, data: string) => call<void>("ssh_input", { tabId, data }),
  sshResize: (tabId: string, cols: number, rows: number) => call<void>("ssh_resize", { tabId, cols, rows }),
  sshAck: (tabId: string, bytes: number) => call<void>("ssh_ack", { tabId, bytes }),
  sshClose: (tabId: string) => call<void>("ssh_close", { tabId }),

  // Telnet: same channels as SSH. Credentials are never sent automatically.
  telnetConnect: (args: {
    tabId: string;
    sessionId: string | null;
    quick: { host: string; port: number; user: string | null } | null;
    cols: number;
    rows: number;
    data: Channel<ArrayBuffer>;
    events: Channel<SshEvent>;
    /** The user declined the confirmation question: nothing stored is sent, the connection asks. */
    withoutStoredSecret?: boolean;
    /** The address the user confirmed in the "unencrypted" warning; the core connects nowhere else. */
    acknowledged?: ConnAddress;
  }) => call<void>("telnet_connect", { ...args }),
  telnetInput: (tabId: string, data: string) => call<void>("telnet_input", { tabId, data }),
  telnetResize: (tabId: string, cols: number, rows: number) => call<void>("telnet_resize", { tabId, cols, rows }),
  telnetAck: (tabId: string, bytes: number) => call<void>("telnet_ack", { tabId, bytes }),
  telnetClose: (tabId: string) => call<void>("telnet_close", { tabId }),
  /** The core types the stored password (+ Enter); it never passes through the UI. */
  telnetSendPassword: (tabId: string) => call<void>("telnet_send_password", { tabId }),

  // Serial: same channels as Telnet. The port is per PC and never part of the session form.
  serialListPorts: () => call<PortInfo[]>("serial_list_ports"),
  /** An empty port forgets it. */
  /** This PC's port for a serial session, also while unplugged; `null`: not chosen yet. */
  serialGetPort: (sessionId: string) => call<string | null>("serial_get_port", { sessionId }),
  /** `false`: the user said no to the core's question about a port the system does not list. */
  serialSetPort: (sessionId: string, port: string) => call<boolean>("serial_set_port", { sessionId, port }),
  /** `serial.port_needed`: no port for this PC yet, the UI asks for one. */
  serialConnect: (args: {
    tabId: string;
    sessionId: string;
    cols: number;
    rows: number;
    data: Channel<ArrayBuffer>;
    events: Channel<SshEvent>;
  }) => call<void>("serial_connect", { ...args }),
  serialInput: (tabId: string, data: string) => call<void>("serial_input", { tabId, data }),
  serialAck: (tabId: string, bytes: number) => call<void>("serial_ack", { tabId, bytes }),
  serialClose: (tabId: string) => call<void>("serial_close", { tabId }),
  serialSendBreak: (tabId: string) => call<void>("serial_send_break", { tabId }),
  /** The core types the stored password (+ Enter); it never passes through the UI. */
  serialSendPassword: (tabId: string) => call<void>("serial_send_password", { tabId }),

  // RDP: width/height are the tab size in CSS pixels, dpr the devicePixelRatio.
  rdpConnect: (args: {
    tabId: string;
    sessionId: string | null;
    quick: { host: string; port: number; user: string | null } | null;
    width: number;
    height: number;
    dpr: number;
    frames: Channel<ArrayBuffer>;
    events: Channel<RdpEvent>;
    /** The user declined the confirmation question: nothing stored is sent, the connection asks. */
    withoutStoredSecret?: boolean;
  }) => call<void>("rdp_connect", { ...args }),
  rdpInput: (tabId: string, event: RdpInput) => call<void>("rdp_input", { tabId, event }),
  rdpAck: (tabId: string, bytes: number) => call<void>("rdp_ack", { tabId, bytes }),
  rdpResize: (tabId: string, width: number, height: number, dpr: number) => call<void>("rdp_resize", { tabId, width, height, dpr }),
  rdpClipboardPoll: (tabId: string) => call<void>("rdp_clipboard_poll", { tabId }),
  rdpClose: (tabId: string) => call<void>("rdp_close", { tabId }),

  // VNC: questions of the tunnel's SSH login arrive on tunnelEvents.
  vncConnect: (args: {
    tabId: string;
    sessionId: string | null;
    quick: { host: string; port: number; user: string | null } | null;
    frames: Channel<ArrayBuffer>;
    events: Channel<VncEvent>;
    tunnelEvents: Channel<SshEvent>;
    /** The user declined the confirmation question: nothing stored is sent, the connection asks. */
    withoutStoredSecret?: boolean;
    /** As for `telnetConnect`; not asked for through a tunnel. */
    acknowledged?: ConnAddress;
  }) => call<void>("vnc_connect", { ...args }),
  vncInput: (tabId: string, event: VncInput) => call<void>("vnc_input", { tabId, event }),
  vncAck: (tabId: string, bytes: number) => call<void>("vnc_ack", { tabId, bytes }),
  vncClipboardPoll: (tabId: string) => call<void>("vnc_clipboard_poll", { tabId }),
  vncClose: (tabId: string) => call<void>("vnc_close", { tabId }),

  /** Ping tab: starts probing the session's host; events arrive on the channel. */
  pingStart: (tabId: string, sessionId: string, onEvent: (e: PingEvent) => void) => {
    const events = new Channel<PingEvent>();
    events.onmessage = onEvent;
    return call<{ host: string; port: number }>("ping_start", { tabId, sessionId, events });
  },
  pingPause: (tabId: string, paused: boolean) => call<void>("ping_pause", { tabId, paused }),
  pingStop: (tabId: string) => call<void>("ping_stop", { tabId }),
  /**
   * "Senden und merken" after `session.target_unconfirmed`: pass the error's `token`. The core
   * asks natively; `false`: the user said no there, nothing was confirmed.
   */
  sessionConfirmTarget: (sessionId: string, token: string) => call<boolean>("session_confirm_target", { sessionId, token }),
  /** SSH/SFTP: trust the key a colleague put in the vault (`changedBy`); the core asks natively. */
  sessionTrustKey: (sessionId: string, fingerprint: string) => call<boolean>("session_trust_key", { sessionId, fingerprint }),
  /** The user confirmed the "unencrypted" warning that named `shown`. */
  sessionAckInsecure: (id: string, shown: ConnAddress) => call<void>("session_ack_insecure", { id, shown }),

  promptAnswer: (promptId: number, answer: PromptAnswer) => call<boolean>("prompt_answer", { promptId, answer }),
  knownHostsList: () => call<KnownHost[]>("known_hosts_list"),
  knownHostDelete: (id: string) => call<boolean>("known_host_delete", { id }),

  // File tabs. Local paths never come from the UI: the core opens the dialogs.
  filesConnect: (args: {
    tabId: string;
    sessionId: string | null;
    quick: { host: string; port: number; user: string | null } | null;
    events: Channel<SshEvent>;
    transfers: Channel<TransferEvent>;
    /** The user declined the confirmation question: nothing stored is sent, the connection asks. */
    withoutStoredSecret?: boolean;
  }) => call<void>("files_connect", { ...args }),
  filesList: (tabId: string, path: string) => call<Listing>("files_list", { tabId, path }),
  filesMkdir: (tabId: string, dir: string, name: string) => call<void>("files_mkdir", { tabId, dir, name }),
  filesRename: (tabId: string, dir: string, from: string, to: string) => call<void>("files_rename", { tabId, dir, from, to }),
  filesDelete: (tabId: string, paths: string[]) => call<number>("files_delete", { tabId, paths }),
  filesUploadPick: (tabId: string, remoteDir: string, folders: boolean) =>
    call<number | null>("files_upload_pick", { tabId, remoteDir, folders }),
  filesUploadDrop: (tabId: string, dropId: number, remoteDir: string) => call<number>("files_upload_drop", { tabId, dropId, remoteDir }),
  filesDownload: (tabId: string, paths: string[]) => call<number | null>("files_download", { tabId, paths }),
  filesCancel: (tabId: string, transferId: number) => call<void>("files_cancel", { tabId, transferId }),
  filesClose: (tabId: string) => call<void>("files_close", { tabId }),

  updateCheck: (manual: boolean) => call<UpdateCheck>("update_check", { manual }),
  updateInstall: () => call<void>("update_install"),
  updateCancel: () => call<void>("update_cancel"),
  updateOpenPage: () => call<void>("update_open_page"),
  buildInfo: () => call<BuildInfo>("build_info"),

  /** The only way the page opens a link: the core checks it (and asks first for an OSC 8 link). `true`: opened. */
  linkOpen: (kind: "support" | "feature_request" | "terminal" | "terminal_osc8", url?: string) =>
    call<boolean>("link_open", { kind, url }),

  settingsGet: () => call<Settings>("settings_get"),
  settingsSet: (settings: Settings) => call<void>("settings_set", { settings }),
  appMenuSet: (model: AppMenuModel) => call<void>("app_menu_set", { model }),
  activityPing: () => call<void>("activity_ping"),
  autolockRemaining: () => call<number | null>("autolock_remaining"),
};

const PING_INTERVAL_MS = 30_000;

/** Tell the core about user activity (for auto-lock), at most every 30 s. */
export function installActivityTracking(target: EventTarget = window): () => void {
  let last = 0;
  const onActivity = () => {
    const now = Date.now();
    if (now - last >= PING_INTERVAL_MS) {
      last = now;
      api.activityPing().catch(() => {});
    }
  };
  const events = ["keydown", "mousedown", "wheel", "touchstart"];
  // Capture phase: the terminal stops propagation of keys it handles.
  events.forEach((e) => target.addEventListener(e, onActivity, { passive: true, capture: true }));
  return () => events.forEach((e) => target.removeEventListener(e, onActivity, { capture: true }));
}
