import { useEffect, useState, type ChangeEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import Modal from "../components/Modal";
import { Segmented } from "../components/Segmented";
import { Switch } from "../components/Switch";
import { errorKey } from "../i18n";
import { addressText, dialogText } from "../lib/dialogText";
import { keepsChange, useVault } from "../stores/vault";
import {
  PROTOCOLS,
  type CredentialDto,
  type FolderDto,
  type PortInfo,
  type Protocol,
  type SecretField,
  type SerialLine,
  type SessionDetail,
  type SessionOptions,
  type SessionSummary,
  type TargetDto,
} from "../types";
import CredentialsDialog from "./CredentialsDialog";

/** Protocols that open a terminal and therefore have terminal options. */
const TERMINAL_PROTOCOLS: Protocol[] = ["ssh", "sftp", "telnet", "serial"];
import {
  emptyForm,
  VM_LIST_COMMAND,
  fromDetail,
  KEY_CAPABLE,
  onProtocolChange,
  rdpOptions,
  serialOptions,
  vncOptions,
  toSessionInput,
  validate,
  type FormErrors,
  type FormState,
} from "./sessionForm";

interface Props {
  target: { sessionId: string | null; folderId: string | null };
  folders: FolderDto[];
  onClose: () => void;
  onSaved?: (id: string) => void;
}

type EditorTab = "general" | "auth" | "advanced" | "notes";
const TABS: EditorTab[] = ["general", "auth", "advanced", "notes"];

/** Common baud rates; a stored rate outside the list is kept. */
const BAUDS = [300, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

const PROTOCOL_LABEL = {
  ssh: "SSH",
  sftp: "SCP / SFTP",
  telnet: "Telnet",
  rdp: "RDP",
  vnc: "VNC",
  serial: "Serial",
  hyperv: "Hyper-V",
} as const;

/** Folder paths like "Kunde Müller / Server" for the folder picker. */
function folderOptions(folders: FolderDto[]): { id: string; label: string }[] {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const path = (f: FolderDto): string => {
    const names = [f.name];
    let p = f.parentId ? byId.get(f.parentId) : undefined;
    for (let guard = 0; p && guard < 64; guard++) {
      names.unshift(p.name);
      p = p.parentId ? byId.get(p.parentId) : undefined;
    }
    return names.join(" / ");
  };
  return folders.map((f) => ({ id: f.id, label: path(f) })).sort((a, b) => a.label.localeCompare(b.label));
}

export default function SessionEditor({ target, folders, onClose, onSaved }: Props) {
  const { t } = useTranslation();
  // New sessions get their id up front, so retrying a failed save never creates a duplicate.
  const [form, setForm] = useState<FormState | null>(() =>
    target.sessionId ? null : { ...emptyForm(target.folderId), id: crypto.randomUUID() },
  );
  const [stored, setStored] = useState({ password: false, privateKey: false, passphrase: false });
  const [tab, setTab] = useState<EditorTab>("general");
  const [errors, setErrors] = useState<FormErrors>({});
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Partial<Record<SecretField, boolean>>>({});
  const [credentials, setCredentials] = useState<CredentialDto[]>([]);
  const [manageCredentials, setManageCredentials] = useState(false);
  // Username of the chosen central entry; "" = the entry has none, the session's own applies.
  const chosenUser = form?.authKind === "credential" ? credentials.find((c) => c.id === form?.credentialId)?.username : undefined;
  /** The session's own auth kind before an entry was chosen ("own" brings it back). */
  const [ownKind, setOwnKind] = useState<FormState["authKind"] | null>(null);
  /** `modifiedMs` of the session as it was opened: a colleague's change since is asked about. */
  const [baseModifiedMs, setBaseModifiedMs] = useState<number | null>(null);
  /** The session as it was opened: the core tells by it what was set in the form. */
  const [shown, setShown] = useState<SessionDetail | null>(null);
  /** Where the SSH session picked as tunnel logged in then: a colleague may move it before the save. */
  const [pickedJump, setPickedJump] = useState<TargetDto["tunnelTarget"]>(null);
  /** Changed elsewhere since it was opened: who, while the question is open. */
  const [changedElsewhere, setChangedElsewhere] = useState<{ who: string | null } | null>(null);
  /** Saving can wait up to 5 s for the write lock: a second click must not save twice. */
  const [saving, setSaving] = useState(false);
  /** Serial: this PC's ports, and the port picked here ("" = ask when connecting). */
  const [ports, setPorts] = useState<PortInfo[] | null>(null);
  const [port, setPort] = useState("");
  /** The port as stored on this PC: only a change is written. */
  const [storedPort, setStoredPort] = useState("");
  /**
   * The session is saved but this PC's port is not (failed or declined): saving again only
   * retries the port, unless the form was changed since.
   */
  const [saved, setSaved] = useState<{ id: string; form: FormState } | null>(null);

  const loadCredentials = () =>
    api
      .credentialsList()
      .then((l) => setCredentials(l ?? []))
      .catch(() => setCredentials([]));
  useEffect(() => {
    loadCredentials();
  }, []);

  useEffect(() => {
    if (!target.sessionId) return;
    api
      .sessionGet(target.sessionId)
      .then((d) => {
        setForm(fromDetail(d));
        setBaseModifiedMs(d.modifiedMs);
        setShown(d);
        setStored({ password: d.hasPassword, privateKey: d.hasPrivateKey, passphrase: d.hasPassphrase });
        if (d.protocol === "serial") {
          api
            .serialGetPort(d.id)
            .then((p) => {
              setPort(p ?? "");
              setStoredPort(p ?? "");
            })
            .catch(() => {});
        }
      })
      .catch((e) => setError(e instanceof ApiError ? e.code : "unknown"));
  }, [target.sessionId]);

  const loadPorts = () =>
    api
      .serialListPorts()
      .then((l) => setPorts(l ?? []))
      .catch(() => setPorts([]));
  const isSerial = form?.protocol === "serial";
  useEffect(() => {
    if (isSerial) loadPorts();
  }, [isSerial]);

  if (!form) {
    return (
      <Modal title={t("editor.title_edit")} onClose={onClose} width={560}>
        {error ? <p className="error-text">{t(errorKey(error))}</p> : <p className="muted">…</p>}
      </Modal>
    );
  }

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm({ ...form, [k]: v });
  const setOpt = <K extends keyof SessionOptions>(k: K, v: SessionOptions[K]) =>
    setForm({ ...form, options: { ...form.options, [k]: v } });
  const keyCapable = KEY_CAPABLE.includes(form.protocol);
  const rdp = rdpOptions(form.options);
  const vnc = vncOptions(form.options);
  const serial = form.protocol === "serial";
  const line = serialOptions(form.options);
  const setLine = <K extends keyof SerialLine>(k: K, v: SerialLine[K]) => setOpt("serial", { ...line, [k]: v });
  const sshSessions = useVault.getState().tree.sessions.filter((s) => s.protocol === "ssh");
  /** Where an SSH session logs in. A central entry's user name goes before the session's own. */
  const jumpTarget = (s: SessionSummary) => {
    const entry = s.authKind === "credential" ? credentials.find((c) => c.id === s.credentialId) : undefined;
    return { host: s.host, port: s.port, username: entry?.username || s.username || undefined };
  };
  /**
   * An SSH session in the tunnel list, with where it logs in: a colleague may have pointed it
   * elsewhere under the same name.
   */
  const jumpLabel = (s: SessionSummary) => `${dialogText(s.name)} (${addressText({ ...s, ...jumpTarget(s) })})`;
  // Stored secrets only apply while the auth kind is the one they were stored under.
  const original = target.sessionId !== null;

  const save = async (overwrite = false) => {
    if (saving) return;
    setChangedElsewhere(null);
    const e = validate(
      form,
      sshSessions.map((s) => s.id),
    );
    setErrors(e);
    if (Object.keys(e).length) {
      setTab(e.name || e.host || e.port || e.vm ? "general" : "advanced");
      return;
    }
    setSaving(true);
    try {
      // After a failed or declined port the session is already saved as it is here.
      const before = saved?.form === form ? saved : null;
      const id =
        before?.id ??
        (await useVault
          .getState()
          .mutate(() => api.sessionSave({ ...toSessionInput(form), baseModifiedMs, overwrite, shown, pickedJump })));
      // This PC's port goes to its settings, never into the vault, once the session exists.
      if (serial && port !== storedPort) {
        // Should the port not be written, the editor stays open, and a further change builds on
        // what was just saved. Asked for now: the core's question about the port can stay open
        // for long, and what a colleague saves meanwhile is a change from elsewhere.
        if (!before) {
          setSaved({ id, form });
          const now = await api.sessionGet(id).catch(() => null);
          if (now) setBaseModifiedMs(now.modifiedMs);
        }
        try {
          // Declined in the core's question: another port can be picked here.
          if (!(await api.serialSetPort(id, port))) return;
        } catch (err) {
          setError(err instanceof ApiError ? err.code : "unknown");
          return;
        }
      }
      onSaved?.(id);
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.code === "session.changed_elsewhere") {
        setChangedElsewhere({ who: err.who });
      } else if (keepsChange(err)) {
        // The change waits in the core; the save-problem dialog decides. Saving again
        // from here would apply it a second time.
        onClose();
      } else {
        setError(err instanceof ApiError ? err.code : "unknown");
      }
    } finally {
      setSaving(false);
    }
  };

  const reveal = async (field: SecretField) => {
    if (!form.id) return;
    try {
      const v = await api.revealSecret(form.id, field);
      setForm((f) => (f ? { ...f, [field]: v } : f));
      setRevealed((r) => ({ ...r, [field]: true }));
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    }
  };

  const copy = async (field: SecretField) => {
    if (!form.id) return;
    try {
      await api.copySecret(form.id, field);
      setInfo(t("editor.copied"));
    } catch (err) {
      setError(err instanceof ApiError ? err.code : "unknown");
    }
  };

  const loadKeyFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => set("privateKey", String(reader.result ?? ""));
    reader.readAsText(file);
    e.target.value = "";
  };

  const secretInput = (field: SecretField, label: string, multiline = false): ReactNode => {
    const value = form[field];
    const hasStored = original && stored[field] && value === null;
    const common = {
      "aria-label": label,
      value: value ?? "",
      placeholder: hasStored ? t("editor.stored_placeholder") : "",
      autoComplete: "off",
      spellCheck: false,
    };
    return (
      <label className="field">
        <span>{label}</span>
        <div className="row">
          {multiline ? (
            <textarea
              {...common}
              rows={5}
              className={`mono${revealed[field] || !hasStored ? "" : " masked"}`}
              onChange={(e) => set(field, e.target.value)}
            />
          ) : (
            <input {...common} type={revealed[field] ? "text" : "password"} onChange={(e) => set(field, e.target.value)} />
          )}
          {original && stored[field] && (
            <>
              <button
                type="button"
                onClick={() =>
                  revealed[field]
                    ? setRevealed((r) => ({ ...r, [field]: false }))
                    : value === null
                      ? reveal(field)
                      : setRevealed((r) => ({ ...r, [field]: true }))
                }
              >
                {revealed[field] ? t("editor.hide") : t("editor.show")}
              </button>
              <button type="button" onClick={() => copy(field)}>
                {t("editor.copy")}
              </button>
            </>
          )}
        </div>
      </label>
    );
  };

  const fieldError = (k: keyof FormErrors) => errors[k] && <span className="error-text small">{t(`editor.${errors[k]}`)}</span>;

  return (
    <Modal title={original ? t("editor.title_edit") : t("editor.title_new")} onClose={onClose} width={560}>
      <div className="editor-tabs" role="tablist">
        {TABS.map((k) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "active" : undefined} onClick={() => setTab(k)}>
            {t(`editor.tab_${k}`)}
          </button>
        ))}
      </div>

      <div className="editor-body">
        {tab === "general" && (
          <>
            <label className="field">
              <span>{t("editor.name")}</span>
              <input value={form.name} onChange={(e) => set("name", e.target.value)} autoComplete="off" autoFocus />
              {fieldError("name")}
            </label>
            <label className="field">
              <span>{t("editor.protocol")}</span>
              <select
                aria-label={t("editor.protocol")}
                value={form.protocol}
                onChange={(e) => setForm(onProtocolChange(form, e.target.value as FormState["protocol"]))}
              >
                {PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {PROTOCOL_LABEL[p]}
                  </option>
                ))}
              </select>
            </label>
            {form.protocol === "telnet" && <p className="warn-text">{t("editor.telnet_insecure")}</p>}
            {!serial && (
              <div className="row">
                <label className="field grow">
                  <span>{t("editor.host")}</span>
                  <input value={form.host} onChange={(e) => set("host", e.target.value)} autoComplete="off" spellCheck={false} />
                  {fieldError("host")}
                </label>
                <label className="field port">
                  <span>{t("editor.port")}</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={Number.isNaN(form.port) ? "" : form.port}
                    onChange={(e) => set("port", e.target.valueAsNumber)}
                  />
                  {fieldError("port")}
                </label>
              </div>
            )}
            {serial && (
              <label className="field">
                <span>{t("editor.serial_port")}</span>
                <div className="row">
                  <select className="grow" aria-label={t("editor.serial_port")} value={port} onChange={(e) => setPort(e.target.value)}>
                    <option value="">{t("editor.serial_port_ask")}</option>
                    {port && !(ports ?? []).some((p) => p.name === port) && (
                      <option value={port}>{ports === null ? port : t("editor.serial_port_missing", { port })}</option>
                    )}
                    {(ports ?? []).map((p) => (
                      <option key={p.name} value={p.name}>
                        {p.label ? `${p.name} (${p.label})` : p.name}
                      </option>
                    ))}
                  </select>
                  <button type="button" onClick={loadPorts}>
                    {t("serial.refresh")}
                  </button>
                </div>
                <span className="muted small">{t("editor.serial_port_hint")}</span>
              </label>
            )}
            {form.protocol === "hyperv" && (
              <>
                <label className="field">
                  <span>{t("editor.hyperv_vm")}</span>
                  <input
                    aria-label={t("editor.hyperv_vm")}
                    value={form.options.hypervVm ?? ""}
                    onChange={(e) => setOpt("hypervVm", e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {fieldError("vm")}
                </label>
                <div className="muted small">
                  <span>{t("editor.hyperv_hint")}</span>
                  <div className="row">
                    <code>{VM_LIST_COMMAND}</code>
                    <button type="button" onClick={() => navigator.clipboard.writeText(VM_LIST_COMMAND).catch(() => {})}>
                      {t("editor.copy")}
                    </button>
                  </div>
                </div>
              </>
            )}
            <label className="field">
              <span>{t("editor.folder")}</span>
              <select value={form.folderId ?? ""} onChange={(e) => set("folderId", e.target.value || null)}>
                <option value="">{t("tree.root")}</option>
                {folderOptions(folders).map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label}
                  </option>
                ))}
              </select>
            </label>
            <Switch checked={form.favorite} onChange={(v) => set("favorite", v)} label={t("editor.favorite")} />
            <Switch
              checked={form.options.openInWindow ?? false}
              onChange={(v) => setOpt("openInWindow", v)}
              label={t("editor.open_in_window")}
            />
          </>
        )}

        {tab === "auth" && (
          <>
            <label className="field">
              <span>{t("editor.credential")}</span>
              <select
                aria-label={t("editor.credential")}
                value={form.authKind === "credential" ? (form.credentialId ?? "") : ""}
                onChange={(e) => {
                  if (e.target.value) {
                    if (form.authKind !== "credential") setOwnKind(form.authKind);
                    setForm({ ...form, authKind: "credential", credentialId: e.target.value });
                  } else {
                    setForm({ ...form, authKind: ownKind ?? "password", credentialId: null });
                  }
                }}
              >
                <option value="">{t("editor.credential_own")}</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </label>
            {form.authKind === "credential" ? (
              <>
                {chosenUser === "" ? (
                  <label className="field">
                    <span>{t("editor.username")}</span>
                    <input
                      value={form.username}
                      onChange={(e) => set("username", e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                    />
                    {form.protocol === "vnc" && <span className="muted small">{t("editor.vnc_user_hint")}</span>}
                  </label>
                ) : (
                  <p>{t("editor.credential_user", { user: chosenUser ?? "–" })}</p>
                )}
                {chosenUser === "" && <p className="muted small">{t("editor.credential_no_user")}</p>}
                {form.protocol === "vnc" && <p className="muted small">{t("editor.credential_vnc_hint")}</p>}
                <button type="button" onClick={() => setManageCredentials(true)}>
                  {t("editor.credential_manage")}
                </button>
              </>
            ) : (
              <>
                {!serial && (
                  <label className="field">
                    <span>{t("editor.username")}</span>
                    <input
                      value={form.username}
                      onChange={(e) => set("username", e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                    />
                    {(form.protocol === "rdp" || form.protocol === "hyperv") && (
                      <span className="muted small">{t("editor.rdp_user_hint")}</span>
                    )}
                    {form.protocol === "vnc" && <span className="muted small">{t("editor.vnc_user_hint")}</span>}
                  </label>
                )}
                <label className="field">
                  <span>{t("editor.auth_kind")}</span>
                  <select
                    aria-label={t("editor.auth_kind")}
                    value={form.authKind}
                    onChange={(e) => set("authKind", e.target.value as FormState["authKind"])}
                  >
                    <option value="none">{t("editor.auth_none")}</option>
                    <option value="password">{t("editor.auth_password")}</option>
                    {keyCapable && <option value="key">{t("editor.auth_key")}</option>}
                    {keyCapable && <option value="agent">{t("editor.auth_agent")}</option>}
                  </select>
                </label>
                {form.authKind === "password" && secretInput("password", t("editor.password"))}
                {serial && <p className="muted small">{t("editor.serial_password_hint")}</p>}
                {form.protocol === "vnc" && <p className="muted small">{t("editor.vnc_password_hint")}</p>}
                {form.authKind === "key" && (
                  <>
                    {secretInput("privateKey", t("editor.private_key"), true)}
                    <label className="file-button">
                      <input type="file" onChange={loadKeyFile} hidden />
                      <span className="button-like">{t("editor.load_key_file")}</span>
                    </label>
                    {secretInput("passphrase", t("editor.passphrase"))}
                  </>
                )}
              </>
            )}
          </>
        )}

        {tab === "advanced" && (form.protocol === "rdp" || form.protocol === "hyperv") && (
          <>
            <div className="row">
              <label className="field grow">
                <span>{t("editor.rdp_resolution")}</span>
                <select
                  aria-label={t("editor.rdp_resolution")}
                  value={rdp.resolution.mode}
                  onChange={(e) =>
                    setOpt("rdpResolution", e.target.value === "fixed" ? { mode: "fixed", width: 1920, height: 1080 } : { mode: "fit" })
                  }
                >
                  <option value="fit">{t("editor.rdp_fit")}</option>
                  <option value="fixed">{t("editor.rdp_fixed")}</option>
                </select>
              </label>
              {rdp.resolution.mode === "fixed" && (
                <>
                  <label className="field port">
                    <span>{t("editor.rdp_width")}</span>
                    <input
                      type="number"
                      aria-label={t("editor.rdp_width")}
                      min={200}
                      max={8192}
                      step={2}
                      value={Number.isNaN(rdp.resolution.width) ? "" : rdp.resolution.width}
                      onChange={(e) =>
                        rdp.resolution.mode === "fixed" && setOpt("rdpResolution", { ...rdp.resolution, width: e.target.valueAsNumber })
                      }
                    />
                  </label>
                  <label className="field port">
                    <span>{t("editor.rdp_height")}</span>
                    <input
                      type="number"
                      aria-label={t("editor.rdp_height")}
                      min={200}
                      max={8192}
                      value={Number.isNaN(rdp.resolution.height) ? "" : rdp.resolution.height}
                      onChange={(e) =>
                        rdp.resolution.mode === "fixed" && setOpt("rdpResolution", { ...rdp.resolution, height: e.target.valueAsNumber })
                      }
                    />
                  </label>
                </>
              )}
            </div>
            {fieldError("rdpSize")}
            <div className="field">
              <span>{t("editor.rdp_color_depth")}</span>
              <Segmented
                value={String(rdp.colorDepth)}
                onChange={(v) => setOpt("rdpColorDepth", Number(v) as 16 | 24 | 32)}
                label={t("editor.rdp_color_depth")}
                options={[
                  { value: "32", label: t("editor.rdp_depth_32") },
                  { value: "24", label: t("editor.rdp_depth_24") },
                  { value: "16", label: t("editor.rdp_depth_16") },
                ]}
              />
            </div>
            <Switch checked={rdp.clipboard} onChange={(v) => setOpt("rdpClipboard", v)} label={t("editor.rdp_clipboard")} />
          </>
        )}
        {tab === "advanced" && form.protocol === "vnc" && (
          <>
            <label className="field">
              <span>{t("editor.vnc_tunnel")}</span>
              <select
                aria-label={t("editor.vnc_tunnel")}
                value={vnc.tunnel ?? ""}
                onChange={(e) => {
                  const jump = sshSessions.find((s) => s.id === e.target.value);
                  setPickedJump(jump ? jumpTarget(jump) : null);
                  setOpt("vncTunnel", e.target.value || null);
                }}
              >
                <option value="">{t("editor.vnc_no_tunnel")}</option>
                {vnc.tunnel && !sshSessions.some((s) => s.id === vnc.tunnel) && (
                  <option value={vnc.tunnel}>{t("editor.vnc_tunnel_deleted")}</option>
                )}
                {sshSessions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {jumpLabel(s)}
                  </option>
                ))}
              </select>
            </label>
            {fieldError("tunnel")}
            {vnc.tunnel && <p className="muted small">{t("editor.vnc_tunnel_hint")}</p>}
            <div className="field">
              <span>{t("editor.vnc_quality")}</span>
              <Segmented
                value={vnc.quality}
                onChange={(v) => setOpt("vncQuality", v)}
                label={t("editor.vnc_quality")}
                options={[
                  { value: "high", label: t("editor.vnc_quality_high") },
                  { value: "low", label: t("editor.vnc_quality_low") },
                ]}
              />
            </div>
            <Switch checked={vnc.viewOnly} onChange={(v) => setOpt("vncViewOnly", v)} label={t("editor.vnc_view_only")} />
            <Switch checked={vnc.clipboard} onChange={(v) => setOpt("vncClipboard", v)} label={t("editor.rdp_clipboard")} />
          </>
        )}
        {tab === "advanced" && serial && (
          <>
            <div className="row">
              <label className="field grow">
                <span>{t("editor.serial_baud")}</span>
                <select
                  aria-label={t("editor.serial_baud")}
                  value={String(line.baud)}
                  onChange={(e) => setLine("baud", Number(e.target.value))}
                >
                  {(BAUDS.includes(line.baud) ? BAUDS : [...BAUDS, line.baud].sort((a, b) => a - b)).map((b) => (
                    <option key={b} value={b}>
                      {b}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field grow">
                <span>{t("editor.serial_data_bits")}</span>
                <select
                  aria-label={t("editor.serial_data_bits")}
                  value={String(line.dataBits)}
                  onChange={(e) => setLine("dataBits", Number(e.target.value) as SerialLine["dataBits"])}
                >
                  {[5, 6, 7, 8].map((b) => (
                    <option key={b} value={b}>
                      {b}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="row">
              <div className="field grow">
                <span>{t("editor.serial_parity")}</span>
                <Segmented
                  value={line.parity}
                  onChange={(v) => setLine("parity", v)}
                  label={t("editor.serial_parity")}
                  options={[
                    { value: "none", label: t("editor.serial_parity_none") },
                    { value: "even", label: t("editor.serial_parity_even") },
                    { value: "odd", label: t("editor.serial_parity_odd") },
                  ]}
                />
              </div>
              <div className="field grow">
                <span>{t("editor.serial_stop_bits")}</span>
                <Segmented
                  value={String(line.stopBits)}
                  onChange={(v) => setLine("stopBits", Number(v) as SerialLine["stopBits"])}
                  label={t("editor.serial_stop_bits")}
                  options={[
                    { value: "1", label: "1" },
                    { value: "2", label: "2" },
                  ]}
                />
              </div>
            </div>
            <div className="field">
              <span>{t("editor.serial_flow")}</span>
              <Segmented
                value={line.flow}
                onChange={(v) => setLine("flow", v)}
                label={t("editor.serial_flow")}
                options={[
                  { value: "none", label: t("editor.serial_flow_none") },
                  { value: "rtscts", label: t("editor.serial_flow_rtscts") },
                  { value: "xonxoff", label: t("editor.serial_flow_xonxoff") },
                ]}
              />
            </div>
            <div className="field">
              <span>{t("editor.serial_line_end")}</span>
              <Segmented
                value={line.lineEnd}
                onChange={(v) => setLine("lineEnd", v)}
                label={t("editor.serial_line_end")}
                options={[
                  { value: "cr", label: t("editor.serial_line_end_cr") },
                  { value: "crlf", label: t("editor.serial_line_end_crlf") },
                ]}
              />
            </div>
            <Switch checked={line.localEcho} onChange={(v) => setLine("localEcho", v)} label={t("editor.serial_local_echo")} />
          </>
        )}
        {tab === "advanced" && TERMINAL_PROTOCOLS.includes(form.protocol) && (
          <>
            {form.protocol !== "sftp" && (
              <>
                <Switch
                  checked={form.options.logEnabled ?? false}
                  onChange={(v) => setOpt("logEnabled", v)}
                  label={t("editor.log_enabled")}
                />
                {form.options.logEnabled && (
                  <>
                    <label className="field">
                      <span>{t("editor.log_dir")}</span>
                      <input
                        aria-label={t("editor.log_dir")}
                        value={form.options.logDir ?? ""}
                        placeholder={t("editor.log_dir_default")}
                        onChange={(e) => setOpt("logDir", e.target.value || null)}
                        spellCheck={false}
                      />
                    </label>
                    <p className="muted small">{t("editor.log_hint")}</p>
                  </>
                )}
              </>
            )}
            <div className="row">
              <label className="field grow">
                <span>{t("editor.theme")}</span>
                <select value={form.options.theme} onChange={(e) => setOpt("theme", e.target.value as SessionOptions["theme"])}>
                  <option value="dark">{t("editor.theme_dark")}</option>
                  <option value="light">{t("editor.theme_light")}</option>
                  <option value="solarized">{t("editor.theme_solarized")}</option>
                </select>
              </label>
              <label className="field port">
                <span>{t("editor.font_size")}</span>
                <input
                  type="number"
                  min={8}
                  max={32}
                  value={form.options.fontSize}
                  onChange={(e) => setOpt("fontSize", Math.min(32, Math.max(8, e.target.valueAsNumber || 14)))}
                />
              </label>
            </div>
            <label className="field">
              <span>{t("editor.charset")}</span>
              <select value={form.options.charset} onChange={(e) => setOpt("charset", e.target.value as SessionOptions["charset"])}>
                <option value="utf-8">UTF-8</option>
                <option value="iso-8859-1">ISO-8859-1 (Latin-1)</option>
                <option value="windows-1252">Windows-1252</option>
              </select>
            </label>
            {keyCapable && (
              <>
                <Switch
                  checked={form.options.legacyAlgorithms}
                  onChange={(v) => setOpt("legacyAlgorithms", v)}
                  label={t("editor.legacy")}
                />
                {form.options.legacyAlgorithms && <p className="warn-text">{t("editor.legacy_warning")}</p>}
              </>
            )}
          </>
        )}

        {tab === "notes" && (
          <label className="field">
            <span>{t("editor.tab_notes")}</span>
            <textarea rows={8} value={form.notes} onChange={(e) => set("notes", e.target.value)} />
          </label>
        )}
      </div>

      {info && <p className="muted">{info}</p>}
      {error && (
        <p className="error-text" role="alert">
          {t(errorKey(error))}
        </p>
      )}
      {changedElsewhere && (
        <div className="notice warn" role="alertdialog">
          <span>
            {changedElsewhere.who ? t("team.changed_elsewhere", { who: changedElsewhere.who }) : t("team.changed_elsewhere_unknown")}
          </span>
          <button onClick={() => setChangedElsewhere(null)}>{t("common.no")}</button>
          <button className="primary" onClick={() => save(true)} disabled={saving}>
            {t("common.yes")}
          </button>
        </div>
      )}
      <div className="actions">
        <button onClick={onClose}>{t("common.cancel")}</button>
        <button className="primary" onClick={() => save()} disabled={saving}>
          {t("common.save")}
        </button>
      </div>
      {manageCredentials && (
        <CredentialsDialog
          onClose={() => {
            setManageCredentials(false);
            loadCredentials();
          }}
        />
      )}
    </Modal>
  );
}
