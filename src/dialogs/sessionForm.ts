import {
  DEFAULT_OPTIONS,
  DEFAULT_PORT,
  DEFAULT_SERIAL,
  type AuthKind,
  type Protocol,
  type SessionDetail,
  type SerialLine,
  type SessionInput,
  type RdpResolution,
  type SessionOptions,
} from "../types";

/** Editor state. Secret fields: `null` = untouched (keep stored value), `""` = cleared. */
export interface FormState {
  id: string | null;
  folderId: string | null;
  name: string;
  protocol: Protocol;
  host: string;
  port: number;
  username: string;
  favorite: boolean;
  notes: string;
  authKind: AuthKind;
  password: string | null;
  privateKey: string | null;
  passphrase: string | null;
  /** Central entry when authKind is "credential". */
  credentialId: string | null;
  options: SessionOptions;
}

export const KEY_CAPABLE: Protocol[] = ["ssh", "sftp"];

export function emptyForm(folderId: string | null): FormState {
  return {
    id: null,
    folderId,
    name: "",
    protocol: "ssh",
    host: "",
    port: DEFAULT_PORT.ssh,
    username: "",
    favorite: false,
    notes: "",
    authKind: "password",
    password: null,
    privateKey: null,
    passphrase: null,
    credentialId: null,
    options: { ...DEFAULT_OPTIONS },
  };
}

export function fromDetail(d: SessionDetail): FormState {
  return {
    id: d.id,
    folderId: d.folderId,
    name: d.name,
    protocol: d.protocol,
    host: d.host,
    port: d.port,
    username: d.username ?? "",
    favorite: d.favorite,
    notes: d.notes,
    authKind: d.authKind,
    password: null,
    privateKey: null,
    passphrase: null,
    credentialId: d.credentialId ?? null,
    options: { ...d.options },
  };
}

/** Keep a custom port; follow the default port if the user never changed it. */
export function onProtocolChange(form: FormState, p: Protocol): FormState {
  // A serial line has no network port.
  const port = p === "serial" ? 0 : form.port === DEFAULT_PORT[form.protocol] ? DEFAULT_PORT[p] : form.port;
  const keyAuth = form.authKind === "key" || form.authKind === "agent";
  const authKind = keyAuth && !KEY_CAPABLE.includes(p) ? "password" : form.authKind;
  // Outdated-algorithm switch only exists for SSH/SFTP.
  let options = KEY_CAPABLE.includes(p) ? form.options : { ...form.options, legacyAlgorithms: false };
  if (p === "serial") options = { ...options, serial: options.serial ?? { ...DEFAULT_SERIAL } };
  else if (options.serial) options = { ...options, serial: undefined };
  if (p !== "hyperv" && options.hypervVm !== undefined) options = { ...options, hypervVm: undefined };
  return { ...form, protocol: p, host: p === "serial" ? "" : form.host, port, authKind, options };
}

/** A Hyper-V VM id: a GUID in its usual 36-character form. */
const VM_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What the user runs on the host to find a VM's id. */
export const VM_LIST_COMMAND = "Get-VM | Select-Object Name, Id";

export function toSessionInput(form: FormState): SessionInput {
  // A serial session has no host, port or user; the port of the line is picked per PC.
  const serial = form.protocol === "serial";
  return {
    id: form.id,
    folderId: form.folderId,
    name: form.name.trim(),
    protocol: form.protocol,
    host: serial ? "" : form.host.trim(),
    port: serial ? 0 : form.port,
    username: serial ? null : form.username.trim() || null,
    favorite: form.favorite,
    notes: form.notes,
    auth: {
      kind: form.authKind,
      password: form.password,
      privateKey: form.privateKey,
      passphrase: form.passphrase,
      credentialId: form.authKind === "credential" ? form.credentialId : null,
    },
    options: form.options,
  };
}

export type FormErrors = Partial<
  Record<"name" | "host" | "port" | "rdpSize" | "tunnel" | "vm", "required" | "port_range" | "rdp_size" | "tunnel_missing" | "vm_invalid">
>;

/** `sshSessionIds`: the SSH sessions a VNC tunnel may use; a tunnel not among them was deleted. */
export function validate(form: FormState, sshSessionIds?: string[]): FormErrors {
  const e: FormErrors = {};
  if (!form.name.trim()) e.name = "required";
  if (form.protocol !== "serial") {
    if (!form.host.trim()) e.host = "required";
    if (!Number.isInteger(form.port) || form.port < 1 || form.port > 65535) e.port = "port_range";
  }
  if (form.protocol === "hyperv") {
    const vm = form.options.hypervVm?.trim() ?? "";
    if (!vm) e.vm = "required";
    else if (!VM_ID.test(vm)) e.vm = "vm_invalid";
  }
  const res = form.options.rdpResolution;
  if ((form.protocol === "rdp" || form.protocol === "hyperv") && res?.mode === "fixed" && !validRdpSize(res.width, res.height))
    e.rdpSize = "rdp_size";
  const tunnel = form.options.vncTunnel;
  if (form.protocol === "vnc" && tunnel && sshSessionIds && !sshSessionIds.includes(tunnel)) e.tunnel = "tunnel_missing";
  return e;
}

/** RDP options with the core's defaults filled in (older sessions may lack them). */
export function rdpOptions(o: SessionOptions): {
  resolution: RdpResolution;
  colorDepth: 16 | 24 | 32;
  clipboard: boolean;
} {
  return {
    resolution: o.rdpResolution ?? { mode: "fit" },
    colorDepth: o.rdpColorDepth ?? 32,
    clipboard: o.rdpClipboard ?? true,
  };
}

/** DisplayControl limits: even width, both sides 200–8192 (same rule as the core). */
export function validRdpSize(width: number, height: number): boolean {
  const ok = (n: number) => Number.isInteger(n) && n >= 200 && n <= 8192;
  return ok(width) && ok(height) && width % 2 === 0;
}

/** Serial options with the core's defaults filled in (older data may lack them). */
export function serialOptions(o: SessionOptions): SerialLine {
  return { ...DEFAULT_SERIAL, ...o.serial };
}

/** VNC options with the core's defaults filled in (older sessions may lack them). */
export function vncOptions(o: SessionOptions): {
  quality: "high" | "low";
  viewOnly: boolean;
  clipboard: boolean;
  tunnel: string | null;
} {
  return {
    quality: o.vncQuality ?? "high",
    viewOnly: o.vncViewOnly ?? false,
    clipboard: o.vncClipboard ?? true,
    tunnel: o.vncTunnel ?? null,
  };
}
