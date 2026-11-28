import { DEFAULT_PORT, type Protocol } from "../types";

export interface QuickTarget {
  protocol: Protocol;
  user?: string;
  host: string;
  port: number;
}

const KEYWORDS: Record<string, Protocol> = {
  ssh: "ssh",
  sftp: "sftp",
  scp: "sftp",
  telnet: "telnet",
  rdp: "rdp",
  vnc: "vnc",
};

const HOST = /^[A-Za-z0-9._-]+$/;
const IPV6 = /^[0-9A-Fa-f:.%]+$/;

/**
 * Parse quick-connect input such as `user@host`, `user@host:2222`, `rdp server01`,
 * `vnc pi.local:5901` or `user@[fe80::1]:22`. Without a protocol keyword SSH is used.
 */
export function parseQuickConnect(input: string): QuickTarget | null {
  const parts = input.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0 || parts.length > 2) return null;

  let protocol: Protocol = "ssh";
  let rest = parts[0];
  if (parts.length === 2) {
    const p = KEYWORDS[parts[0].toLowerCase()];
    if (!p) return null;
    protocol = p;
    rest = parts[1];
  } else if (KEYWORDS[rest.toLowerCase()]) {
    return null; // just a keyword, no host
  }

  let user: string | undefined;
  const at = rest.lastIndexOf("@");
  if (at >= 0) {
    user = rest.slice(0, at);
    rest = rest.slice(at + 1);
    if (!user) return null;
  }

  let host: string;
  let portText: string | undefined;
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close < 0) return null;
    host = rest.slice(1, close);
    const after = rest.slice(close + 1);
    if (after) {
      if (!after.startsWith(":")) return null;
      portText = after.slice(1);
    }
    if (!host || !IPV6.test(host)) return null;
  } else {
    const colon = rest.indexOf(":");
    host = colon >= 0 ? rest.slice(0, colon) : rest;
    portText = colon >= 0 ? rest.slice(colon + 1) : undefined;
    if (!host || !HOST.test(host)) return null;
  }

  let port = DEFAULT_PORT[protocol];
  if (portText !== undefined) {
    if (!/^\d{1,5}$/.test(portText)) return null;
    port = Number(portText);
    if (port < 1 || port > 65535) return null;
  }

  return user ? { protocol, user, host, port } : { protocol, host, port };
}
