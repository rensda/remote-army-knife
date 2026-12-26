import type { KnownHost } from "../types";

/**
 * Characters that hide, reorder or break text without being seen: control characters (Cc),
 * format characters (Cf: bidi controls, zero-width characters, the soft hyphen, the Mongolian
 * vowel separator, tag characters, …), the line and paragraph separators (Zl, Zp) and the
 * noncharacters. The explicit ranges keep what the core strips even where the engine's Unicode
 * data is older.
 */
const HIDDEN =
  /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Noncharacter_Code_Point}\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/gu;

/** Of these, what breaks or reorders the line. Zero-width joiners are part of ordinary names (emoji, Persian). */
const BREAKS_LINE = /[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_C}]/gu;

/** Longest DNS name: a host is shown whole up to here, because its end tells where a password goes. */
export const HOST_MAX = 253;

/** A server's reason for the end of a connection: mirror of the core's `REASON_MAX`. */
export const REASON_MAX = 300;

/**
 * Longest file name and folder shown whole. Real ones are hardly ever longer, but a server can send 256 KiB,
 * and with some scripts (Thai) that much text holds up the window for more than a minute.
 */
const PATH_MAX = 1000;

/** At most `max` characters of `s`, "…" in place of the rest. */
function cut(s: string, max: number): string {
  const chars = Array.from(s);
  return chars.length <= max ? s : chars.slice(0, Math.max(max - 1, 0)).join("") + "…";
}

/**
 * Mirror of the core's `dialog_text`: text a colleague wrote (names, hosts) is shown without
 * hidden characters, and cut at `max` characters with "…".
 */
export function dialogText(s: string, max = 64): string {
  return cut(s.replace(HIDDEN, ""), max);
}

/**
 * A file name in a list, with "\uFFFD" for each control character, line separator and bidi control:
 * `a.txt<LF>b` must not look like `a.txt b`. For display only, the file keeps its name.
 */
export function visibleText(s: string): string {
  return cut(s.replace(BREAKS_LINE, "\uFFFD"), PATH_MAX);
}

/** A folder of the server in a sentence, without hidden characters. Cut at the start: the end of a path matters most. */
export function folderText(s: string): string {
  const clean = Array.from(s.replace(HIDDEN, ""));
  return clean.length <= PATH_MAX ? clean.join("") : `…${clean.slice(1 - PATH_MAX).join("")}`;
}

/** Mirror of the core's `dialog_host`: a host name, never cut shorter than the longest DNS name. */
export function hostText(s: string): string {
  const name = dialogText(s, Infinity).trim();
  // A gap or a character without a width is one space, at the edge too: with that it is another host.
  // No-break, for HTML drops a plain space at the start of a text.
  const spaced = name.replace(/\p{Default_Ignorable_Code_Point}/gu, " ").replace(GAP, "\u00A0");
  return closedOff(dialogText(spaced, HOST_MAX));
}

/**
 * What shows as a gap: white space and the characters that are blank (Hangul fillers, the Braille blank,
 * the Egyptian blanks, the null notehead, the object replacement character). A mark or a character without
 * a width behind one belongs to the gap, so it cannot split it; on a letter it stays.
 */
const GAP =
  /(?:[\s\u115F\u1160\u2800\u3164\uFFA0\uFFFC\u{13441}\u{13442}\u{1D159}][\p{M}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]*)+/gu;

/**
 * Mirror of the core's `dialog_name`: a name with an address behind it. A gap in it is one space, for a
 * wide one would push the host, which tells where a password goes, to the next line.
 */
export function nameText(s: string, max?: number): string {
  return closedOff(dialogText(dialogText(s, Infinity).replace(GAP, " ").trim(), max));
}

/** The VM of a Hyper-V session, its id or name: in full, as the core connects to no longer one. */
export const vmText = (vm: string) => nameText(vm, 100);

/** The blocks of the right-to-left scripts, with their own digits. */
const RIGHT_TO_LEFT = /[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF\u{10800}-\u{10FFF}\u{1E800}-\u{1EFFF}]/u;

/**
 * Mirror of the core's `closed_off`: a left-to-right mark behind a text with right-to-left characters.
 * The digits of an address or a port behind those would be drawn in front of them, so another address
 * would stand where the password goes.
 */
const closedOff = (s: string) => (RIGHT_TO_LEFT.test(s) ? `${s}\u200E` : s);

/**
 * A host in front of its port: an IPv6 address in brackets. Those somebody put around any host are no
 * part of it, for the core connects to it without them (`connect_host`). The numbers of an
 * IPv4 address are decimal, as there: `010` is 10. `asKept`: a target confirmed in an older RAK, which
 * connected to it as it is written.
 */
export function urlHostText(s: string, asKept = false): string {
  let host = s.replace(HIDDEN, "").trim();
  while (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1).trim();
  const address = /^[0-9.]+$/.test(host) && /\.[0-9]/.test(host);
  // `001` stays: the system reads it as 1 as well.
  if (!asKept && address && /(^|\.)0+([89]|[1-9][0-9])/.test(host)) host = host.replace(/(^|\.)0+(?=[0-9])/g, "$1");
  const shown = hostText(host);
  return shown.includes(":") ? `[${shown}]` : shown;
}

/** `user@host:port` where a stored login goes: host in full (IPv6 in brackets), nothing hidden. */
export function addressText(a: { host: string; port: number; username?: string | null }, asKept = false): string {
  return `${a.username ? `${nameText(a.username)}@` : ""}${urlHostText(a.host, asKept)}:${a.port}`;
}

/** The form of a fingerprint for each kind of key: base64, or bytes in hex. */
const FINGERPRINT = { ssh: /^SHA256:[A-Za-z0-9+/=]{1,64}$/, rdp: /^SHA256:[0-9A-F]{2}(?::[0-9A-F]{2}){31}$/ };

/**
 * The fingerprint in an entry of the vault for a `kind` of key, or `invalid` if it has not the form of one (mirror of
 * the core's `is_fingerprint`): anybody who writes the vault can put a sentence there, or letters that only look like it.
 */
export function fingerprintText(kind: KnownHost["kind"], s: string, invalid: string): string {
  const text = dialogText(s, Infinity);
  return FINGERPRINT[kind].test(text) ? text : invalid;
}
