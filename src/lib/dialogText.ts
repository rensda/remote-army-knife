/**
 * Characters that hide, reorder or break text without being seen: control characters (Cc),
 * format characters (Cf: bidi controls, zero-width characters, the soft hyphen, the Mongolian
 * vowel separator, tag characters, …) and the line and paragraph separators (Zl, Zp). The
 * explicit ranges keep what the core strips even where the engine's Unicode data is older.
 */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/gu;

/** Longest DNS name: a host is shown whole up to here, because its end tells where a password goes. */
export const HOST_MAX = 253;

/**
 * Mirror of the core's `dialog_text`: text a colleague wrote (names, hosts) is shown without
 * hidden characters, and cut at `max` characters with "…".
 */
export function dialogText(s: string, max = 64): string {
  const clean = Array.from(s.replace(HIDDEN, ""));
  return clean.length <= max ? clean.join("") : clean.slice(0, Math.max(max - 1, 0)).join("") + "…";
}

/** Mirror of the core's `dialog_host`: a host name, never cut shorter than the longest DNS name. */
export function hostText(s: string): string {
  return dialogText(s, HOST_MAX);
}

/** `user@host:port` where a stored login goes: host in full, nothing hidden. */
export function addressText(a: { host: string; port: number; username?: string | null }): string {
  return `${a.username ? `${dialogText(a.username)}@` : ""}${hostText(a.host)}:${a.port}`;
}
