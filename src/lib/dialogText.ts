const HIDDEN = /[\p{Cc}\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/gu;

/**
 * Mirror of the core's `dialog_text`: text a colleague wrote (names, hosts) is shown without
 * control, bidi-override and zero-width characters, and cut at `max` characters with "…".
 */
export function dialogText(s: string, max = 64): string {
  const clean = Array.from(s.replace(HIDDEN, ""));
  return clean.length <= max ? clean.join("") : clean.slice(0, Math.max(max - 1, 0)).join("") + "…";
}
