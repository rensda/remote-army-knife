/** More than one line (a single trailing newline doesn't count): every line may run. */
export function needsPasteConfirm(text: string): boolean {
  const trimmed = text.replace(/(\r\n|\r|\n)$/, "");
  return /\r|\n/.test(trimmed);
}

/**
 * Whether typing `text` presses Enter or another control key. A tab is fine, it ends no line. The
 * core has the same rule for the stored passwords it types (`typed_password` in connect.rs).
 */
export function hasControlKey(text: string): boolean {
  // eslint-disable-next-line no-control-regex
  return /[\x00-\x08\x0a-\x1f\x7f-\x9f]/.test(text);
}

/** Terminals expect CR as line end. */
export function normalizePaste(text: string): string {
  return text.replace(/\r\n|\n/g, "\r");
}

export function pastePreview(text: string, max = 5): { lines: string[]; more: number } {
  const lines = text.replace(/(\r\n|\r|\n)$/, "").split(/\r\n|\r|\n/);
  return { lines: lines.slice(0, max), more: Math.max(0, lines.length - max) };
}

/**
 * Remove ESC and other control characters (C0 except TAB/CR/LF, DEL, C1) so pasted text
 * cannot end bracketed-paste mode early or inject terminal sequences.
 */
export function sanitizePaste(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f]/g, "");
}
