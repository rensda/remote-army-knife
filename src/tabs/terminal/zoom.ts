import { isMac } from "../../lib/platform";

/** Terminal font sizes allowed (same range as the core's FONT_SIZE_RANGE). */
export const FONT_MIN = 8;
export const FONT_MAX = 32;

/** One zoom step (1 pt), kept inside 8..32. */
export function zoomStep(current: number, delta: -1 | 1): number {
  return Math.min(FONT_MAX, Math.max(FONT_MIN, current + delta));
}

/**
 * (⌘ instead of Ctrl on macOS.) Ctrl + "+" / "=" / Num+ → 1, Ctrl + "-" / Num− → -1, Ctrl + 0 → 0 (reset), anything else
 * → null. Ctrl+Alt (AltGr) is never a zoom: it types characters on many keyboards.
 */
export function zoomKey(
  e: Pick<KeyboardEvent, "ctrlKey" | "altKey" | "metaKey" | "key" | "code">,
  mac = isMac(),
): -1 | 0 | 1 | null {
  if (mac ? !e.metaKey || e.ctrlKey || e.altKey : !e.ctrlKey || e.altKey || e.metaKey) return null;
  if (e.key === "+" || e.key === "=" || e.code === "NumpadAdd") return 1;
  if (e.key === "-" || e.code === "NumpadSubtract") return -1;
  if (e.key === "0" || e.code === "Numpad0") return 0;
  return null;
}
