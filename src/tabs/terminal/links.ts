import { isMac } from "../../lib/platform";

/** How the core treats an OSC 8 link: plain when its shown text is its target, else asked first. */
export function linkKind(uri: string, visibleText: string): "terminal" | "terminal_hidden" {
  return visibleText.trim() === uri ? "terminal" : "terminal_hidden";
}

/**
 * The text of a buffer range as xterm gives it (x 1-based and inclusive); `lines[0]` is the line at
 * `range.start.y`, so a link wrapped over several lines reads as one.
 */
export function rangeText(
  lines: string[],
  range: { start: { x: number; y: number }; end: { x: number; y: number } },
): string {
  const last = range.end.y - range.start.y;
  if (last <= 0) return (lines[0] ?? "").slice(range.start.x - 1, range.end.x);
  const parts = [(lines[0] ?? "").slice(range.start.x - 1)];
  for (let i = 1; i < last; i++) parts.push(lines[i] ?? "");
  parts.push((lines[last] ?? "").slice(0, range.end.x));
  return parts.join("");
}

/**
 * Open a link from the terminal — only on Ctrl+click (⌘-click on macOS) and only http(s), for
 * plain-text URLs and for OSC 8 hyperlinks sent by the server alike (spec 7).
 */
export function activateLink(
  event: { ctrlKey: boolean; metaKey?: boolean },
  uri: string,
  open: (uri: string) => void,
  mac = isMac(),
): void {
  const mod = mac ? event.metaKey : event.ctrlKey;
  if (mod && /^https?:\/\//i.test(uri)) open(uri);
}
