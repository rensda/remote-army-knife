import { isMac } from "../../lib/platform";

export type TerminalShortcut = "copy" | "paste" | "search";

/**
 * Ctrl+Shift+C/V/F are ours (on macOS: ⌘C/V/F); everything else (including Ctrl+C) goes to
 * the server.
 */
export function terminalShortcut(
  e: { ctrlKey: boolean; shiftKey: boolean; key: string; metaKey?: boolean },
  mac = isMac(),
): TerminalShortcut | null {
  if (mac) {
    if (!e.metaKey || e.ctrlKey || e.shiftKey) return null;
  } else if (!e.ctrlKey || !e.shiftKey) return null;
  switch (e.key.toLowerCase()) {
    case "c":
      return "copy";
    case "v":
      return "paste";
    case "f":
      return "search";
    default:
      return null;
  }
}
