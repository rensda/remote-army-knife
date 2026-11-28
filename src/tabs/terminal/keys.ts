export type TerminalShortcut = "copy" | "paste" | "search";

/** Ctrl+Shift+C/V/F are ours; everything else (including Ctrl+C) goes to the server. */
export function terminalShortcut(e: { ctrlKey: boolean; shiftKey: boolean; key: string }): TerminalShortcut | null {
  if (!e.ctrlKey || !e.shiftKey) return null;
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
