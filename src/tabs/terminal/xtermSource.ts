import type { Terminal } from "@xterm/xterm";
import type { TerminalSource } from "./lineRecorder";

/** The xterm.js buffer API as a `TerminalSource` for the line recorder. */
export function xtermSource(term: Terminal): TerminalSource {
  return {
    onLineFeed: (cb) => term.onLineFeed(cb),
    onBufferChange: (cb) => term.buffer.onBufferChange((b) => cb(b.type === "alternate")),
    line: (y) => {
      const l = term.buffer.normal.getLine(y);
      return { text: l?.translateToString(true) ?? "", wrapped: l?.isWrapped ?? false };
    },
    get cursorY() {
      const b = term.buffer.normal;
      return b.baseY + b.cursorY;
    },
    get isAlternate() {
      return term.buffer.active.type === "alternate";
    },
    altLines: () => {
      const b = term.buffer.alternate;
      return Array.from({ length: b.length }, (_, i) => b.getLine(i)?.translateToString(true) ?? "");
    },
  };
}
