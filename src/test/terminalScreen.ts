import type { Terminal } from "@xterm/xterm";

const CELL_PX = 10;
/** Where each character of a text node is drawn: the left edge of its cell and its width, in px. */
const drawn = new WeakMap<Node, { left: number; width: number }[]>();

/**
 * jsdom has no layout. This is what xterm's DOM renderer would show of `term` now: `.xterm-rows`
 * with a row per line, the text in spans, and rectangles for the rows and for ranges in them.
 * `place` says at which column the cell `x` of the viewport row `y` is really drawn.
 */
export function drawScreen(
  term: Pick<Terminal, "buffer" | "cols" | "rows">,
  place: (x: number, y: number) => number = (x) => x,
): HTMLElement {
  Range.prototype.getBoundingClientRect = function (this: Range) {
    const first = drawn.get(this.startContainer)![this.startOffset];
    const last = drawn.get(this.endContainer)![this.endOffset - 1];
    return new DOMRect(first.left, 0, last.left + last.width - first.left, CELL_PX);
  };
  const element = document.createElement("div");
  const rows = element.appendChild(document.createElement("div"));
  rows.className = "xterm-rows";
  const buffer = term.buffer.active;
  for (let y = 0; y < term.rows; y++) {
    const row = rows.appendChild(document.createElement("div"));
    row.getBoundingClientRect = () => new DOMRect(0, 0, term.cols * CELL_PX, CELL_PX);
    const line = buffer.getLine(buffer.viewportY + y);
    let boxes: { left: number; width: number }[] = [];
    for (let x = 0; line && x < line.length; x++) {
      const cell = line.getCell(x)!;
      if (cell.getWidth() === 0) continue;
      // A new span now and then, as for a change of colour.
      if (x % 7 === 0 || !row.lastChild) {
        const text = row.appendChild(document.createElement("span")).appendChild(document.createTextNode(""));
        drawn.set(text, (boxes = []));
      }
      const chars = cell.isInvisible() ? " " : cell.getChars() || " ";
      (row.lastChild!.firstChild as Text).data += chars;
      for (let i = 0; i < chars.length; i++) boxes.push({ left: place(x, y) * CELL_PX, width: cell.getWidth() * CELL_PX });
    }
  }
  return element;
}
