import { isMac } from "../../lib/platform";

/** The parts of xterm's public buffer API (`term.buffer.active`) the OSC 8 check reads. */
export interface LinkBuffer {
  /** The buffer row shown at the top of the screen. */
  readonly viewportY: number;
  getLine(y: number): LinkLine | undefined;
}

export interface LinkLine {
  readonly isWrapped: boolean;
  readonly length: number;
  getCell(x: number): LinkCell | undefined;
}

export interface LinkCell {
  getChars(): string;
  getWidth(): number;
  isInvisible(): number;
  isInverse(): number;
  isBold(): number;
  isFgDefault(): boolean;
  isFgPalette(): boolean;
  getFgColor(): number;
  isBgDefault(): boolean;
  isBgPalette(): boolean;
  getBgColor(): number;
}

/** A buffer range as xterm gives it to a link handler: 1-based and inclusive. */
export interface LinkRange {
  start: { x: number; y: number };
  end: { x: number; y: number };
}

/**
 * How the core treats an OSC 8 link the user clicked: like a plain link (`terminal`) only when
 * its target is shown, visibly, where the user clicks; otherwise it asks first
 * (`terminal_hidden`). Shown means: the target occurs in the clicked logical line (wrapped rows
 * joined, as xterm 6 offers a wrapped link as one range per row) as one run of whole cells that
 * covers every cell of `range`, and every cell of the run is drawn visibly and on the screen
 * (not scrolled off: the server knows the screen size and could leave only part of a wrapped
 * target in view). The line is read by cell, so wide and combined characters before the link
 * cannot move the check.
 */
export function oscLinkKind(
  buffer: LinkBuffer,
  screen: { cols: number; rows: number },
  range: LinkRange,
  uri: string,
): "terminal" | "terminal_hidden" {
  const { text, cells, owner, last } = logicalLine(buffer, screen.cols, range.start.y - 1);
  // xterm's columns and rows are 1-based here, the buffer's 0-based.
  const [from, to] = [range.start, range.end].map((p) => ({ y: p.y - 1, x: p.x - 1 }));
  const clicked = cells.flatMap((c, i) => {
    const afterStart = c.y > from.y || (c.y === from.y && c.x >= from.x);
    const beforeEnd = c.y < to.y || (c.y === to.y && c.x <= to.x);
    return afterStart && beforeEnd ? [i] : [];
  });
  if (!uri || clicked.length === 0 || to.y > last) return "terminal_hidden";
  const [lo, hi] = [clicked[0], clicked[clicked.length - 1]];
  const top = buffer.viewportY;
  const shown = (c: (typeof cells)[number]) => c.visible && c.y >= top && c.y < top + screen.rows;
  for (let at = text.indexOf(uri); at !== -1; at = text.indexOf(uri, at + 1)) {
    const end = at + uri.length;
    const [a, b] = [owner[at], owner[end - 1]];
    // Whole cells only: "e" is not shown where the cell shows "é" (e + U+0301).
    const whole = cells[a].at === at && (end === text.length || owner[end] !== b);
    if (whole && a <= lo && b >= hi && cells.slice(a, b + 1).every(shown)) return "terminal";
  }
  return "terminal_hidden";
}

/**
 * The logical line through buffer row `row` (0-based): from the first row of a wrap to its
 * last, cell by cell. The second half of a wide character (width 0) is skipped; an empty cell
 * reads as one space. `owner` maps each string position of `text` to its cell in `cells`.
 */
function logicalLine(buffer: LinkBuffer, cols: number, row: number) {
  let first = row;
  while (first > 0 && buffer.getLine(first)?.isWrapped) first--;
  let last = row;
  while (buffer.getLine(last + 1)?.isWrapped) last++;
  const cells: { y: number; x: number; at: number; visible: boolean }[] = [];
  const owner: number[] = [];
  let text = "";
  for (let y = first; y <= last; y++) {
    const line = buffer.getLine(y);
    // Only the columns xterm draws: a full-screen program's rows keep their width when the
    // window narrows, and the cells beyond it are not shown.
    const width = Math.min(line?.length ?? 0, cols);
    for (let x = 0; x < width; x++) {
      const cell = line?.getCell(x);
      if (!cell || cell.getWidth() === 0) continue;
      const chars = cell.getChars() || " ";
      cells.push({ y, x, at: text.length, visible: drawnVisibly(cell) });
      for (let i = 0; i < chars.length; i++) owner.push(cells.length - 1);
      text += chars;
    }
  }
  return { text, cells, owner, last };
}

/**
 * Whether xterm draws the cell's text so that it can be seen: not concealed (SGR 8), and not
 * in the colour of its own background. Compared as xterm's renderer resolves the colours:
 * inverse swaps them, bold text in palette colours 0-7 is drawn in 8-15
 * (`drawBoldTextInBrightColors`, on by default), and a palette colour is the same whether it
 * was set as one of 16 or of 256. The default foreground and background differ. Colours that
 * only look alike (a close shade, or a palette colour the theme draws like another) are not
 * detected.
 */
function drawnVisibly(c: LinkCell): boolean {
  if (c.isInvisible()) return false;
  const fg = colour(c.isFgDefault(), c.isFgPalette(), c.getFgColor(), "foreground");
  const bg = colour(c.isBgDefault(), c.isBgPalette(), c.getBgColor(), "background");
  let [text, back] = c.isInverse() ? [bg, fg] : [fg, bg];
  if (c.isBold() && typeof text === "number" && text < 8) text += 8;
  return text !== back;
}

/** A cell colour to compare: a palette index, `#rgb` for a true colour, or the theme's default. */
function colour(isDefault: boolean, isPalette: boolean, value: number, theDefault: string): number | string {
  if (isDefault) return theDefault;
  return isPalette ? value : `#${value.toString(16)}`;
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
