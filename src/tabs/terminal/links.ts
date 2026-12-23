import type { IBufferCell, IBufferLine, IBufferRange, ITerminalOptions, ITheme, Terminal } from "@xterm/xterm";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { isMac } from "../../lib/platform";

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

/** What `link_open` is told: "terminal" opens at once, "terminal_osc8" asks first (natively). */
export type TerminalLinkKind = "terminal" | "terminal_osc8";

/**
 * Plain-text links (WebLinksAddon). A plain link opens at once because its visible text is its
 * target. The server can still hide part of that text (concealed cells, or text in about the
 * colour of its background) or make another text appear under the mouse (`linkMisleads`), so
 * such a link is sent as "terminal_osc8" and the core asks first.
 * The colours are read from the theme. Once the server changes the terminal's own colours (OSC 4,
 * 10, 11), the theme no longer says what is on screen, so from then on every plain link asks.
 * All this is about the moment of the click; what the user aimed at was on screen before it, so
 * the lines of the link must also have stood still for a while (`steadyRows`).
 *
 * The addon gives `activate` no range. xterm activates only the link under the mouse, and it
 * always calls `hover` (with the range) when that link becomes the current one and `leave` when
 * it stops being it; so the range comes from the last `hover`. Without a matching `hover`, the
 * link counts as hidden (asks first).
 */
export function plainLinksAddon(
  term: TerminalView & Pick<Terminal, "parser" | "onRender">,
  open: (kind: TerminalLinkKind, uri: string) => void,
  mac = isMac(),
): WebLinksAddon {
  let hovered: { text: string; range: IBufferRange } | undefined;
  let recoloured = false;
  // `false`: xterm still handles the sequence itself. A "?" only asks for a colour.
  const watch = (id: number, sets: (parts: string[]) => boolean) =>
    term.parser.registerOscHandler(id, (data) => {
      recoloured ||= sets(data.split(";"));
      return false;
    });
  watch(4, (parts) => parts.some((p, i) => i % 2 === 1 && p !== "?")); // index;colour;index;colour…
  for (const id of [10, 11]) watch(id, (parts) => parts.some((p) => p !== "?"));
  const steady = steadyRows(term);
  return new WebLinksAddon(
    (event, uri) => {
      const range = hovered?.text === uri ? hovered.range : undefined;
      const ask = recoloured || linkHasHiddenText(term.buffer.active, range, uri, term.options) || linkMisleads(term, range, uri, steady);
      activateLink(event, uri, (u) => open(ask ? "terminal_osc8" : "terminal", u), mac);
    },
    {
      hover: (_event, text, range) => {
        hovered = { text, range };
      },
      leave: () => {
        hovered = undefined;
      },
    },
  );
}

/** The parts of the terminal the checks at a click read. */
type TerminalView = Pick<Terminal, "buffer" | "options" | "modes" | "cols" | "rows" | "element">;

/** The rows of a link must have looked the same for this long before the press. */
const STEADY_MS = 1000;

/**
 * Tells whether a row of the screen (from 0) looked the same at the last press of a mouse button,
 * and for `STEADY_MS` before it, as it does now. The server can swap the text under the mouse just
 * before the click: the user aims at one link and opens the other. What counts is what xterm has
 * drawn, not when the mouse came: a link that stood there already opens however quick the click.
 */
function steadyRows(term: TerminalView & Pick<Terminal, "onRender">): (y: number) => boolean {
  const rows: { look: string; since: number }[] = [];
  let pressed = -Infinity;
  let element: HTMLElement | undefined;
  term.onRender(({ start, end }) => {
    // Only an open terminal has one, and the addons are loaded before that.
    if (!element) (element = term.element)?.addEventListener("mousedown", (e) => (pressed = pressTime(e)), true);
    for (let y = start; y <= end; y++) {
      const look = rowLook(term, y);
      if (look !== rows[y]?.look) rows[y] = { look, since: performance.now() };
    }
  });
  return (y) => rows[y]?.look === rowLook(term, y) && pressed - rows[y].since >= STEADY_MS;
}

/**
 * When the button went down, not when RAK hears of it: output that keeps the page busy right after
 * the swap would make up the time. The time comes from the system's clock. One before the page was
 * loaded is wrong (on X11 it starts again after 49 days), then the time of the handler has to do.
 */
function pressTime({ timeStamp }: MouseEvent): number {
  const now = performance.now();
  return timeStamp > 0 ? Math.min(timeStamp, now) : now;
}

/** All that makes a row of the screen look as it does, to compare: text, colours, cursor, line break. */
function rowLook(term: TerminalView, y: number): string {
  const buffer = term.buffer.active;
  const line = buffer.getLine(buffer.viewportY + y);
  if (!line) return "";
  let look = `${line.isWrapped} ${buffer.viewportY + y === buffer.baseY + buffer.cursorY ? buffer.cursorX : ""}`;
  let fg, bg, style: number | undefined;
  let cell: IBufferCell | undefined;
  for (let x = 0; x < line.length; x++) {
    cell = line.getCell(x, cell)!;
    const f = cell.getFgColorMode() | cell.getFgColor();
    const b = cell.getBgColorMode() | cell.getBgColor();
    const s = (cell.isInvisible() && 1) | (cell.isInverse() && 2) | (cell.isBold() && 4) | (cell.isDim() && 8);
    // Text has no escape character in it, so none can pass for a change of style.
    if (f !== fg || b !== bg || s !== style) look += `\x1b${(fg = f)},${(bg = b)},${(style = s)};`;
    look += cell.getChars() || " ";
  }
  return look;
}

/** Characters that change the reading order of the text after them. */
const BIDI_CONTROL = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

/**
 * True if the link at `range`, though none of its text is hidden, may not be what the user sees
 * under the mouse. Each case opened another address than the one shown there:
 * - The screen is held back (synchronized output): it still shows an older line.
 * - Characters outside printable ASCII: some draw nothing (the rest looks like a second link),
 *   some look like others. A second address inside, also with one slash or none: at the start of
 *   a wrapped line it reads like a link of its own. There a host alone does too (`startsLikeHost`).
 * - The line break is in the host, and the line before it ends like a whole one (`HOST_ENDS`).
 * - A row of the link is scrolled out of view.
 * - A row of the link changed just before the press or since (`steadyRows`), or the row after it
 *   if that decides whether the link seems to go on.
 * - The cursor stands on a character: in the colour of the background it hides it.
 * - A bidi control before the link. It has to be looked for in the text: once the mouse is over
 *   the link, xterm draws the link on its own and the control no longer reaches it.
 * - The row is full, or almost (`MAX_FREE`), and the next one starts at once, or after one blank,
 *   after a hard line break: together they read like one longer address.
 * - The link is not drawn in its own cells, or other text can cover it (`drawnInPlace`).
 */
function linkMisleads(term: TerminalView, range: IBufferRange | undefined, uri: string, steady: (y: number) => boolean): boolean {
  if (!range || term.modes.synchronizedOutputMode) return true;
  // The core has this rule too (links.rs).
  if (!/^[!-~]+$/.test(uri) || /.https?:|:\/\/.*:\/\//i.test(uri)) return true;
  const buffer = term.buffer.active;
  const { start, end } = range;
  const last = lastRow(range);
  if (start.y <= buffer.viewportY || last > buffer.viewportY + term.rows) return true;
  // All of it is ASCII, so each character has a cell. A row that starts with the real host is fine.
  const host = uri.indexOf("://") + 3;
  const hostEnd = host + uri.slice(host).search(/[:/?#]|$/);
  for (let i = term.cols - start.x + 1; i < uri.length; i += term.cols) {
    if (i > host && (startsLikeHost(uri.slice(i)) || (i < hostEnd && HOST_ENDS.test(uri.slice(host, i))))) return true;
  }
  const at = (x: number, y: number) => y * term.cols + x;
  // After text up to the last column the cursor waits on that column.
  const cursor = at(Math.min(buffer.cursorX, term.cols - 1) + 1, buffer.baseY + buffer.cursorY + 1);
  if (cursor >= at(start.x, start.y) && cursor <= at(end.x, end.y)) return true;
  const text = (x: number, y: number) => {
    const line = buffer.getLine(y - 1);
    return line?.getCell(x)?.getChars() ?? "";
  };
  for (let x = 0; x < start.x - 1; x++) if (BIDI_CONTROL.test(text(x, start.y))) return true;
  // The row is full up to the last columns, maybe with a full stop that is not part of the link.
  let after = end.x || term.cols;
  while (after < term.cols && text(after, last).trim()) after++;
  const next = text(0, last + 1) + text(1, last + 1);
  const full = after >= term.cols - MAX_FREE;
  if (full && !buffer.getLine(last)?.isWrapped && next.trim()) return true;
  const until = Math.min(full ? last + 1 : last, buffer.viewportY + term.rows);
  for (let y = start.y; y <= until; y++) if (!steady(y - 1 - buffer.viewportY)) return true;
  return !drawnInPlace(term, range);
}

/**
 * A host name or IPv4 address at the start of `text`, maybe after a slash or the like, with a path,
 * a port or nothing after it; a name without a dot only with a port (`localhost:8080`). Encoded
 * ones (`login.example%2F`) and values in the middle of a query (`client.example&scope=`,
 * `user.email+openid`) do not read like an address, and sign-in links are full of them.
 */
const HOST_START =
  /^[^a-z\d]*((?:[a-z\d-]{1,63}\.)+[a-z]{2,63}|(?:\d{1,3}\.){3}\d{1,3}|[a-z][a-z\d-]{0,62}(?=:\d{2,5}(?:[/?#]|$)))\.?(?![\w.&%+-])/i;
/** Such a name without a path or port behind it is more likely a file. */
const FILE_NAME =
  /\.(?:[sx]?html?|md|rst|txt|pdf|csv|log|json|xml|xsd|ya?ml|toml|css|svg|png|jpe?g|gif|ico|[cm]?js|ts|php|aspx?|jsp|cgi|py|rs|go|cpp|hpp|java|sh|git|diff|patch|zip|t?gz|xz|exe|msi|dmg|deb|rpm|iso)$/i;

/** The part of a host before a line break that can be read as all of it: `bank.com|munity`, `10.0.0.1|23`. */
const HOST_ENDS = /\.(?:[a-z]{2,}|\d+)$/i;

/** True if a row of a wrapped link that starts with `text` reads like the address of another host. */
function startsLikeHost(text: string): boolean {
  const host = HOST_START.exec(text);
  return !!host && (/[/:]/.test(text.charAt(host[0].length)) || !FILE_NAME.test(host[1]));
}

/** A row with at most this many free columns at its end still looks full. */
const MAX_FREE = 2;

/** A link drawn further than this from its own cells (in cells) is not the one under the mouse. */
const MAX_SHIFT = 0.5;
/** The width of each character is right to 1/64 px: far right in a wide terminal it adds up. */
const ROUNDING_PX = 1 / 64;

/**
 * True if the screen shows the text of the link in the cells the link has. The web view draws
 * some characters narrower or wider than their cells (soft hyphens, marks without a letter,
 * concealed emoji, some joining scripts and symbols; it depends on the fonts), and all text after
 * them on the line moves along: the mouse is then over the cells of one link and the picture of
 * another. Other text can even run into the link and hide the start or the end of it. So each row
 * of the link is measured. What cannot be measured counts as moved.
 */
function drawnInPlace(term: TerminalView, range: IBufferRange): boolean {
  const { start, end } = range;
  const buffer = term.buffer.active;
  // xterm's DOM renderer: a row of spans per line. There is no public way to its text.
  const rows = term.element?.querySelector(".xterm-rows")?.children;
  for (let y = start.y; y <= lastRow(range); y++) {
    const row = rows?.[y - 1 - buffer.viewportY];
    const line = buffer.getLine(y - 1);
    if (!row || !line) return false;
    const from = y === start.y ? start.x - 1 : 0;
    const to = y === end.y ? end.x : term.cols;
    const box = row.getBoundingClientRect();
    const cell = box.width / term.cols;
    const cells = drawnCells(row, line, cell);
    for (let x = from; x < to; x++) if (cells[x]?.text !== line.getCell(x)?.getChars()) return false;
    const { left } = cells[from];
    const { right } = cells[to - 1];
    const slack = MAX_SHIFT * cell;
    // Less than a cell in any case: the next link can start after one blank. Written so that a
    // size of 0 (NaN) is not in place.
    const near = (px: number, x: number) => Math.abs(px - box.left - x * cell) < Math.min(slack + x * ROUNDING_PX, cell);
    if (!near(left, from) || !near(right, to)) return false;
    // Rows are clipped, so only text of the same row can cover the link: text after it lies on
    // top, text before it below, where it hides letters of its own colour. Two cells there are
    // only the "ht" of the address.
    const covers = (c: DrawnCell, x: number) => (x < from ? c.inkRight > left + 2 * cell : x >= to && c.inkLeft < right - slack);
    if (cells.some(covers)) return false;
  }
  return true;
}

interface DrawnCell {
  text: string;
  /** The room the text takes. */
  left: number;
  right: number;
  /** As far as its picture may go. */
  inkLeft: number;
  inkRight: number;
}

/**
 * Marks (what xterm puts into the cell of the character before) can paint outside the room their
 * text takes, and nothing tells how far. So there are limits. Usual text and emoji need no more
 * than three in a cell. U+070F, a line over a whole word, is not allowed in the row of a link. The
 * marks of Latin, Greek, Cyrillic, Hebrew, Arabic, Thai, Lao and Japanese stay within a cell of
 * their letter; others get three.
 */
const MAX_MARKS = 3;
const NEAR_MARK = /^[\u0300-\u0333\u0591-\u05c7\u064b-\u0655\u0670\u0e31-\u0e3a\u0e47-\u0e4e\u0eb1-\u0ebc\u0ec8-\u0ecd\u3099\u309a]$/;

/**
 * The cells of a row, by column, as the screen shows them; the right half of a wide one is left
 * out. Empty if the row is not drawn yet, or has marks beyond the limits.
 */
function drawnCells(row: Element, line: IBufferLine, cellWidth: number): DrawnCell[] {
  const cells: DrawnCell[] = [];
  const range = document.createRange();
  const texts = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
  let x = 0;
  while (texts.nextNode()) {
    const node = texts.currentNode as Text;
    // xterm squeezes text that is too wide for its cells: what follows a character starts this
    // much further left, also each mark in the same cell, but the pictures keep their size.
    const squeeze = Math.max(0, -parseFloat(getComputedStyle(node.parentElement!).letterSpacing) || 0);
    for (let i = 0; i < node.length && x < line.length; x++) {
      const cell = line.getCell(x);
      if (!cell?.getWidth()) continue;
      // A blank is written for an empty or concealed cell.
      const next = i + (cell.isInvisible() ? 1 : cell.getChars().length || 1);
      const text = node.data.slice(i, next);
      if (next > node.length || [...text].length > 1 + MAX_MARKS || text.includes("\u070f")) return [];
      range.setStart(node, i);
      range.setEnd(node, next);
      const { left, right } = range.getBoundingClientRect();
      i = next;
      // Emoji style and joiner draw nothing, a keycap is one emoji.
      const [first, ...marks] = text.replace(/\ufe0f|\u200d/g, "").replace(/^[\d#*]\u20e3$/, "#");
      if (/\p{M}/u.test(first)) marks.push(first); // xterm does not know every mark
      const reach = marks.length && cellWidth * (marks.every((m) => NEAR_MARK.test(m)) ? 1 : 3);
      cells[x] = { text, left, right, inkLeft: left - marks.length * squeeze - reach, inkRight: right + squeeze + reach };
    }
  }
  return cells;
}

/** The last row of a link. One up to the last column ends at column 0 of the next line, which need not exist. */
const lastRow = ({ end }: IBufferRange) => (end.x === 0 ? end.y - 1 : end.y);

/** Text whose contrast to its background is below this counts as hidden (WCAG ratio, 1–21). */
export const MIN_LINK_CONTRAST = 2;

type CellView = Pick<
  IBufferCell,
  | "getChars"
  | "getWidth"
  | "isInvisible"
  | "isInverse"
  | "isBold"
  | "isDim"
  | "isFgDefault"
  | "isFgPalette"
  | "isFgRGB"
  | "getFgColor"
  | "isBgDefault"
  | "isBgPalette"
  | "isBgRGB"
  | "getBgColor"
>;

/** The part of xterm's `IBuffer` read here. */
export interface BufferView {
  getLine(y: number): { readonly length: number; getCell(x: number): CellView | undefined } | undefined;
}

/**
 * True if the link at `range` (1-based, end inclusive, as xterm's link ranges) does not show
 * exactly `uri` in plain sight: a cell is concealed (SGR 8), a cell's text has a contrast below
 * `MIN_LINK_CONTRAST` to its own background (as xterm's renderer resolves the colours: theme,
 * inverse, bold as bright, dim), or the cells no longer spell `uri`. Without a range, or with a
 * colour it cannot read, it says true: asking first is the safe side.
 */
export function linkHasHiddenText(
  buffer: BufferView,
  range: IBufferRange | undefined,
  uri: string,
  options: Pick<ITerminalOptions, "theme" | "drawBoldTextInBrightColors">,
): boolean {
  if (!range) return true;
  const colours = resolveTheme(options.theme ?? {});
  if (!colours) return true;
  const boldBright = options.drawBoldTextInBrightColors ?? true;
  let text = "";
  const last = lastRow(range);
  for (let y = range.start.y; y <= last; y++) {
    const line = buffer.getLine(y - 1);
    if (!line) return true;
    const from = y === range.start.y ? range.start.x - 1 : 0;
    const to = y === range.end.y ? range.end.x - 1 : line.length - 1;
    for (let x = from; x <= to; x++) {
      const cell = line.getCell(x);
      if (!cell) return true;
      // The right half of a wide character: drawn with its left half.
      if (cell.getWidth() === 0) continue;
      // The empty last cell of a line whose next wide character did not fit any more.
      if (x === line.length - 1 && y < last && !cell.getChars() && buffer.getLine(y)?.getCell(0)?.getWidth() === 2) continue;
      if (cell.isInvisible()) return true;
      const [fg, bg] = cellColours(cell, colours, boldBright);
      if (contrast(fg, bg) < MIN_LINK_CONTRAST) return true;
      text += cell.getChars() || " ";
      if (text.length > uri.length) return true;
    }
  }
  return text !== uri;
}

type Rgb = [number, number, number];

interface Colours {
  foreground: Rgb;
  background: Rgb;
  ansi: Rgb[];
}

// xterm's defaults (src/browser/Types.ts, DEFAULT_ANSI_COLORS) for what a theme leaves out.
const DEFAULT_FOREGROUND = "#ffffff";
const DEFAULT_BACKGROUND = "#000000";
const ANSI_KEYS = [
  ["black", "#2e3436"],
  ["red", "#cc0000"],
  ["green", "#4e9a06"],
  ["yellow", "#c4a000"],
  ["blue", "#3465a4"],
  ["magenta", "#75507b"],
  ["cyan", "#06989a"],
  ["white", "#d3d7cf"],
  ["brightBlack", "#555753"],
  ["brightRed", "#ef2929"],
  ["brightGreen", "#8ae234"],
  ["brightYellow", "#fce94f"],
  ["brightBlue", "#729fcf"],
  ["brightMagenta", "#ad7fa8"],
  ["brightCyan", "#34e2e2"],
  ["brightWhite", "#eeeeec"],
] as const;

function resolveTheme(theme: ITheme): Colours | undefined {
  const parsed = [
    theme.foreground ?? DEFAULT_FOREGROUND,
    theme.background ?? DEFAULT_BACKGROUND,
    ...ANSI_KEYS.map(([key, fallback]) => theme[key] ?? fallback),
    ...(theme.extendedAnsi ?? []),
  ].map(parseHex);
  if (parsed.some((c) => c === undefined)) return undefined;
  const [foreground, background, ...named] = parsed as Rgb[];
  const ansi = named.slice(0, 16);
  const extended = named.slice(16);
  // 16–231: 6×6×6 cube, 232–255: greys — as xterm builds them.
  const steps = [0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff];
  for (let i = 16; i < 256; i++) {
    const own = extended[i - 16];
    if (own) ansi.push(own);
    else if (i < 232) {
      const n = i - 16;
      ansi.push([steps[Math.floor(n / 36) % 6], steps[Math.floor(n / 6) % 6], steps[n % 6]]);
    } else {
      const g = 8 + (i - 232) * 10;
      ansi.push([g, g, g]);
    }
  }
  return { foreground, background, ansi };
}

/** `#rgb`, `#rrggbb` or `#rrggbbaa` (alpha ignored); anything else is undefined. */
function parseHex(css: string): Rgb | undefined {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i.exec(css.trim());
  if (!m) return undefined;
  const h = m[1].length === 3 ? [...m[1]].map((c) => c + c).join("") : m[1].slice(0, 6);
  const n = parseInt(h, 16);
  return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

interface Slot {
  palette: boolean;
  rgb: boolean;
  value: number;
}

/** Foreground and background as xterm's DOM renderer draws the cell (minimum contrast off). */
function cellColours(cell: CellView, c: Colours, boldBright: boolean): [Rgb, Rgb] {
  let fg: Slot = { palette: cell.isFgPalette(), rgb: cell.isFgRGB(), value: cell.getFgColor() };
  let bg: Slot = { palette: cell.isBgPalette(), rgb: cell.isBgRGB(), value: cell.getBgColor() };
  const inverse = !!cell.isInverse();
  if (inverse) [fg, bg] = [bg, fg];
  const bgRgb = bg.rgb ? unpack(bg.value) : bg.palette ? c.ansi[bg.value] : inverse ? c.foreground : c.background;
  let fgRgb: Rgb;
  if (fg.rgb) fgRgb = unpack(fg.value);
  else if (fg.palette) fgRgb = c.ansi[boldBright && cell.isBold() && fg.value < 8 ? fg.value + 8 : fg.value];
  else fgRgb = inverse ? c.background : c.foreground;
  // Dim: the text at half opacity over its background.
  if (cell.isDim()) fgRgb = fgRgb.map((v, i) => (v + bgRgb[i]) / 2) as Rgb;
  return [fgRgb, bgRgb];
}

function unpack(n: number): Rgb {
  return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

/** WCAG contrast ratio of two colours, 1 (equal) to 21. */
function contrast(a: Rgb, b: Rgb): number {
  const la = luminance(a);
  const lb = luminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function luminance([r, g, b]: Rgb): number {
  const lin = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
