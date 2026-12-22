import type { IBufferCell, IBufferRange, ITerminalOptions, ITheme, Terminal } from "@xterm/xterm";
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
 * colour of its background), so such a link is sent as "terminal_osc8" and the core asks first.
 * The colours are read from the theme. Once the server changes the terminal's own colours (OSC 4,
 * 10, 11), the theme no longer says what is on screen, so from then on every plain link asks.
 *
 * The addon gives `activate` no range. xterm activates only the link under the mouse, and it
 * always calls `hover` (with the range) when that link becomes the current one and `leave` when
 * it stops being it; so the range comes from the last `hover`. Without a matching `hover`, the
 * link counts as hidden (asks first).
 */
export function plainLinksAddon(
  term: Pick<Terminal, "buffer" | "options" | "parser">,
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
  return new WebLinksAddon(
    (event, uri) => {
      const range = hovered?.text === uri ? hovered.range : undefined;
      const hidden = recoloured || linkHasHiddenText(term.buffer.active, range, uri, term.options);
      activateLink(event, uri, (u) => open(hidden ? "terminal_osc8" : "terminal", u), mac);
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
  // A link up to the last column ends at column 0 of the next line, which need not exist.
  const last = range.end.x === 0 ? range.end.y - 1 : range.end.y;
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
