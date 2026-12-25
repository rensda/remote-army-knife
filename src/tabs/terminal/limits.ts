import type { Terminal } from "@xterm/xterm";

/** The parts of xterm.js there is no public way to. Checked against the real one in limits.test.ts. */
interface Internals {
  _core: {
    _inputHandler: {
      _parser: {
        /** Unlike the public one, the handler gets the parameters the next handler works with. */
        registerCsiHandler(id: { final: string }, handler: (sequence: { params: Int32Array }) => boolean): void;
        /** The last character, for the next one to join: bits 1 and 2 are the cells it takes. 0 after a sequence. */
        precedingJoinState: number;
      };
    };
    _oscLinkService: LinkStore;
    /** The lines of the screen and the scrollback. */
    buffer?: { lines: { get(y: number): BufferLine | undefined } };
    /** There is a renderer only once the terminal is open. */
    _renderService?: { _renderer?: { value?: { _widthCache?: WidthCache } } };
  };
}

interface BufferLine {
  /** Adds a mark to what is in the cell. */
  addCodepointToCell(x: number, code: number, width: number): void;
  getString(x: number): string;
}

/** The widths of the texts on the screen. The page has to lay out each one it does not keep. */
interface WidthCache {
  _container?: Element;
  _measure?(text: string, style: number): number;
}

/** xterm's own store for the targets of hyperlinks (OSC 8). */
interface LinkStore {
  registerLink(link: Hyperlink): number;
  addLineToLink(id: number, y: number): void;
  getLinkData(id: number): Hyperlink | undefined;
}

interface Hyperlink {
  id?: string;
  uri: string;
}

/**
 * Keeps a few bytes from the server from making xterm.js work for minutes: it does not limit how
 * often a sequence repeats something, and all tabs share the page that waits for it.
 */
export function limitWork(term: Terminal): void {
  const core = (term as unknown as Internals)._core;
  const parser = core._inputHandler._parser;
  /** `false`: xterm.js goes on with the lower count. */
  const limitCount = (final: string, max: () => number) =>
    parser.registerCsiHandler({ final }, ({ params }) => {
      params[0] = Math.min(params[0], max());
      return false;
    });
  // Tabs forward and back: a further one stays at the edge.
  for (const final of ["I", "Z"]) limitCount(final, () => term.cols);
  // Insert and delete lines, scroll up and down: after a screen of them all is blank.
  for (const final of ["L", "M", "S", "T"]) limitCount(final, () => term.rows);
  // Repeat the last character: a screen full, like xterm. Marks in its cell are repeated with it.
  // In insert mode each one moves the rest of its line, so there a line of them has to do.
  limitCount("b", () => {
    const times = Math.ceil((term.cols * term.rows) / repeatedChars(term, (parser.precedingJoinState >> 1) & 3));
    return term.modes.insertMode ? Math.min(times, term.cols) : times;
  });

  // Colours of the palette, set (index;colour;…) and reset (index;…): each entry rebuilds all styles.
  const limitList = (id: number, max: number) => term.parser.registerOscHandler(id, (data) => data.split(";", max + 1).length > max);
  limitList(4, 2 * 256);
  limitList(104, 256);

  Object.assign(core._oscLinkService, linkStore());
  limitCells(core.buffer?.lines.get(0));
}

/**
 * Characters in one cell: a letter with the marks and joiners after it, which take no room of
 * their own. Real text needs far fewer; Unicode's stream-safe format allows 30 marks in a row.
 */
const CELL_CHARS = 32;

/**
 * Of those, characters that are no common accent: the letter itself, joiners, marks of other
 * scripts. They can come from other fonts, and a screen full of them can take the page many times as
 * long as one of accents. A flag spelled with tags has seven, a rare Tibetan syllable nine.
 */
const CELL_OTHERS = 10;
const OTHERS = /[^\u0300-\u036f]/gu;

/** Whether a cell with this text takes one more character. */
function fits(text: string, code: number): boolean {
  if (text.length < CELL_OTHERS) return true;
  if (text.length >= CELL_CHARS) return false;
  return (code >= 0x300 && code <= 0x36f) || (text.match(OTHERS)?.length ?? 0) < CELL_OTHERS;
}

/** The kinds of line that already have the limit. */
const limitedLines = new WeakSet<object>();

/**
 * Leaves out what does not fit: the more a cell holds, the slower the page draws it.
 * The limit is where xterm.js adds a mark to a cell, in the class of its lines, so it is set once
 * and holds for all terminals. An xterm.js without that method still works, but has no limit.
 */
function limitCells(line: BufferLine | undefined): void {
  const kind = line && (Object.getPrototypeOf(line) as Partial<BufferLine>);
  const add = kind?.addCodepointToCell;
  if (!add || limitedLines.has(kind)) return;
  limitedLines.add(kind);
  kind.addCodepointToCell = function (this: BufferLine, x, code, width) {
    if (fits(this.getString(x), code)) add.call(this, x, code, width);
  };
}

/**
 * Has what draws nothing (a soft hyphen, for example) measured once. xterm.js keeps a width only if
 * it is above 0, so with a screen full of such cells it measures each one again whenever it draws,
 * for seconds. The smallest number above 0 is kept, and text is drawn with it as with 0. Call it
 * after `open`. An xterm.js with another renderer still works, but measures again.
 */
export function keepZeroWidths(term: Terminal): void {
  const widths = (term as unknown as Internals)._core._renderService?._renderer?.value?._widthCache;
  const measure = widths?._measure;
  if (!measure) return;
  widths._measure = function (this: WidthCache, text, style) {
    const width = measure.call(this, text, style);
    // While the tab is hidden the page measures 0 for all text: that must not stay.
    return width || (this._container?.getClientRects().length ? Number.MIN_VALUE : 0);
  };
}

/**
 * Length of the text xterm.js repeats. It takes the cell `width` columns before the cursor, also
 * when the last character is not there (a wide one that did not fit in the last column).
 */
function repeatedChars(term: Terminal, width: number): number {
  const buffer = term.buffer.active;
  const cell = buffer.getLine(buffer.baseY + buffer.cursorY)?.getCell(buffer.cursorX - width);
  return cell?.getChars().length || 1;
}

/** Memory for the hyperlinks of a terminal, in characters, and what a link takes beside its text. */
const LINK_CHARS = 10_000_000;
const LINK_OVERHEAD = 100;

/**
 * Hyperlinks by age, the oldest are forgotten first. xterm.js forgets a link when its lines have
 * left the scrollback. For that it keeps a marker for each line of each link, and moves all of
 * them whenever a line is inserted, deleted or scrolled away.
 */
function linkStore(): LinkStore {
  const links = new Map<number, Hyperlink & { key: string }>();
  /** Links with an id of the server: the same id and address is the same link. */
  const byKey = new Map<string, number>();
  let last = 0;
  let chars = 0;
  const size = (key: string) => key.length + LINK_OVERHEAD;
  return {
    registerLink({ id, uri }) {
      const key = `${id ?? ""};${uri}`;
      const known = id === undefined ? undefined : byKey.get(key);
      if (known !== undefined) return known;
      links.set(++last, { id, uri, key });
      if (id !== undefined) byKey.set(key, last);
      chars += size(key);
      for (const [oldest, link] of links) {
        if (chars <= LINK_CHARS) break;
        links.delete(oldest);
        if (byKey.get(link.key) === oldest) byKey.delete(link.key);
        chars -= size(link.key);
      }
      return last;
    },
    addLineToLink() {},
    getLinkData: (id) => links.get(id),
  };
}

/** xterm.js works through one write without a break: this much output, in bytes. */
const PIECE = 1024;

/** Give output of the server to the terminal in pieces, so that the page also gets its turn between them. */
export function writeOutput(term: Pick<Terminal, "write">, output: Uint8Array, done: () => void): void {
  let at = 0;
  while (at + PIECE < output.length) {
    // Not through a character of several bytes: xterm.js 6.0.0 loses some of those (\u2013, \u901a).
    let end = at + PIECE;
    while (end > at && (output[end]! & 0xc0) === 0x80) end--;
    if (end === at) end = at + PIECE;
    term.write(output.subarray(at, end));
    at = end;
  }
  term.write(output.subarray(at), done);
}

/** Answers sent in one go, in characters. The core counts a longer input as a paste (MAX_ANSWER in telnet/client.rs). */
const ANSWERS = 4096;

/**
 * What the terminal sends: input of the user, and its answers when the server asks for its type,
 * the cursor or colours. Thousands of those fit in a few KB of output, and a call of the core for
 * each one would hold up the page, so what comes in one go is sent together.
 */
export function onTerminalData(term: Pick<Terminal, "onData">, send: (data: string) => void): void {
  let waiting = "";
  const flush = () => {
    const all = waiting;
    waiting = "";
    if (all) send(all);
  };
  term.onData((data) => {
    if (waiting.length + data.length > ANSWERS) flush();
    if (!waiting) queueMicrotask(flush);
    waiting += data;
  });
}
