/** The limits against the real xterm.js: they reach into its internals, so an update of it has to pass here. */
import { Terminal, type ILink } from "@xterm/xterm";
import { keepZeroWidths, limitWork, onTerminalData, writeOutput } from "./limits";

const COLS = 20;
const ROWS = 6;

/** Not limited is xterm.js alone, but for the limit of a cell: once set, it is for all terminals. */
function terminal(limited: boolean) {
  const term = new Terminal({ cols: COLS, rows: ROWS, scrollback: 100, allowProposedApi: true });
  if (limited) limitWork(term);
  return term;
}

const write = (term: Terminal, data: string) => new Promise<void>((resolve) => term.write(data, resolve));

const writeAll = (term: Terminal, data: string) =>
  new Promise<void>((resolve) => writeOutput(term, new TextEncoder().encode(data), resolve));

/** Everything in the buffer and where the cursor is. */
function state(term: Terminal) {
  const b = term.buffer.active;
  const rows = Array.from({ length: b.length }, (_, y) => {
    const line = b.getLine(y)!;
    return `${line.isWrapped ? "+" : " "}${line.translateToString(false)}`;
  });
  return { rows, x: b.cursorX, y: b.cursorY, baseY: b.baseY };
}

const FILL = Array.from({ length: 9 }, (_, i) => `line ${i} ${"abc".repeat(i)}`).join("\r\n") + "\x1b[3;9H";

test.each([
  ["insert lines", "L"],
  ["delete lines", "M"],
  ["scroll up", "S"],
  ["scroll down", "T"],
  ["tabs forward", "I"],
  ["tabs back", "Z"],
])("%s: any count shows what xterm.js alone shows", async (_name, final) => {
  for (const before of ["", "\x1b[2;5r\x1b[3;9H", "\x1b[41m", "\x1b[3g", "\x1b[?1049h\x1b[4;9H"])
    for (const count of ["", 0, 1, 2, 3, ROWS, ROWS + 1, COLS, 500]) {
      const [own, plain] = [terminal(true), terminal(false)];
      for (const term of [own, plain]) await write(term, `${FILL}${before}\x1b[${count}${final}after`);
      expect(state(own), `${JSON.stringify(before)} ${count}`).toEqual(state(plain));
    }
});

test("a repeated character: any count up to a screen shows what xterm.js alone shows", async () => {
  for (const before of ["x", "\u4e00", "e\u0301", "\x1b[?7lx", "\x1b[4hx", "\x1b[4he\u0301", "\x1b[3;20Hx", "x\x1b[m"])
    for (const count of ["", 0, 1, 7, COLS - 1, COLS, COLS + 1, (COLS * ROWS) / 2]) {
      if (before.startsWith("\x1b[4h") && Number(count) > COLS) continue; // insert mode: a line at most, see below
      const [own, plain] = [terminal(true), terminal(false)];
      for (const term of [own, plain]) await write(term, `${FILL}${before}\x1b[${count}bafter`);
      expect(state(own), `${JSON.stringify(before)} ${count}`).toEqual(state(plain));
    }
});

test("a character is repeated for one screen at most, like in xterm", async () => {
  const term = terminal(true);
  await write(term, `x\x1b[${COLS * ROWS * 3}b`);
  expect(term.buffer.active.length).toBe(ROWS + 1);
});

test("in insert mode, where each character moves the rest of its line, it is repeated for one line at most", async () => {
  const term = terminal(true);
  await write(term, `\x1b[4hx\x1b[${COLS * ROWS}b`);
  expect(state(term).rows.join("").match(/x/g)).toHaveLength(1 + COLS);
});

test("a character with a pile of marks is repeated only as often as its text fits on a screen", async () => {
  const term = terminal(true);
  await write(term, `x${"\u0301".repeat(COLS - 1)}\x1b[100b.`);
  expect(term.buffer.active.getLine(0)!.translateToString(true)).toHaveLength(COLS * (1 + ROWS) + 1);
});

test("a pile of marks counts in full also when the last character is not in the cell before the cursor", async () => {
  const term = terminal(true);
  type Input = { print(data: Uint32Array, start: number, end: number): void };
  const print = vi.spyOn((term as unknown as { _core: { _inputHandler: Input } })._core._inputHandler, "print");
  const pile = `x${"\u0301".repeat(COLS - 1)}`;
  // Without line wrap a wide character is left out in the last column, and xterm.js repeats a cell further left.
  await write(term, `\x1b[1;${COLS - 2}H${pile}\x1b[?7l\x1b[1;${COLS}H\u4e00\x1b[500b`);
  const [, start, end] = print.mock.lastCall!;
  expect(end - start).toBe(COLS * ROWS);
});

/** Characters in the fullest cell. */
function longestCell(term: Terminal): number {
  const b = term.buffer.active;
  let longest = 0;
  for (let y = 0; y < b.length; y++)
    for (let x = 0; x < term.cols; x++) longest = Math.max(longest, b.getLine(y)!.getCell(x)!.getChars().length);
  return longest;
}

test.each([
  ["a mark", "\u0301", 32],
  ["a joiner", "\u200d", 10],
  ["a Hangul vowel", "\u1160", 10],
])("a cell repeated into itself does not grow: %s", async (_name, mark, most) => {
  const term = terminal(true);
  // Without line wrap the wide character is left out in the last column. xterm.js then repeats the
  // cell with the marks, and adds them to the same cell: twice the text each time.
  await write(term, `\x1b[?7l\x1b[999C\x1b[2D${mark}${mark}\u4e00\x1b[9999b${"\u4e00\x1b[b".repeat(16)}`);
  expect(longestCell(term)).toBe(most);
});

test("a cell takes a limited number of marks, and what comes after them is shown", async () => {
  const term = terminal(true);
  await writeAll(term, `x${"\u0301".repeat(32 * 1024)}y\u0301`);
  expect(term.buffer.active.getLine(0)!.translateToString(true)).toBe(`x${"\u0301".repeat(31)}y\u0301`);
});

test.each([
  ["joiners after a letter", `a${"\u200c".repeat(31)}b`, `a${"\u200c".repeat(9)}b`],
  ["joiners after what draws nothing", `\u180e${"\u200c".repeat(31)}b`, `\u180e${"\u200c".repeat(9)}b`],
  ["marks of several scripts", `a${"\u0e31\u0901\u05b0\u064b".repeat(7)}b`, `a${"\u0e31\u0901\u05b0\u064b".repeat(3).slice(0, 9)}b`],
  ["what takes two units of a string", `a${"\u{e0061}".repeat(15)}b`, `a${"\u{e0061}".repeat(9)}b`],
  ["accents between them", `a${"\u0301\u200c".repeat(15)}\u0301b`, `a${"\u0301\u200c".repeat(9)}${"\u0301".repeat(7)}b`],
])("a cell takes fewer of what the page draws slowly: %s", async (_name, text, shown) => {
  const term = terminal(true);
  term.resize(80, ROWS);
  await write(term, text);
  expect(term.buffer.active.getLine(0)!.translateToString(true)).toBe(shown);
});

test.each([
  ["emoji joined to a family", "\u{1f468}\u200d\u{1f469}\u200d\u{1f467}\u200d\u{1f466}."],
  ["emoji with a skin colour, a variant and a joiner", "\u{1f3f3}\ufe0f\u200d\u{1f308} \u{1f44d}\u{1f3fd} 1\ufe0f\u20e3"],
  ["flags, one of them spelled with tags", "\u{1f1e9}\u{1f1ea} \u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}."],
  ["Thai", "\u0e17\u0e35\u0e48\u0e19\u0e35\u0e48 \u0e19\u0e49\u0e33"],
  ["Hindi", "\u0939\u093f\u0928\u094d\u0926\u0940 \u0915\u094d\u0937\u0947"],
  ["Arabic with marks", "\u0628\u0650\u0633\u0652\u0645\u0650 \u0671\u0644\u0644\u0651\u064e\u0647\u0650"],
  ["Hangul in parts", "\u1112\u1161\u11ab\u1100\u1173\u11af"],
  ["Hebrew with points and an accent", "\u05d1\u05bc\u05b0\u05e8\u05b5\u05d0\u05e9\u05c1\u05b4\u0596\u05d9\u05ea"],
  ["a Tibetan syllable of nine signs", "\u0f67\u0f90\u0fb5\u0fa8\u0fb3\u0fba\u0fbc\u0fbb\u0f82."],
  ["as many marks as stream-safe text has", `a${"\u0301".repeat(30)}b`],
])("real text is shown in full: %s", async (_name, text) => {
  const term = terminal(true);
  await write(term, text);
  expect(term.buffer.active.getLine(0)!.translateToString(true)).toBe(text);
});

test("the limit of a cell is set once, however many terminals are opened", () => {
  type Line = { addCodepointToCell: unknown };
  const add = () => {
    const term = terminal(true) as unknown as { _core: { buffer: { lines: { get(y: number): Line } } } };
    return term._core.buffer.lines.get(0).addCodepointToCell;
  };
  expect(add()).toBe(add());
});

interface WidthCache {
  _container: HTMLElement;
  _measure(c: string, variant: number): number;
  get(c: string, bold: boolean, italic: boolean): number;
}

/**
 * The widths xterm.js keeps for drawing, of a real terminal that is open. jsdom has no layout: what
 * the page would measure is in `page`, and it counts how often xterm.js asks.
 */
function openedWidths() {
  const page = { shown: true, width: 0, asked: 0 };
  const term = terminal(true);
  term.open(document.body.appendChild(document.createElement("div")));
  const cache = (term as unknown as { _core: { _renderService: { _renderer: { value: { _widthCache: WidthCache } } } } })._core
    ._renderService._renderer.value._widthCache;
  cache._container.getClientRects = () => (page.shown ? [new DOMRect()] : []) as unknown as DOMRectList;
  for (const el of cache._container.children)
    Object.defineProperty(el, "offsetWidth", { get: () => (page.asked++, page.shown ? 32 * page.width : 0) });
  keepZeroWidths(term);
  return { page, cache };
}

test.each([
  ["a soft hyphen", "\u00ad", false],
  ["a soft hyphen in bold", "\u00ad", true],
  ["a Mongolian separator with joiners", `\u180e${"\u200c".repeat(31)}`, false],
])("what draws nothing is measured once, not with every redraw: %s", (_name, cell, bold) => {
  const { page, cache } = openedWidths();
  // The space after a character is its cell less this width: the same as with 0.
  for (let i = 0; i < 5; i++) expect(9 - cache.get(cell, bold, false)).toBe(9);
  expect(page.asked).toBe(1);
});

test("a width of 0 is not kept while the tab is hidden, where the page measures 0 for all text", () => {
  const { page, cache } = openedWidths();
  page.width = 9;
  // xterm.js can still draw once after a tab is hidden.
  page.shown = false;
  for (const text of ["Q", "\u00fc", "e\u0301"]) expect(cache.get(text, false, false)).toBe(0);
  page.shown = true;
  for (const text of ["Q", "\u00fc", "e\u0301"]) expect(cache.get(text, false, false)).toBe(9);
});

test("a terminal whose renderer is built differently still works, without the limit", () => {
  const measure = () => 0;
  for (const core of [
    {},
    { _renderService: {} },
    { _renderService: { _renderer: {} } },
    { _renderService: { _renderer: { value: {} } } },
    { _renderService: { _renderer: { value: { _widthCache: {} } } } },
  ])
    expect(() => keepZeroWidths({ _core: core } as unknown as Terminal)).not.toThrow();
  // Without the container nothing tells whether the tab is hidden, so a width of 0 is not kept.
  const cache: Pick<WidthCache, "_measure"> = { _measure: measure };
  keepZeroWidths({ _core: { _renderService: { _renderer: { value: { _widthCache: cache } } } } } as unknown as Terminal);
  expect(cache._measure).not.toBe(measure);
  expect(cache._measure("a", 0)).toBe(0);
});

// Counts that take xterm.js alone some seconds; the highest is two billion.
test.each([
  [50_000_000, "b"],
  [1_000_000, "L"],
  [1_000_000, "M"],
  [1_000_000, "S"],
  [1_000_000, "T"],
  [1_000_000_000, "I"],
  [1_000_000_000, "Z"],
])("a huge count takes no time: CSI %d %s", async (count, final) => {
  const term = terminal(true);
  const start = performance.now();
  await write(term, `${FILL}x\x1b[${count}${final}`);
  expect(performance.now() - start).toBeLessThan(1000);
});

/** The hyperlinks (OSC 8) the mouse finds in the first row: text of the address and its columns. */
function linksInFirstRow(term: Terminal) {
  type Provider = { provideLinks(y: number, callback: (links?: ILink[]) => void): void };
  const [osc8] = (term as unknown as { _core: { _linkProviderService: { linkProviders: Provider[] } } })._core._linkProviderService
    .linkProviders;
  let found: [string, number, number][] = [];
  osc8.provideLinks(1, (links) => (found = (links ?? []).map((l) => [l.text, l.range.start.x, l.range.end.x])));
  return found;
}

test("hyperlinks work as in xterm.js alone", async () => {
  for (const limited of [false, true]) {
    const term = terminal(limited);
    const osc = (params: string, uri: string) => `\x1b]8;${params};${uri}\x07`;
    await write(term, `${osc("", "https://a.example")}one${osc("", "")} ${osc("id=x", "https://b.example")}two`);
    await write(term, `${osc("id=y", "https://b.example")}3${osc("id=x", "https://b.example")}4${osc("", "")}5`);
    expect(linksInFirstRow(term), `limited: ${limited}`).toEqual([
      ["https://a.example", 1, 3],
      ["https://b.example", 5, 7],
      ["https://b.example", 8, 8],
      ["https://b.example", 9, 9],
    ]);
  }
});

test("hyperlinks do not slow down what moves lines", async () => {
  const term = terminal(true);
  const start = performance.now();
  // xterm.js alone keeps a marker for each of these lines and links, and moves it with every inserted line.
  await write(
    term,
    "\x1b]8;;https://a.example\x07" + "a\n".repeat(50) + "\x1b]8;;https://b.example\x07".repeat(3000) + "\n".repeat(ROWS),
  );
  await write(term, `\x1b[${ROWS}L`.repeat(2000));
  expect(performance.now() - start).toBeLessThan(2000);
  expect(term.markers).toHaveLength(0);
});

test("old hyperlinks are forgotten once they take too much memory, new ones work", async () => {
  const term = terminal(true);
  await write(term, "\x1b]8;id=1;https://old.example\x07old\x1b]8;;\x07 ");
  await write(term, `\x1b]8;;https://long.example/${"a".repeat(6_000_000)}\x07`.repeat(2));
  await write(term, "\x1b]8;id=1;https://new.example\x07new\x1b]8;;\x07");
  expect(linksInFirstRow(term)).toEqual([["https://new.example", 5, 7]]);
});

test("a list of colours longer than the palette is ignored, a whole palette is not", async () => {
  const term = new Terminal();
  const seen: number[] = [];
  // Stands for xterm.js itself, which rebuilds all styles for each colour.
  for (const id of [4, 104]) term.parser.registerOscHandler(id, (data) => (seen.push(data.length), true));
  limitWork(term);
  const palette = Array.from({ length: 256 }, (_, i) => `${i};rgb:00/11/22`).join(";");
  const all = Array.from({ length: 256 }, (_, i) => i).join(";");
  for (const osc of [`4;${palette}`, `4;${palette};1;#fff`, "104", `104;${all}`, `104;${all};1`]) await write(term, `\x1b]${osc}\x07`);
  expect(seen).toEqual([palette.length, 0, all.length]);
});

test("output is written in small pieces and reported once, when all of it is on the screen", async () => {
  const term = terminal(true);
  const sizes: number[] = [];
  const write = term.write.bind(term);
  term.write = (data, done) => (sizes.push(data.length), write(data, done));
  const done = vi.fn();
  // A cut through a sequence does no harm.
  const text = "\x1b[1m\u20ac\x1b[m\r\n".repeat(400) + "end";
  const bytes = new TextEncoder().encode(text);
  await new Promise<void>((resolve) =>
    writeOutput(term, bytes, () => (done(term.buffer.active.getLine(100 + ROWS - 1)!.translateToString(true)), resolve())),
  );
  expect(Math.max(...sizes)).toBeLessThanOrEqual(1024);
  expect(sizes.reduce((a, b) => a + b)).toBe(bytes.length);
  expect(done.mock.calls).toEqual([["end"]]);
  expect(term.buffer.active.getLine(50)!.translateToString(true)).toBe("\u20ac");
  for (const size of [0, 1, 1024, 1025]) await new Promise<void>((resolve) => writeOutput(term, new Uint8Array(size), resolve));
});

test("no character gets lost where output is cut into pieces", async () => {
  // Dashes, quotes, an emoji of several parts, Chinese and Japanese: xterm.js loses a character with a
  // byte 0x80 that is cut behind it.
  const term = terminal(true);
  term.resize(80, ROWS);
  const line = (i: number) => `${"x".repeat(i % 11)}\u2013\u201e\u201c\u2026\u901a\u6025\u3002\u{1F469}\u200D\u{1F4BB}\u20ac\u00e0`;
  const lines = Array.from({ length: 90 }, (_, i) => line(i));
  await new Promise<void>((resolve) => writeOutput(term, new TextEncoder().encode(lines.join("\r\n")), resolve));
  const buffer = term.buffer.active;
  expect(lines.map((_, i) => buffer.getLine(i)!.translateToString(true))).toEqual(lines);
  // Bytes that are no UTF-8 at all still go out whole.
  const sizes: number[] = [];
  writeOutput({ write: (data) => void sizes.push(data.length) }, new Uint8Array(3000).fill(0x80), () => {});
  expect(sizes).toEqual([1024, 1024, 952]);
});

test("answers to one output go to the core in one call, in order; typing goes at once", async () => {
  const term = terminal(true);
  const sent: string[] = [];
  onTerminalData(term, (data) => sent.push(data));
  await write(term, "\x1b[2;3H\x1b[6n" + "\x1b[5n".repeat(500));
  expect(sent).toEqual(["\x1b[2;3R" + "\x1b[0n".repeat(500)]);
  term.input("a");
  term.input("b");
  await Promise.resolve();
  expect(sent.slice(1)).toEqual(["ab"]);
});

test("answers never go to the core as one long input, which would count as a paste", async () => {
  const term = terminal(true);
  const sent: string[] = [];
  onTerminalData(term, (data) => sent.push(data));
  await write(term, "\x1b[5n".repeat(5000));
  const paste = "x".repeat(10_000);
  term.input("a");
  term.input(paste);
  await Promise.resolve();
  expect(sent.join("")).toBe("\x1b[0n".repeat(5000) + "a" + paste);
  expect(sent.pop()).toBe(paste);
  expect(Math.max(...sent.map((data) => data.length))).toBeLessThanOrEqual(4096);
});
