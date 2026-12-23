/** The limits against the real xterm.js: they reach into its internals, so an update of it has to pass here. */
import { Terminal, type ILink } from "@xterm/xterm";
import { limitWork, onTerminalData, writeOutput } from "./limits";

const COLS = 20;
const ROWS = 6;

function terminal(limited: boolean) {
  const term = new Terminal({ cols: COLS, rows: ROWS, scrollback: 100, allowProposedApi: true });
  if (limited) limitWork(term);
  return term;
}

const write = (term: Terminal, data: string) => new Promise<void>((resolve) => term.write(data, resolve));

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
  const pile = `x${"\u0301".repeat(COLS * 3 - 1)}`;
  // Without line wrap a wide character is left out in the last column, and xterm.js repeats a cell further left.
  await write(term, `\x1b[1;${COLS - 2}H${pile}\x1b[?7l\x1b[1;${COLS}H\u4e00\x1b[500b`);
  const [, start, end] = print.mock.lastCall!;
  expect(end - start).toBe(COLS * ROWS);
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
  // Cuts through characters and sequences do no harm.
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
