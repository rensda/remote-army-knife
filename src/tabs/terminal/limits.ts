import type { Terminal } from "@xterm/xterm";

/** The parts of xterm.js there is no public way to. Checked against the real one in limits.test.ts. */
interface Internals {
  _core: {
    _inputHandler: {
      _parser: {
        /** Unlike the public one, the handler gets the parameters the next handler works with. */
        registerCsiHandler(id: { final: string }, handler: (sequence: { params: Int32Array }) => boolean): void;
      };
    };
    _oscLinkService: LinkStore;
  };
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
  /** `false`: xterm.js goes on with the lower count. */
  const limitCount = (final: string, max: () => number) =>
    core._inputHandler._parser.registerCsiHandler({ final }, ({ params }) => {
      params[0] = Math.min(params[0], max());
      return false;
    });
  // Tabs forward and back: a further one stays at the edge.
  for (const final of ["I", "Z"]) limitCount(final, () => term.cols);
  // Insert and delete lines, scroll up and down: after a screen of them all is blank.
  for (const final of ["L", "M", "S", "T"]) limitCount(final, () => term.rows);
  // Repeat the last character: a screen full, like xterm. Marks in its cell are repeated with it.
  limitCount("b", () => Math.ceil((term.cols * term.rows) / charsBeforeCursor(term)));

  // Colours of the palette, set (index;colour;…) and reset (index;…): each entry rebuilds all styles.
  const limitList = (id: number, max: number) => term.parser.registerOscHandler(id, (data) => data.split(";", max + 1).length > max);
  limitList(4, 2 * 256);
  limitList(104, 256);

  Object.assign(core._oscLinkService, linkStore());
}

/** Length of the text in the cell before the cursor. */
function charsBeforeCursor(term: Terminal): number {
  const buffer = term.buffer.active;
  const line = buffer.getLine(buffer.baseY + buffer.cursorY);
  const cell = line?.getCell(buffer.cursorX - 1);
  // The right half of a wide character is empty.
  return (cell?.getWidth() === 0 ? line?.getCell(buffer.cursorX - 2) : cell)?.getChars().length || 1;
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
  for (; at + PIECE < output.length; at += PIECE) term.write(output.subarray(at, at + PIECE));
  term.write(output.subarray(at), done);
}

/**
 * What the terminal sends: input of the user, and its answers when the server asks for its type,
 * the cursor or colours. Thousands of those fit in a few KB of output, and a call of the core for
 * each one would hold up the page, so what comes in one go is sent in one.
 */
export function onTerminalData(term: Pick<Terminal, "onData">, send: (data: string) => void): void {
  let waiting = "";
  term.onData((data) => {
    if (!waiting)
      queueMicrotask(() => {
        const all = waiting;
        waiting = "";
        send(all);
      });
    waiting += data;
  });
}
