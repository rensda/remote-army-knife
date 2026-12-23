import type { IBuffer, IDisposable, IMarker, Terminal } from "@xterm/xterm";
import type { LogLine } from "../../types";

interface Options {
  /** "hh:mm:ss" for the full-screen marker. */
  now?: () => string;
  /** Send collected lines at the latest after this many ms … */
  batchMs?: number;
  /** … or as soon as this many are waiting. */
  batchLines?: number;
}

const pad = (n: number) => String(n).padStart(2, "0");
const clock = () => {
  const d = new Date();
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};

/** Private-mode parameters that leave the full-screen (alternate) buffer. */
const ALT_MODES = [47, 1047, 1049];

/**
 * Rows for this many characters go with a line on each side of it, a started one in full. A
 * password with more than that on one side of a cut is not masked whole.
 */
const CONTEXT = 1024;

const rowText = (b: IBuffer, y: number) => b.getLine(y)?.translateToString(true) ?? "";

/**
 * Whether the text of row `y` goes on in the next one: xterm wrapped it there, or the row is full.
 * A line feed into a wrapped line ends the wrapping, and a full-screen program wraps on its own.
 */
function goesOn(b: IBuffer, y: number): boolean {
  if (y < 0 || y + 1 >= b.length) return false;
  if (b.getLine(y + 1)?.isWrapped) return true;
  const row = b.getLine(y);
  const last = row?.getCell(row.length - 1);
  // The second cell of a wide character has no text, and no width either.
  return last !== undefined && (last.getChars() !== "" || last.getWidth() === 0);
}

/** What stands around a line: the rows from `y` on, up or down, as far as the text goes on. Whole rows: no character is cut. */
function around(b: IBuffer, y: number, step: -1 | 1): string {
  let text = "";
  // By cells: a server can blank thousands of wrapped rows, and each line feed would go through them.
  for (let cells = 0; cells < CONTEXT && goesOn(b, step < 0 ? y : y - 1); y += step) {
    text = step < 0 ? rowText(b, y) + text : text + rowText(b, y);
    cells += b.getLine(y)?.length ?? CONTEXT;
  }
  return text;
}

/** Rows `from..=to` as logical lines (wrapped rows joined). */
function linesOf(b: IBuffer, from: number, to: number): LogLine[] {
  const lines: LogLine[] = [];
  for (let y = from; y <= to; y++) {
    const first = y;
    let text = rowText(b, y);
    while (y < to && b.getLine(y + 1)?.isWrapped) text += rowText(b, ++y);
    const [before, after] = text.trim() ? [around(b, first - 1, -1), around(b, y + 1, 1)] : ["", ""];
    lines.push(before || after ? { before, text, after } : text);
  }
  return lines;
}

/** Characters kept for a recording whose file is not open yet. */
export const MAX_WAITING = 10_000_000;

export const logSize = (lines: LogLine[]) =>
  lines.reduce((n, l) => n + (typeof l === "string" ? l.length : l.before.length + l.text.length + l.after.length), 0);

/**
 * Turns the terminal screen into the lines of a readable log (design 5.3):
 * - a line is taken when the cursor leaves it, as it then stands on the screen (after
 *   backspaces and overwrites); soft-wrapped rows are joined;
 * - the position of the first line not yet logged is an xterm marker, so it follows
 *   scrollback trimming and reflow on resize, and survives `clear`;
 * - a full-screen program (vim, top, less, device menus) becomes one snapshot, read just
 *   before the program leaves the alternate buffer (xterm clears it right after).
 */
export class LineRecorder {
  private mark: IMarker | undefined;
  /** The last row above the screen when a line was logged: it is in the log and cannot change any more. */
  private logged: IMarker | undefined;
  private pending: LogLine[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private stopped = false;
  private readonly subs: IDisposable[];
  private readonly now: () => string;
  private readonly batchMs: number;
  private readonly batchLines: number;

  constructor(
    private readonly term: Terminal,
    private readonly sink: (lines: LogLine[]) => void,
    opts: Options = {},
  ) {
    this.now = opts.now ?? clock;
    this.batchMs = opts.batchMs ?? 250;
    this.batchLines = opts.batchLines ?? 64;
    // Start with the line the cursor is in: what was before the recording is not logged.
    this.reanchor();
    this.subs = [
      term.onLineFeed(() => {
        if (!this.isAlt()) this.take(this.cursor() - 1);
      }),
      // Runs before xterm handles "leave alternate buffer" (returning false lets xterm go
      // on), while the full-screen content is still there.
      term.parser.registerCsiHandler({ prefix: "?", final: "l" }, (params) => {
        const leaving = params.some((p) => (Array.isArray(p) ? p : [p]).some((n) => ALT_MODES.includes(n)));
        if (leaving && this.isAlt()) this.snapshot();
        return false;
      }),
    ];
  }

  private isAlt() {
    return this.term.buffer.active.type === "alternate";
  }

  /** Absolute row of the cursor in the normal buffer. */
  private cursor() {
    const b = this.term.buffer.normal;
    return b.baseY + b.cursorY;
  }

  /** Mark the cursor's line as the first one not logged yet (normal buffer only). */
  private reanchor() {
    this.mark?.dispose();
    this.mark = this.isAlt() ? undefined : this.term.registerMarker(0);
  }

  /** Rows `from..=to` of the normal buffer as logical lines (wrapped rows joined). */
  private rows(from: number, to: number): LogLine[] {
    const b = this.term.buffer.normal;
    // Never start inside a wrapped continuation row. What is logged above the screen stays out: a
    // server that moves the cursor inside a very long line would have all of it logged each time.
    // (A higher window brings such rows back on the screen, where they can change.)
    const logged = this.logged?.line ?? -1;
    const top = logged < b.baseY ? logged + 1 : 0;
    while (from > top && b.getLine(from)?.isWrapped) from--;
    return linesOf(b, from, to);
  }

  /** Log the finished lines up to row `last`, then mark the cursor's line. */
  private take(last: number) {
    if (last < 0) return;
    const marked = this.mark && !this.mark.isDisposed ? this.mark.line : -1;
    // The marked line was trimmed away (scrollback cleared) or lies below the finished
    // line (screen cleared, cursor moved up): only the line just finished is new.
    const start = marked < 0 || marked > last ? last : marked;
    this.emit(this.rows(start, last));
    this.reanchor();
    this.logged?.dispose();
    const b = this.term.buffer.normal;
    this.logged = b.baseY > 0 ? this.term.registerMarker(-b.cursorY - 1) : undefined;
  }

  private snapshot() {
    const b = this.term.buffer.active;
    const rows = linesOf(b, 0, b.length - 1);
    const blank = (line: LogLine) => typeof line === "string" && line.trim() === "";
    while (rows.length > 0 && blank(rows[rows.length - 1])) rows.pop();
    this.emit([`[full-screen view ${this.now()}]`, ...rows, "[end of full-screen view]"]);
  }

  private emit(lines: LogLine[]) {
    if (this.stopped || lines.length === 0) return;
    this.pending.push(...lines);
    if (this.pending.length >= this.batchLines) this.flush();
    else if (this.timer === undefined) this.timer = setTimeout(() => this.flush(), this.batchMs);
  }

  /** Send what is waiting now. */
  flush() {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    if (this.pending.length === 0) return;
    const lines = this.pending;
    this.pending = [];
    this.sink(lines);
  }

  /** End the recording: the current (unfinished, possibly wrapped) line or the full-screen view is written too. */
  stop() {
    if (this.stopped) return;
    if (this.isAlt()) {
      this.snapshot();
    } else {
      const cursor = this.cursor();
      const marked = this.mark && !this.mark.isDisposed ? this.mark.line : cursor;
      const lines = this.rows(Math.min(marked, cursor), cursor);
      while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      this.emit(lines);
    }
    this.flush();
    this.stopped = true;
    this.mark?.dispose();
    this.logged?.dispose();
    this.subs.forEach((s) => s.dispose());
  }
}
