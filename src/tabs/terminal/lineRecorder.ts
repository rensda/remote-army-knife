import type { IDisposable, IMarker, Terminal } from "@xterm/xterm";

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
  private pending: string[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private stopped = false;
  private readonly subs: IDisposable[];
  private readonly now: () => string;
  private readonly batchMs: number;
  private readonly batchLines: number;

  constructor(
    private readonly term: Terminal,
    private readonly sink: (lines: string[]) => void,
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
  private rows(from: number, to: number): string[] {
    const b = this.term.buffer.normal;
    // never start inside a wrapped continuation row
    while (from > 0 && b.getLine(from)?.isWrapped) from--;
    const lines: string[] = [];
    for (let y = from; y <= to; y++) {
      const row = b.getLine(y);
      const text = row?.translateToString(true) ?? "";
      if (row?.isWrapped && lines.length > 0) lines[lines.length - 1] += text;
      else lines.push(text);
    }
    return lines;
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
  }

  private snapshot() {
    const b = this.term.buffer.active;
    const rows: string[] = [];
    for (let y = 0; y < b.length; y++) {
      const row = b.getLine(y);
      const text = row?.translateToString(true) ?? "";
      if (row?.isWrapped && rows.length > 0) rows[rows.length - 1] += text;
      else rows.push(text);
    }
    while (rows.length > 0 && rows[rows.length - 1].trim() === "") rows.pop();
    this.emit([`[full-screen view ${this.now()}]`, ...rows, "[end of full-screen view]"]);
  }

  private emit(lines: string[]) {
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
    this.subs.forEach((s) => s.dispose());
  }
}
