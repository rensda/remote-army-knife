/** What the recorder needs from a terminal (xterm in the app, a fake in tests). */
export interface TerminalSource {
  onLineFeed(cb: () => void): { dispose(): void };
  /** `alt`: the full-screen (alternate) buffer became active. */
  onBufferChange(cb: (alt: boolean) => void): { dispose(): void };
  /** Row `y` of the normal buffer (absolute index, scrollback included). */
  line(y: number): { text: string; wrapped: boolean };
  /** Absolute row of the cursor in the normal buffer. */
  readonly cursorY: number;
  readonly isAlternate: boolean;
  /** The rows of the full-screen buffer as last shown. */
  altLines(): string[];
}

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

/**
 * Turns the terminal screen into the lines of a readable log: a line is taken when the
 * cursor leaves it (as it then stands on the screen, after backspaces and overwrites);
 * soft-wrapped rows are joined; a full-screen program becomes one snapshot.
 */
export class LineRecorder {
  private next: number;
  private pending: string[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private stopped = false;
  private readonly subs: { dispose(): void }[];
  private readonly now: () => string;
  private readonly batchMs: number;
  private readonly batchLines: number;

  constructor(
    private readonly src: TerminalSource,
    private readonly sink: (lines: string[]) => void,
    opts: Options = {},
  ) {
    this.now = opts.now ?? clock;
    this.batchMs = opts.batchMs ?? 250;
    this.batchLines = opts.batchLines ?? 64;
    // Start with the line the cursor is in: what was before the recording is not logged.
    this.next = src.cursorY;
    this.subs = [
      src.onLineFeed(() => {
        if (!this.src.isAlternate) this.take(this.src.cursorY - 1);
      }),
      src.onBufferChange((alt) => {
        if (!alt) this.snapshot();
        else this.take(this.src.cursorY - 1);
      }),
    ];
  }

  /** Collect the logical lines in rows `next..=last`. */
  private take(last: number) {
    if (last < this.next) return;
    const lines: string[] = [];
    for (let y = this.next; y <= last; y++) {
      const row = this.src.line(y);
      if (row.wrapped && lines.length > 0) lines[lines.length - 1] += row.text;
      else lines.push(row.text);
    }
    this.next = last + 1;
    this.emit(lines);
  }

  private snapshot() {
    const rows = [...this.src.altLines()];
    while (rows.length > 0 && rows[rows.length - 1].trim() === "") rows.pop();
    this.emit([`[full-screen view ${this.now()}]`, ...rows, "[end of full-screen view]"]);
    this.next = this.src.cursorY;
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

  /** End the recording: the current (unfinished) line or the full-screen view is written too. */
  stop() {
    if (this.stopped) return;
    if (this.src.isAlternate) this.snapshot();
    else {
      const current = this.src.line(this.src.cursorY).text;
      this.take(this.src.cursorY - 1);
      if (current !== "") this.emit([current]);
    }
    this.flush();
    this.stopped = true;
    this.subs.forEach((s) => s.dispose());
  }
}
