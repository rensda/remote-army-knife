import { LineRecorder, type TerminalSource } from "./lineRecorder";

/** A screen whose rows the test writes directly; `lf()` moves the cursor like a line feed. */
class FakeScreen implements TerminalSource {
  rows: { text: string; wrapped: boolean }[] = [{ text: "", wrapped: false }];
  cursorY = 0;
  isAlternate = false;
  alt: string[] = [];
  private feeds: (() => void)[] = [];
  private changes: ((alt: boolean) => void)[] = [];

  onLineFeed(cb: () => void) {
    this.feeds.push(cb);
    return { dispose: () => (this.feeds = this.feeds.filter((f) => f !== cb)) };
  }
  onBufferChange(cb: (alt: boolean) => void) {
    this.changes.push(cb);
    return { dispose: () => (this.changes = this.changes.filter((f) => f !== cb)) };
  }
  line(y: number) {
    return this.rows[y] ?? { text: "", wrapped: false };
  }
  altLines() {
    return this.alt;
  }
  /** Show `text` in the cursor row. */
  set(text: string, wrapped = false) {
    this.rows[this.cursorY] = { text, wrapped };
  }
  lf() {
    this.cursorY += 1;
    this.rows[this.cursorY] = this.rows[this.cursorY] ?? { text: "", wrapped: false };
    this.feeds.forEach((f) => f());
  }
  switchTo(alt: boolean) {
    this.isAlternate = alt;
    this.changes.forEach((c) => c(alt));
  }
}

function setup() {
  const screen = new FakeScreen();
  const sent: string[] = [];
  const rec = new LineRecorder(screen, (lines) => sent.push(...lines), { now: () => "16:40:12" });
  return { screen, sent, rec };
}

test("finished_lines_are_sent_once", () => {
  const { screen, sent, rec } = setup();
  screen.set("$ uptime");
  screen.lf();
  screen.set(" 16:40 up 3 days");
  screen.lf();
  rec.flush();
  expect(sent).toEqual(["$ uptime", " 16:40 up 3 days"]);
  rec.flush();
  expect(sent).toHaveLength(2);
});

test("wrapped_lines_are_joined", () => {
  const { screen, sent, rec } = setup();
  screen.set("aaaaa");
  screen.cursorY = 1;
  screen.set("bbbbb", true);
  screen.cursorY = 2;
  screen.set("cc", true);
  screen.lf();
  rec.flush();
  expect(sent).toEqual(["aaaaabbbbbcc"]);
});

test("overwritten_line_is_logged_as_last_shown", () => {
  const { screen, sent, rec } = setup();
  screen.set("pinng");
  screen.set("ping"); // backspace + retype: the row shows the corrected text
  screen.set("ping 10.0.0.1");
  screen.lf();
  rec.flush();
  expect(sent).toEqual(["ping 10.0.0.1"]);
});

test("alternate_screen_becomes_one_snapshot", () => {
  const { screen, sent, rec } = setup();
  screen.set("$ top");
  screen.lf();
  screen.switchTo(true);
  // line feeds inside the full-screen program are not logged line by line
  screen.lf();
  screen.lf();
  screen.alt = ["top - 16:40", "Tasks: 120", "", ""];
  screen.switchTo(false);
  screen.set("$ exit");
  screen.lf();
  rec.flush();
  expect(sent).toEqual(["$ top", "[full-screen view 16:40:12]", "top - 16:40", "Tasks: 120", "[end of full-screen view]", "$ exit"]);
});

test("stop_flushes_the_current_line", () => {
  const { screen, sent, rec } = setup();
  screen.set("done");
  screen.lf();
  screen.set("$ ");
  rec.stop();
  expect(sent).toEqual(["done", "$ "]);
  screen.set("$ more");
  screen.lf();
  rec.flush();
  expect(sent).toHaveLength(2);
});

test("stop_in_full_screen_writes_the_snapshot", () => {
  const { screen, sent, rec } = setup();
  screen.switchTo(true);
  screen.alt = ["menu"];
  rec.stop();
  expect(sent).toEqual(["[full-screen view 16:40:12]", "menu", "[end of full-screen view]"]);
});

test("lines_are_sent_in_batches", () => {
  vi.useFakeTimers();
  try {
    const { screen, sent } = setup();
    screen.set("one");
    screen.lf();
    expect(sent).toEqual([]);
    vi.advanceTimersByTime(300);
    expect(sent).toEqual(["one"]);
    for (let i = 0; i < 64; i++) {
      screen.set(`l${i}`);
      screen.lf();
    }
    expect(sent).toHaveLength(65);
  } finally {
    vi.useRealTimers();
  }
});
