/**
 * The line recorder against the real xterm.js buffer (no fake source): scrollback trimming,
 * clear, full-screen programs and reflow behave as in the app.
 */
import { Terminal } from "@xterm/xterm";
import { LineRecorder } from "./lineRecorder";

function setup(opts: { cols?: number; rows?: number; scrollback?: number } = {}) {
  const term = new Terminal({ cols: opts.cols ?? 40, rows: opts.rows ?? 5, scrollback: opts.scrollback ?? 1000, allowProposedApi: true });
  const sent: string[] = [];
  const rec = new LineRecorder(term, (lines) => sent.push(...lines), { now: () => "16:40:12", batchMs: 60_000 });
  const write = (data: string) => new Promise<void>((resolve) => term.write(data, resolve));
  return { term, sent, rec, write };
}

test("real_finished_lines_are_logged_once", async () => {
  const { sent, rec, write } = setup();
  await write("$ uptime\r\n 16:40 up 3 days\r\n");
  rec.flush();
  expect(sent).toEqual(["$ uptime", " 16:40 up 3 days"]);
  rec.flush();
  expect(sent).toHaveLength(2);
});

test("real_wrapped_lines_are_joined", async () => {
  const { sent, rec, write } = setup({ cols: 10 });
  await write("abcdefghijklmnopqrstuvw\r\nnext\r\n");
  rec.flush();
  expect(sent).toEqual(["abcdefghijklmnopqrstuvw", "next"]);
});

test("real_overwritten_line_is_logged_as_last_shown", async () => {
  const { sent, rec, write } = setup();
  await write("pinng\b\b\x1b[Kg 10.0.0.1\r\n");
  rec.flush();
  expect(sent).toEqual(["ping 10.0.0.1"]);
});

test("recording_keeps_going_when_the_scrollback_is_full", async () => {
  const { sent, rec, write } = setup({ rows: 5, scrollback: 10 });
  let data = "";
  for (let i = 1; i <= 50; i++) data += `line ${i}\r\n`;
  await write(data);
  rec.flush();
  expect(sent).toEqual(Array.from({ length: 50 }, (_, i) => `line ${i + 1}`));
});

test("lines_after_clear_are_logged", async () => {
  const { sent, rec, write } = setup({ rows: 5, scrollback: 100 });
  for (let i = 1; i <= 12; i++) await write(`a${i}\r\n`);
  await write("\x1b[H\x1b[2J\x1b[3J");
  for (let i = 1; i <= 8; i++) await write(`b${i}\r\n`);
  await write("\x1b[H\x1b[2J");
  for (let i = 1; i <= 4; i++) await write(`c${i}\r\n`);
  rec.flush();
  expect(sent).toEqual([
    ...Array.from({ length: 12 }, (_, i) => `a${i + 1}`),
    ...Array.from({ length: 8 }, (_, i) => `b${i + 1}`),
    ...Array.from({ length: 4 }, (_, i) => `c${i + 1}`),
  ]);
});

test("full_screen_program_becomes_a_snapshot_and_lines_after_it_are_kept", async () => {
  const { sent, rec, write } = setup({ rows: 5 });
  await write("$ vim\r\n");
  await write("\x1b[?1049h\x1b[H\x1b[2JVIMTEXT\x1b[5;1H-- INSERT --");
  await write("\x1b[?1049l");
  await write("after1\r\nafter2\r\nafter3\r\n");
  rec.flush();
  expect(sent).toEqual([
    "$ vim",
    "[full-screen view 16:40:12]",
    "VIMTEXT",
    "",
    "",
    "",
    "-- INSERT --",
    "[end of full-screen view]",
    "after1",
    "after2",
    "after3",
  ]);
});

test("resize_does_not_duplicate_lines", async () => {
  const { term, sent, rec, write } = setup({ cols: 40, rows: 5 });
  await write(`${"x".repeat(35)}\r\n${"y".repeat(35)}\r\n`);
  term.resize(20, 5);
  await write("after\r\n");
  term.resize(60, 5);
  await write("again\r\n");
  rec.flush();
  expect(sent).toEqual(["x".repeat(35), "y".repeat(35), "after", "again"]);
});

test("stop_joins_an_unfinished_wrapped_line", async () => {
  const { sent, rec, write } = setup({ cols: 10 });
  await write("done\r\nGEHEIM-PASS-WORT-123");
  rec.stop();
  expect(sent).toEqual(["done", "GEHEIM-PASS-WORT-123"]);
});

test("stop_inside_a_full_screen_program_writes_the_snapshot", async () => {
  const { sent, rec, write } = setup({ rows: 3 });
  await write("\x1b[?1049hmenu");
  rec.stop();
  expect(sent).toEqual(["[full-screen view 16:40:12]", "menu", "[end of full-screen view]"]);
});

test("content_before_the_start_is_not_logged", async () => {
  const term = new Terminal({ cols: 40, rows: 5, allowProposedApi: true });
  const write = (data: string) => new Promise<void>((resolve) => term.write(data, resolve));
  await write("old\r\n$ ");
  const sent: string[] = [];
  const rec = new LineRecorder(term, (l) => sent.push(...l), { batchMs: 60_000 });
  await write("ls\r\nfile\r\n");
  rec.flush();
  expect(sent).toEqual(["$ ls", "file"]);
});

test("the_part_of_a_long_line_above_the_screen_is_logged_once", async () => {
  const { sent, rec, write } = setup({ cols: 10, rows: 5, scrollback: 1000 });
  const long = Array.from({ length: 200 }, (_, i) => String(i).padEnd(10, ".")).join("");
  await write(`${long}\r\n`);
  // Back into the line, over it with line feeds, and the same once more with a line deleted.
  await write("\x1b[4A\n\n\n\n\x1b[2A\x1b[M\n");
  rec.flush();
  expect(sent[0]).toBe(long);
  expect(sent.length).toBeGreaterThan(1);
  for (const again of sent.slice(1)) expect(again.length).toBeLessThanOrEqual(5 * 10);
});

test("a_line_longer_than_the_scrollback_is_logged_as_far_as_it_is_there", async () => {
  const { sent, rec, write } = setup({ cols: 10, rows: 5, scrollback: 20 });
  const row = (i: number) => String(i).padEnd(10, ".");
  const rows = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => row(from + i)).join("");
  await write(`first\r\n${rows(0, 100)}\r\n`);
  // 25 rows are kept, the last of them is the empty one with the cursor.
  await write(`${rows(100, 200)}\r\n`);
  rec.flush();
  expect(sent).toEqual(["first", rows(76, 100), rows(176, 200)]);
});

test("a_line_written_over_rows_that_came_back_from_the_scrollback_is_logged_whole", async () => {
  const { term, sent, rec, write } = setup({ cols: 10, rows: 3, scrollback: 100 });
  for (let i = 1; i <= 12; i++) await write(`a${i}\r\n`);
  term.resize(10, 8);
  const long = "x".repeat(65);
  await write(`\x1b[H${long}\r\n`);
  rec.flush();
  expect(sent.at(-1)).toBe(long);
});
