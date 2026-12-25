/**
 * The line recorder against the real xterm.js buffer (no fake source): scrollback trimming,
 * clear, full-screen programs and reflow behave as in the app.
 */
import { Terminal } from "@xterm/xterm";
import type { LogLine } from "../../types";
import { LEFT_OUT, LineRecorder, logSize, MAX_WAITING } from "./lineRecorder";

const textOf = (line: LogLine) => (typeof line === "string" ? line : line.text);

function setup(opts: { cols?: number; rows?: number; scrollback?: number } = {}) {
  const term = new Terminal({ cols: opts.cols ?? 40, rows: opts.rows ?? 5, scrollback: opts.scrollback ?? 1000, allowProposedApi: true });
  const sent: string[] = [];
  /** The lines with what stands around their cuts. */
  const raw: LogLine[] = [];
  /** The characters in what goes to the core at once. */
  const batches: number[] = [];
  const sink = (lines: LogLine[]) => {
    batches.push(logSize(lines));
    raw.push(...lines);
    sent.push(...lines.map(textOf));
  };
  const rec = new LineRecorder(term, sink, { now: () => "16:40:12", batchMs: 60_000 });
  const write = (data: string) => new Promise<void>((resolve) => term.write(data, resolve));
  /** Like the app: the recorder hears how much comes right before the terminal works through it. */
  const receive = (data: string) => {
    term.write("", () => rec.received(new TextEncoder().encode(data).length));
    return write(data);
  };
  return { term, sent, raw, batches, rec, write, receive };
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
  const sent: LogLine[] = [];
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

// The core masks a stored password also where a line is cut in the middle of it, see mask() in terminal_log.rs.
describe("a password that goes over a cut is seen whole", () => {
  const PASSWORD = "GEHEIM-PASS-WORT-123";
  /** Of the lines that hold a part of the password, those the core could not mask. */
  const unmasked = (raw: LogLine[]) =>
    raw.filter((l) => /GEH|WORT|123/.test(textOf(l)) && !(typeof l === "string" ? l : l.before + l.text + l.after).includes(PASSWORD));

  test("at_the_top_of_the_screen", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 5 });
    await write(`${"x".repeat(25)}${PASSWORD}${"y".repeat(35)}\r\n\x1b[4A\n`);
    rec.flush();
    expect(raw[1]).toEqual({ before: `${"x".repeat(25)}GEHEIM-PASS-WOR`, text: "T-123yyyyy", after: "y".repeat(30) });
    expect(unmasked(raw)).toEqual([]);
  });

  // The way a shell goes down in a long command line (readline), which ends the wrapping there.
  test("at_a_line_feed_inside_the_line", async () => {
    const { raw, rec, write } = setup({ cols: 20, rows: 5 });
    await write(`$ mysql -p${PASSWORD}\x1b[A\r\n\r\n`);
    rec.flush();
    expect(raw).toEqual([
      { before: "", text: "$ mysql -pGEHEIM-PAS", after: "S-WORT-123" },
      { before: "$ mysql -pGEHEIM-PAS", text: "S-WORT-123", after: "" },
    ]);
  });

  test("at_the_cursor_when_the_recording_stops", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 5 });
    await write(`${PASSWORD}\x1b[A`);
    rec.stop();
    expect(raw).toEqual([{ before: "", text: "GEHEIM-PAS", after: "S-WORT-123" }]);
  });

  test("where_the_recorder_leaves_the_rest_of_a_line_out", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 5 });
    // Leaves room for 21 characters: the third row is the last one.
    rec.received(-(MAX_WAITING - 21) / 64);
    await write(`${"x".repeat(25)}${PASSWORD}${"y".repeat(35)}\r\nnext\r\n`);
    rec.stop();
    expect(raw).toEqual([{ before: "", text: `${"x".repeat(25)}GEHEI`, after: `M-PASS-WORT-123${"y".repeat(35)}` }, LEFT_OUT]);
    expect(unmasked(raw)).toEqual([]);
  });

  test("at_the_edge_of_a_full_screen_program", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 3 });
    await write("\x1b[?1049h\x1b[HGEHEIM-PAS\x1b[2;1HS-WORT-123\x1b[3;1Hmenu");
    rec.stop();
    expect(raw.map(textOf)).toHaveLength(5);
    expect(unmasked(raw)).toEqual([]);
  });

  test("but_only_rows_for_1024_characters_go_with_a_line", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 5 });
    await write(`${"x".repeat(5000)}\r\n\x1b[4A\n`);
    rec.flush();
    expect(raw[1]).toEqual({ before: "x".repeat(1030), text: "x".repeat(10), after: "x".repeat(30) });
    // One row is more than that: a very wide window with a small font.
    const wide = setup({ cols: 1100, rows: 5 });
    await wide.write(`${"x".repeat(1090)}${PASSWORD}\x1b[A\r\n\r\n`);
    wide.rec.flush();
    expect(wide.raw).toHaveLength(2);
    expect(unmasked(wide.raw)).toEqual([]);
  });

  // Else each line feed below them goes through the whole scrollback.
  test("where_blank_rows_count_as_well", async () => {
    const { raw, rec, write } = setup({ cols: 10, rows: 5 });
    // Fill a row, wrap into the next one, go back and blank it: it stays wrapped.
    await write(`first row.x${"xxxxxxxxxx\x1b[A\r\x1b[10X\x1b[B\x1b[C".repeat(200)}end\r\n\x1b[A\n`);
    rec.flush();
    expect(raw).toEqual(["first row.xend", "xend"]);
  });
});

describe("a server that has the same rows recorded over and over", () => {
  /** Rows full of cells with as much in them as one keeps, wrapped into one line: 128,000 characters. */
  const COLS = 100;
  const ROWS = 40;
  const screenful = `e${"\u0301".repeat(31)}`.repeat(COLS * ROWS);
  const again = (times: number) => "\n\x1b[A".repeat(times);

  async function overloaded() {
    const all = setup({ cols: COLS, rows: ROWS });
    await all.receive(`${screenful}\x1b[A`);
    await all.receive(again(300));
    return all;
  }

  test("is_cut_off_and_the_recording_says_so_once", async () => {
    const { sent, raw, rec, receive } = await overloaded();
    rec.flush();
    const taken = logSize(raw);
    // Without a limit it is 38 million characters here, for 1,200 bytes.
    expect(taken).toBeGreaterThan(MAX_WAITING * 0.9);
    expect(taken).toBeLessThan(MAX_WAITING * 1.1);
    expect(sent.filter((l) => l === LEFT_OUT)).toHaveLength(1);
    expect(sent.at(-1)).toBe(LEFT_OUT);
    // From then on it grows with the output only.
    for (let i = 0; i < 50; i++) await receive(again(100));
    rec.flush();
    expect(logSize(raw) - taken).toBeLessThan(50 * 400 * 100);
    expect(sent.join("\n")).not.toContain(`${LEFT_OUT}\n${LEFT_OUT}`);
  });

  test("does_not_end_the_recording", async () => {
    const { sent, rec, receive } = await overloaded();
    for (let i = 0; i < 200; i++) await receive(`line ${i}\r\n`);
    rec.stop();
    expect(sent.at(-1)).toBe("line 199");
    expect(sent.slice(sent.lastIndexOf(LEFT_OUT) + 1).length).toBeGreaterThan(100);
  });

  test("does_not_go_to_the_core_all_at_once", async () => {
    const { batches, rec } = await overloaded();
    rec.stop();
    // One million characters, and the line that goes beyond.
    expect(Math.max(...batches)).toBeLessThan(1_200_000);
    expect(batches.length).toBeLessThan(15);
  });

  test("does_not_cost_the_message_after_it", async () => {
    const { sent, rec, receive } = await overloaded();
    const lines = Array.from({ length: 700 }, (_, i) => `line ${i} of the message after it`);
    await receive(`\x1b[H\x1b[2J${lines.join("\r\n")}`);
    rec.stop();
    expect(sent.slice(sent.lastIndexOf(LEFT_OUT) + 1)).toEqual(lines);
  });

  test("full_screen_programs_are_left_out_too", async () => {
    const { sent, rec, write } = setup();
    rec.received(-MAX_WAITING / 64);
    await write("\x1b[?1049hmenu\x1b[?1049l".repeat(3));
    rec.stop();
    expect(sent).toEqual([LEFT_OUT]);
  });
});

// Each full row goes with 1,000 characters of the ones before it: far more than the limit in all.
test("ordinary_output_is_never_left_out", async () => {
  const { sent, raw, rec, receive } = setup({ cols: 40, rows: 24 });
  const line = (i: number) => String(i).padEnd(40, ".");
  const count = 20_000;
  for (let i = 0; i < count; i += 400) await receive(Array.from({ length: 400 }, (_, k) => `${line(i + k)}\r\n`).join(""));
  rec.stop();
  expect(logSize(raw)).toBeGreaterThan(2 * MAX_WAITING);
  expect(sent).toHaveLength(count);
  expect(sent.every((text, i) => text === line(i))).toBe(true);
});

test("a_blank_row_counts_as_well", () => {
  expect(logSize(["", "", "ab", { before: "a", text: "b", after: "c" }])).toBe(9);
});
