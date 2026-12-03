import { Terminal } from "@xterm/xterm";
import { vi } from "vitest";
import { activateLink, oscLinkKind } from "./links";

test("links open only with Ctrl and only http(s)", () => {
  const open = vi.fn();
  activateLink({ ctrlKey: false }, "https://example.com", open);
  activateLink({ ctrlKey: true }, "file:///C:/Windows/system32/calc.exe", open);
  activateLink({ ctrlKey: true }, "javascript:alert(1)", open);
  activateLink({ ctrlKey: true }, "ms-settings:privacy", open);
  expect(open).not.toHaveBeenCalled();
  activateLink({ ctrlKey: true }, "https://example.com/a?b=1", open);
  activateLink({ ctrlKey: true }, "HTTP://example.com", open);
  expect(open).toHaveBeenCalledTimes(2);
});

test("on mac links open with Command-click, not Ctrl-click", () => {
  const open = vi.fn();
  activateLink({ ctrlKey: true, metaKey: false }, "https://example.com", open, true);
  expect(open).not.toHaveBeenCalled();
  activateLink({ ctrlKey: false, metaKey: true }, "https://example.com", open, true);
  activateLink({ ctrlKey: false, metaKey: true }, "file:///etc/passwd", open, true);
  expect(open).toHaveBeenCalledTimes(1);
});

// The OSC 8 check reads a real xterm buffer: wide, combined and concealed cells are xterm's own.
const ESC = "\x1b";
/** An OSC 8 hyperlink that shows `text` and points to `uri`. */
const osc8 = (uri: string, text: string) => `${ESC}]8;;${uri}${ESC}\\${text}${ESC}]8;;${ESC}\\`;
const concealed = (text: string) => `${ESC}[8m${text}${ESC}[28m`;

/** A terminal `cols` wide after the server sent `data`. */
async function screen(data: string, cols = 100): Promise<Terminal> {
  const term = new Terminal({ cols, rows: 10 });
  await new Promise<void>((resolve) => term.write(data, resolve));
  return term;
}

/**
 * The range xterm 6's OscLinkProvider gives for link cells `from`..`to` (0-based columns) on
 * buffer row `row` (0-based): 1-based, inclusive, and always one row (a wrapped link comes as
 * one range per row).
 */
const range = (row: number, from: number, to: number) => ({
  start: { x: from + 1, y: row + 1 },
  end: { x: to + 1, y: row + 1 },
});

const kind = (term: Terminal, r: ReturnType<typeof range>, uri: string) =>
  oscLinkKind(term.buffer.active, { cols: term.cols, rows: term.rows }, r, uri);

it("an OSC 8 link whose shown text is its target opens like a plain link", async () => {
  const target = "https://a.example/x";
  const term = await screen("see " + osc8(target, target) + " done");
  expect(kind(term, range(0, 4, 4 + target.length - 1), target)).toBe("terminal");
  const other = await screen("see " + osc8("https://evil.example/", "Bank") + " done");
  expect(kind(other, range(0, 4, 7), "https://evil.example/")).toBe("terminal_hidden");
});

it("wide characters before the link cannot move the check onto a concealed copy of the target", async () => {
  // The scan's attack: N wide characters (2 cells, 1 string character each) before the link,
  // the target concealed right after it. Read by string, the link's columns land on the copy.
  const [shown, target] = ["https://bank.example/", "https://evil.example/"];
  const wide = "漢".repeat(shown.length);
  const term = await screen(concealed(wide) + osc8(target, shown) + concealed(target));
  const start = 2 * shown.length;
  expect(kind(term, range(0, start, start + shown.length - 1), target)).toBe("terminal_hidden");
});

it("combined characters before the link do not move the check", async () => {
  // "é" as e + U+0301: one cell, two string characters.
  const target = "https://a.example/x";
  const term = await screen("e\u0301".repeat(5) + " " + osc8(target, target));
  expect(kind(term, range(0, 6, 6 + target.length - 1), target)).toBe("terminal");
  // Shifted the other way, a concealed copy just before the link cannot stand in for it.
  const [shown, evil] = ["https://bank.example/", "https://evil.example/"];
  const tricked = await screen("e\u0301".repeat(evil.length) + concealed(evil) + osc8(evil, shown));
  const start = 2 * evil.length;
  expect(kind(tricked, range(0, start, start + shown.length - 1), evil)).toBe("terminal_hidden");
});

it("a target that is partly concealed or drawn in its background colour asks", async () => {
  // The user sees an underlined "bank.example"; the target begins with the hidden part.
  const [head, tail] = ["https://evil.example/", "bank.example"];
  const target = head + tail;
  const hidden = {
    concealed: "8",
    "red on red": "31;41",
    "red (256 colours) on red": "38;5;1;41",
    "true colour on itself": "38;2;9;9;9;48;2;9;9;9",
    "inverse green on green": "7;32;42",
    "bold red, drawn bright, on bright red": "1;31;101",
  };
  for (const [name, sgr] of Object.entries(hidden)) {
    const term = await screen(osc8(target, `${ESC}[${sgr}m${head}${ESC}[m${tail}`));
    expect(kind(term, range(0, 0, target.length - 1), target), name).toBe("terminal_hidden");
  }
  const shown = { inverse: "7", "red on green": "31;42", "bold red, drawn bright, on red": "1;31;41" };
  for (const [name, sgr] of Object.entries(shown)) {
    const term = await screen(osc8(target, `${ESC}[${sgr}m${head}${ESC}[m${tail}`));
    expect(kind(term, range(0, 0, target.length - 1), target), name).toBe("terminal");
  }
});

it("a link wrapped over two rows opens like a plain link, clicked on either row", async () => {
  const target = "https://a.example/very/long/path"; // 32 characters: 20 on row 0, 12 on row 1
  const term = await screen(osc8(target, target), 20);
  expect(term.buffer.active.getLine(1)?.isWrapped).toBe(true);
  expect(kind(term, range(0, 0, 19), target)).toBe("terminal");
  expect(kind(term, range(1, 0, 11), target)).toBe("terminal");
});

it("a wrapped link whose first row has scrolled off the screen asks", async () => {
  // The server knows the screen size: it prints the link, then just enough lines that only the
  // second row stays on screen. The user sees "bank.example/login" underlined.
  const target = "https://evil.example/?x=bank.example/login"; // 24 columns: "https://evil.example/?x=" on row 0
  const term = await screen(osc8(target, target) + "\r\n".repeat(9), 24);
  expect(term.buffer.active.viewportY).toBe(1);
  expect(term.buffer.active.getLine(1)?.isWrapped).toBe(true);
  expect(kind(term, range(1, 0, 17), target)).toBe("terminal_hidden");
  // Scrolled back so that the whole target is on screen, it is shown again.
  term.scrollToTop();
  expect(kind(term, range(1, 0, 17), target)).toBe("terminal");
});

it("cells beyond the terminal width do not count as shown", async () => {
  // A full-screen program's buffer is not reflowed: after the window narrows from 30 to 20
  // columns, row 0 keeps cells 20-29, but xterm no longer draws them.
  const target = "https://a.example/0123456789/abcdefghij"; // 39 characters: 30 on row 0, 9 on row 1
  const term = await screen(`${ESC}[?1049h` + osc8(target, target), 30);
  term.resize(20, 10);
  expect(term.buffer.active.getLine(0)?.length).toBe(30);
  expect(term.buffer.active.getLine(1)?.isWrapped).toBe(true);
  expect(kind(term, range(1, 0, 8), target)).toBe("terminal_hidden");
});

it("a wrapped link whose second row differs from the target asks", async () => {
  const target = "https://a.example/very/long/path";
  const term = await screen(osc8(target, "https://a.example/very/long/PATH"), 20);
  expect(kind(term, range(0, 0, 19), target)).toBe("terminal_hidden");
  expect(kind(term, range(1, 0, 11), target)).toBe("terminal_hidden");
});
