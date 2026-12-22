import { vi } from "vitest";
import { Terminal, type ILink, type ILinkProvider, type ITheme } from "@xterm/xterm";
import { activateLink, linkHasHiddenText, plainLinksAddon, type TerminalLinkKind } from "./links";
import { xtermTheme } from "./themes";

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

// Plain links against the real xterm.js buffer and the real WebLinksAddon link detection.

const DARK = xtermTheme("dark");
const SHOWN = "https://bank.example.evil.example/login";

function setup(opts: { cols?: number; theme?: ITheme; drawBoldTextInBrightColors?: boolean } = {}) {
  const term = new Terminal({ cols: opts.cols ?? 80, rows: 5, theme: opts.theme ?? DARK, allowProposedApi: true });
  if (opts.drawBoldTextInBrightColors !== undefined) term.options.drawBoldTextInBrightColors = opts.drawBoldTextInBrightColors;
  const opened: [TerminalLinkKind, string][] = [];
  const register = vi.spyOn(term, "registerLinkProvider");
  term.loadAddon(plainLinksAddon(term, (kind, uri) => opened.push([kind, uri]), false));
  const provider = register.mock.calls[0][0] as ILinkProvider;
  const write = (data: string) => new Promise<void>((resolve) => term.write(data, resolve));
  /** The links the addon finds on buffer line `y` (1-based), as xterm asks for them. */
  const links = (y = 1) => new Promise<ILink[]>((resolve) => provider.provideLinks(y, (l) => resolve(l ?? [])));
  /** Hidden text in the first link on line 1, read with that link's own range. */
  const hidden = async () => {
    const [link] = await links();
    return linkHasHiddenText(term.buffer.active, link.range, link.text, term.options);
  };
  return { term, opened, write, links, hidden };
}

const click = { ctrlKey: true } as MouseEvent;

/** What a Ctrl+click on the first link of line 1 sends, after the mouse moved onto it. */
async function hoverAndClick(s: ReturnType<typeof setup>) {
  const [link] = await s.links();
  link.hover?.(click, link.text);
  link.activate(click, link.text);
  return link.text;
}

test("a plain link in plain sight opens at once", async () => {
  const s = setup();
  await s.write(`see ${SHOWN} now`);
  expect(await hoverAndClick(s)).toBe(SHOWN);
  expect(s.opened).toEqual([["terminal", SHOWN]]);
});

test("a plain link with concealed text asks first", async () => {
  const s = setup();
  await s.write("https://bank.example\x1b[8m.evil.example/login\x1b[0m");
  // The buffer text still holds the concealed part, so the addon finds the whole address.
  expect(await hoverAndClick(s)).toBe(SHOWN);
  expect(s.opened).toEqual([["terminal_osc8", SHOWN]]);
});

test("a plain link in the colour of its background asks first", async () => {
  // Same RGB colour for text and background.
  let s = setup();
  await s.write("https://bank.example\x1b[38;2;1;2;3;48;2;1;2;3m.evil.example/login\x1b[0m");
  expect(await s.hidden()).toBe(true);
  // Nearly the theme's own background (#0f1115), background left at its default.
  s = setup();
  await s.write("https://bank.example\x1b[38;2;16;17;21m.evil.example/login\x1b[0m");
  expect(await s.hidden()).toBe(true);
  // Same palette colour for text and background.
  s = setup();
  await s.write("https://bank.example\x1b[38;5;196;48;5;196m.evil.example/login\x1b[0m");
  expect(await s.hidden()).toBe(true);
  // A palette colour the theme makes almost the background (DARK "black" #1e2127).
  s = setup();
  await s.write("https://bank.example\x1b[30m.evil.example/login\x1b[0m");
  expect(await s.hidden()).toBe(true);
  // RGB text on a 256-colour background of the same colour (196 = #ff0000).
  s = setup();
  await s.write("https://bank.example\x1b[38;2;255;0;0;48;5;196m.evil.example/login\x1b[0m");
  expect(await s.hidden()).toBe(true);
});

test("coloured plain links in plain sight are not hidden", async () => {
  for (const sgr of ["31", "1;30", "38;5;45", "38;2;200;200;0", "7", "30;47", "4", "1", "3"]) {
    const s = setup();
    await s.write(`\x1b[${sgr}m${SHOWN}\x1b[0m`);
    expect([sgr, await s.hidden()]).toEqual([sgr, false]);
  }
});

test("inverse swaps text and background before comparing", async () => {
  // Default colours inverted: background-coloured text on a foreground-coloured background.
  let s = setup();
  await s.write(`\x1b[7m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(false);
  // Red text inverted: theme background (#0f1115) on red, readable.
  s = setup();
  await s.write(`\x1b[7;38;2;255;0;0m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(false);
  // Text in the theme background colour, inverted: the background becomes #0f1115 and the
  // default background, now the text colour, is #0f1115 too.
  s = setup();
  await s.write(`https://bank.example\x1b[7;38;2;15;17;21m.evil.example/login\x1b[0m`);
  expect(await s.hidden()).toBe(true);
  // Background set to the default foreground colour, inverted: text and background both
  // #c9d1d9.
  s = setup();
  await s.write(`https://bank.example\x1b[7;48;2;201;209;217m.evil.example/login\x1b[0m`);
  expect(await s.hidden()).toBe(true);
});

test("bold black is drawn bright unless that is turned off", async () => {
  let s = setup();
  await s.write(`\x1b[1;30m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(false);
  s = setup({ drawBoldTextInBrightColors: false });
  await s.write(`\x1b[1;30m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(true);
});

test("dim text counts at half its contrast", async () => {
  let s = setup();
  await s.write(`\x1b[2m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(false);
  // Bright black (#5c6370) is readable on #0f1115, dimmed it fades into the background.
  s = setup();
  await s.write(`\x1b[90m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(false);
  s = setup();
  await s.write(`\x1b[2;90m${SHOWN}\x1b[0m`);
  expect(await s.hidden()).toBe(true);
});

test("a link in default colours is not hidden in any of RAK's themes", async () => {
  for (const name of ["dark", "light", "solarized"] as const) {
    const s = setup({ theme: xtermTheme(name) });
    await s.write(SHOWN);
    expect([name, await s.hidden()]).toEqual([name, false]);
  }
});

test("a link wrapped over two lines is checked on both", async () => {
  let s = setup({ cols: 30 });
  await s.write(SHOWN);
  let [link] = await s.links();
  expect(link.range.end.y).toBe(2);
  expect(linkHasHiddenText(s.term.buffer.active, link.range, link.text, s.term.options)).toBe(false);
  s = setup({ cols: 30 });
  await s.write("https://bank.example.evil.exam\x1b[8mple/login\x1b[0m");
  [link] = await s.links();
  expect(link.text).toBe(SHOWN);
  expect(linkHasHiddenText(s.term.buffer.active, link.range, link.text, s.term.options)).toBe(true);
});

test("a link with wide characters is read like the addon reads it", async () => {
  const s = setup();
  await s.write("https://example.com/日本語/x");
  const [link] = await s.links();
  expect(link.text).toBe("https://example.com/日本語/x");
  expect(linkHasHiddenText(s.term.buffer.active, link.range, link.text, s.term.options)).toBe(false);
});

test("a link that ends in the last column of the last line is not hidden", async () => {
  const s = setup({ cols: SHOWN.length });
  await s.write(`\n\n\n\n${SHOWN}`);
  const [link] = await s.links(5);
  expect(link.text).toBe(SHOWN);
  expect(linkHasHiddenText(s.term.buffer.active, link.range, link.text, s.term.options)).toBe(false);
});

test("a wide character that wraps early leaves no gap in the link", async () => {
  const uri = "https://example.com/日本";
  const s = setup({ cols: 21 });
  await s.write(uri);
  const [link] = await s.links();
  expect(link.text).toBe(uri);
  expect(link.range.end.y).toBe(2);
  expect(linkHasHiddenText(s.term.buffer.active, link.range, link.text, s.term.options)).toBe(false);
});

test("once the server changes the terminal's colours, plain links ask first", async () => {
  // Palette red, default text or default background set to hide the rest of the address.
  for (const osc of ["4;1;#0f1115", "4;7;?;1;#0f1115", "10;#0f1115", "11;#e06c75", "10;?;#0f1115"]) {
    const s = setup();
    await s.write(`\x1b]${osc}\x07https://bank.example\x1b[31m.evil.example/login\x1b[0m`);
    await hoverAndClick(s);
    expect([osc, s.opened]).toEqual([osc, [["terminal_osc8", SHOWN]]]);
  }
  // Only asking for a colour, as vim and others do at start, changes nothing.
  const s = setup();
  await s.write(`\x1b]10;?\x07\x1b]11;?\x07\x1b]4;1;?\x07${SHOWN}`);
  await hoverAndClick(s);
  expect(s.opened).toEqual([["terminal", SHOWN]]);
});

test("without a range, or with cells that no longer spell the address, it asks first", async () => {
  const s = setup();
  await s.write(SHOWN);
  const [link] = await s.links();
  const buf = s.term.buffer.active;
  expect(linkHasHiddenText(buf, undefined, link.text, s.term.options)).toBe(true);
  expect(linkHasHiddenText(buf, link.range, "https://bank.example/", s.term.options)).toBe(true);
  expect(linkHasHiddenText(buf, { start: { x: 1, y: 3 }, end: { x: 5, y: 3 } }, link.text, s.term.options)).toBe(true);
  expect(linkHasHiddenText(buf, { start: { x: 1, y: 99 }, end: { x: 5, y: 99 } }, link.text, s.term.options)).toBe(true);
  // A theme colour it cannot read: no guess, ask.
  expect(linkHasHiddenText(buf, link.range, link.text, { theme: { ...DARK, background: "rgb(0,0,0)" } })).toBe(true);
});

test("a click without a hover on that link asks first", async () => {
  const s = setup();
  await s.write(`${SHOWN} https://other.example/`);
  const [first, second] = await s.links();
  // No hover at all.
  first.activate(click, first.text);
  // Hovered, then left.
  first.hover?.(click, first.text);
  first.leave?.(click, first.text);
  first.activate(click, first.text);
  // The last hover was another link.
  second.hover?.(click, second.text);
  first.activate(click, first.text);
  expect(s.opened).toEqual([
    ["terminal_osc8", SHOWN],
    ["terminal_osc8", SHOWN],
    ["terminal_osc8", SHOWN],
  ]);
  // Hovered: opens at once.
  first.hover?.(click, first.text);
  first.activate(click, first.text);
  expect(s.opened[3]).toEqual(["terminal", SHOWN]);
});

test("text concealed after the hover is caught at the click", async () => {
  const s = setup();
  await s.write(SHOWN);
  const [link] = await s.links();
  link.hover?.(click, link.text);
  // Rewrite the tail in place, concealed: same text, now hidden.
  await s.write("\x1b[1;21H\x1b[8m.evil.example/login\x1b[0m");
  link.activate(click, link.text);
  expect(s.opened).toEqual([["terminal_osc8", SHOWN]]);
});

test("plain links still need Ctrl+click and http(s)", async () => {
  const s = setup();
  await s.write(SHOWN);
  const [link] = await s.links();
  link.hover?.(click, link.text);
  link.activate({ ctrlKey: false } as MouseEvent, link.text);
  expect(s.opened).toEqual([]);
});
