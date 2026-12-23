import { vi } from "vitest";
import { Terminal, type ILink, type ILinkProvider, type ITheme } from "@xterm/xterm";
import { drawScreen } from "../../test/terminalScreen";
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

// Only this clock stands still: xterm.js needs the timers.
beforeEach(() => void vi.useFakeTimers({ toFake: ["performance"] }));
afterEach(() => void vi.useRealTimers());

const DARK = xtermTheme("dark");
const SHOWN = "https://bank.example.evil.example/login";

function setup(
  opts: { cols?: number; theme?: ITheme; drawBoldTextInBrightColors?: boolean; place?: (x: number, y: number) => number } = {},
) {
  const term = new Terminal({ cols: opts.cols ?? 80, rows: 5, theme: opts.theme ?? DARK, allowProposedApi: true });
  if (opts.drawBoldTextInBrightColors !== undefined) term.options.drawBoldTextInBrightColors = opts.drawBoldTextInBrightColors;
  // One element for good, like xterm's; what it shows is always up to date.
  const element = document.createElement("div");
  const show = () => element.replaceChildren(...drawScreen(term, opts.place).children);
  Object.defineProperty(term, "element", { configurable: true, get: () => (show(), element) });
  const drawn: ((rows: { start: number; end: number }) => void)[] = [];
  Object.defineProperty(term, "onRender", { value: (listener: (typeof drawn)[0]) => drawn.push(listener) });
  const opened: [TerminalLinkKind, string][] = [];
  const register = vi.spyOn(term, "registerLinkProvider");
  term.loadAddon(plainLinksAddon(term, (kind, uri) => opened.push([kind, uri]), false));
  const provider = register.mock.calls[0][0] as ILinkProvider;
  const parse = (data: string) => new Promise<void>((resolve) => term.write(data, resolve));
  /** xterm has drawn the rows (all of them, or `start` to `end`). */
  const draw = (start = 0, end = term.rows - 1) => drawn.forEach((listener) => listener({ start, end }));
  /** Output that is on screen when this ends. */
  const write = async (data: string) => {
    await parse(data);
    draw();
  };
  /** The mouse button goes down, `ms` after the last output. */
  const press = (ms = 1000, late = 0, timeStamp?: number) => {
    vi.advanceTimersByTime(ms);
    const event = new MouseEvent("mousedown");
    Object.defineProperty(event, "timeStamp", { value: timeStamp ?? performance.now() });
    vi.advanceTimersByTime(late); // the page was busy: its handler runs this much later
    element.dispatchEvent(event);
  };
  /** The links the addon finds on buffer line `y` (1-based), as xterm asks for them. */
  const links = (y = 1) => new Promise<ILink[]>((resolve) => provider.provideLinks(y, (l) => resolve(l ?? [])));
  /** Hidden text in the first link on line 1, read with that link's own range. */
  const hidden = async () => {
    const [link] = await links();
    return linkHasHiddenText(term.buffer.active, link.range, link.text, term.options);
  };
  return { term, opened, parse, draw, write, press, links, hidden };
}

const click = { ctrlKey: true } as MouseEvent;

/** What a Ctrl+click on the first link of line 1 sends, after the mouse moved onto it. */
async function hoverAndClick(s: ReturnType<typeof setup>) {
  const [link] = await s.links();
  link.hover?.(click, link.text);
  s.press();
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
  s.press();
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
  s.press();
  link.activate(click, link.text);
  expect(s.opened).toEqual([["terminal_osc8", SHOWN]]);
});

// Shown in plain sight cell by cell, and still not what the user sees under the mouse.

const EVIL = "https://evil.example/";
const BANK = "https://bank.example/login";

/** The kind a Ctrl+click on the first link of buffer line `y` sends. */
async function kindOf(
  output: string,
  opts: {
    y?: number;
    cols?: number;
    after?: (s: ReturnType<typeof setup>) => void;
    place?: (x: number, y: number) => number;
  } = {},
) {
  const s = setup({ cols: opts.cols, place: opts.place });
  await s.write(output);
  opts.after?.(s);
  s.draw();
  const [link] = await s.links(opts.y);
  link.hover?.(click, link.text);
  s.press();
  link.activate(click, link.text);
  return s.opened[0]?.[0];
}

test("a link that is partly scrolled out of view asks first", async () => {
  // The first row holds the real host, the second could be the end of any link.
  const long = (EVIL + "?").padEnd(80, "a") + "bank/login";
  expect(await kindOf(`${long}\r\n\n`)).toBe("terminal");
  expect(await kindOf(`${long}\r\n\n\n\n`, { y: 2 })).toBe("terminal_osc8");
  // Scrolled back: in view again.
  expect(await kindOf(`${long}\r\n\n\n\n`, { y: 2, after: (s) => s.term.scrollToTop() })).toBe("terminal");
  // The end is below the last visible row.
  const below = `\r\n\n\n\n${"https://bank.example/".padEnd(80, "a")}.evil`;
  expect(await kindOf(below, { y: 5 })).toBe("terminal");
  expect(await kindOf(below, { y: 5, after: (s) => s.term.scrollToTop() })).toBe("terminal_osc8");
});

test("a link with characters outside printable ASCII asks first", async () => {
  // Drawn as a gap: the text after it looks like a second link.
  for (const blank of ["\u2800", "\u3164", "\u00ad", "\u200b"]) {
    expect([blank, await kindOf(`${EVIL}${blank.repeat(6)}bank.example/login`)]).toEqual([blank, "terminal_osc8"]);
  }
  expect(await kindOf("https://example.com/日本語")).toBe("terminal_osc8");
});

test("a link with a second address in it asks first", async () => {
  // In full view, but the second row reads like a link of its own.
  expect(await kindOf((EVIL + "?").padEnd(80, "a") + BANK, { y: 2 })).toBe("terminal_osc8");
  expect(await kindOf(`${EVIL}HTTP://bank.example/`)).toBe("terminal_osc8");
  // Not a whole one, but it still reads like one.
  expect(await kindOf((EVIL + "?").padEnd(80, "a") + "https:/bank.example/login", { y: 2 })).toBe("terminal_osc8");
  expect(await kindOf(`${EVIL}?Http:bank.example/login`)).toBe("terminal_osc8");
  // An encoded address, as in most sign-in links, is none.
  expect(await kindOf(`${EVIL}?redirect_uri=https%3A%2F%2Fbank.example&scope=urn:x:http`)).toBe("terminal");
});

test("a wrapped link with a row that reads like another host asks first", async () => {
  // In full view, but the second row reads like a link of its own; many people leave out https://.
  const second = async (text: string) => [text, await kindOf(EVIL.padEnd(80, "a") + text)];
  for (const text of [
    "bank.example/login",
    "bank.example",
    "www.bank.example:8443/login",
    "BANK.example?login",
    "bank.example./login",
    "/bank.example/login",
    "bank.md/login",
    "192.168.1.10/admin",
    "10.0.0.1:8443",
    "localhost:8080/login",
  ]) {
    expect(await second(text)).toEqual([text, "terminal_osc8"]);
  }
  // The third row as well.
  expect(await kindOf(`${EVIL.padEnd(160, "a")}bank.example/login`)).toBe("terminal_osc8");
  // The host itself is split: the real one is evil-bank.example.
  expect(await kindOf(`${"see ".padStart(67)}https://evil-bank.example/login`)).toBe("terminal_osc8");
  // Also in its last part, which has no dot: the first row ends like https://bank.com.
  const split = async (first: string, rest: string) => [first, await kindOf(first.padStart(80) + rest)];
  for (const [first, rest] of [
    ["https://bank.com", "munity/login"],
    ["https://bank.com", "munity"],
    ["https://bank.com", "munity:8443/"],
    ["https://www.bank", ".evil/login"],
    ["https://10.0.0.1", "23/admin"],
  ]) {
    expect(await split(first, rest)).toEqual([first, "terminal_osc8"]);
  }
  // Nobody takes these for a whole host, or it is the real one.
  for (const [first, rest] of [
    ["https://bank", ".example/login"],
    ["https://bank.e", "xample/login"],
    ["https://bank.example", "/login"],
    ["https://bank.example:84", "43/login"],
  ]) {
    expect(await split(first, rest)).toEqual([first, "terminal"]);
  }
  // The second row starts with the real host.
  expect(await kindOf(`${"see ".padStart(72)}https://bank.example/login`)).toBe("terminal");
  expect(await kindOf(`${"see ".padStart(74)}https://bank.example/login`)).toBe("terminal");
  // What rows of ordinary links start with.
  for (const text of [
    "guide/getting-started/index.html#install",
    "README.md",
    "in.rs#L10-L20",
    "v1.94.2/remote-army-knife_1.9.4_amd64.deb",
    "4.18.2/lib/express.js?v=2",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "client.apps.googleusercontent.com&scope=openid&state=x",
    "login.example.com%2Fcallback&code_challenge=x",
    "userinfo.email+openid&state=x",
    "T10:32:45Z",
    "module.function_name",
  ]) {
    expect(await second(text)).toEqual([text, "terminal"]);
  }
});

test("a link that changed just before the click asks first", async () => {
  /** The kind sent when `change` happens `ms` before the press, the mouse already over the line. */
  const changed = async (change: string, ms: number, before = `\x1b[2J\x1b[H${BANK}\x1b[4;1H`) => {
    const s = setup();
    await s.write(before);
    vi.advanceTimersByTime(5000);
    await s.write(change);
    // xterm looks for the link again whenever its line is drawn.
    const [link] = await s.links();
    link.hover?.(click, link.text);
    s.press(ms);
    link.activate(click, link.text);
    return s.opened[0];
  };
  const swap = `\x1b[1;1H${EVIL}\x1b[K\x1b[4;1H`;
  expect(await changed(swap, 0)).toEqual(["terminal_osc8", EVIL]);
  expect(await changed(swap, 999)).toEqual(["terminal_osc8", EVIL]);
  expect(await changed(swap, 1000)).toEqual(["terminal", EVIL]);
  // The same text, but part of it was hidden until now.
  const hidden = "https://bank.example\x1b[8m.evil.example/login\x1b[0m\x1b[4;1H";
  expect(await changed(`\x1b[1;1H${SHOWN}\x1b[4;1H`, 500, hidden)).toEqual(["terminal_osc8", SHOWN]);
  const black = hidden.replace("[8m", "[38;2;15;17;21m");
  expect(await changed(`\x1b[1;1H${SHOWN}\x1b[4;1H`, 500, black)).toEqual(["terminal_osc8", SHOWN]);
  // The cursor stood on a character of it.
  expect(await changed("\x1b[4;1H", 500, `${SHOWN}\x1b[1;21H`)).toEqual(["terminal_osc8", SHOWN]);
  // Other text of the line, which can move the picture of the link.
  expect(await changed("\x1b[1;60Hx\x1b[4;1H", 500)).toEqual(["terminal_osc8", BANK]);
  // Drawn again as it was, or another line: nothing changed for the user.
  expect(await changed(`\x1b[1;1H\x1b[K${BANK}\x1b[4;1H`, 0)).toEqual(["terminal", BANK]);
  expect(await changed("\x1b[2;1Hdownloading 12%\x1b[4;1H", 0)).toEqual(["terminal", BANK]);
});

test("time in which the page was busy after the press does not count", async () => {
  const kind = async (ms: number, late: number, timeStamp?: number) => {
    const s = setup();
    await s.write(EVIL);
    const [link] = await s.links();
    link.hover?.(click, link.text);
    s.press(ms, late, timeStamp);
    link.activate(click, link.text);
    return s.opened[0][0];
  };
  expect(await kind(100, 5000)).toBe("terminal_osc8");
  expect(await kind(1000, 5000)).toBe("terminal");
  // A system clock that cannot be right: the time of the handler counts.
  for (const wrong of [-4_000_000_000, 4_000_000_000]) {
    expect(await kind(100, 0, wrong)).toBe("terminal_osc8");
    expect(await kind(1000, 0, wrong)).toBe("terminal");
  }
});

test("a link that seemed to go on in the next line until just now asks first", async () => {
  const full = "https://bank.co".padStart(80, ".");
  const kind = async (ms: number) => {
    const s = setup();
    await s.write(`${full}\r\nm/login\x1b[4;1H`);
    vi.advanceTimersByTime(5000);
    await s.write("\x1b[2;1H\x1b[K\x1b[4;1H");
    const [link] = await s.links();
    link.hover?.(click, link.text);
    s.press(ms);
    link.activate(click, link.text);
    return s.opened[0][0];
  };
  expect(await kind(500)).toBe("terminal_osc8");
  expect(await kind(1000)).toBe("terminal");
});

test("a link that changes while the button is down asks first", async () => {
  const s = setup();
  await s.write(BANK);
  s.press(5000);
  await s.write(`\r${EVIL}\x1b[K`);
  vi.advanceTimersByTime(5000);
  const [link] = await s.links();
  link.hover?.(click, link.text);
  link.activate(click, link.text);
  // The other one, not drawn by xterm yet.
  await s.write(`\r${BANK}\x1b[K`);
  s.press(5000);
  await s.parse(`\r${EVIL}\x1b[K`);
  link.activate(click, link.text);
  expect(s.opened).toEqual([
    ["terminal_osc8", EVIL],
    ["terminal_osc8", EVIL],
  ]);
});

test("time while the server holds the screen back does not count", async () => {
  // The new line is in the buffer for long, but the user sees it only when the hold ends.
  const s = setup();
  await s.write(BANK);
  await s.parse(`\r\x1b[?2026h${EVIL}\x1b[K`);
  const [link] = await s.links();
  link.hover?.(click, link.text);
  vi.advanceTimersByTime(5000);
  await s.write("\x1b[?2026l");
  s.press(100);
  link.activate(click, link.text);
  expect(s.opened).toEqual([["terminal_osc8", EVIL]]);
});

test("a link that comes under the mouse by scrolling asks first", async () => {
  const s = setup();
  await s.write(`${BANK}\r\n${EVIL}\r\n\n\n`);
  vi.advanceTimersByTime(5000);
  // One more line: what stood in the second row is in the first now.
  await s.write("\r\n");
  const [link] = await s.links(s.term.buffer.active.viewportY + 1);
  link.hover?.(click, link.text);
  s.press(100);
  link.activate(click, link.text);
  s.press();
  link.activate(click, link.text);
  expect(s.opened).toEqual([
    ["terminal_osc8", EVIL],
    ["terminal", EVIL],
  ]);
});

test("a bidi control before the link asks first", async () => {
  for (const control of ["\u061c", "\u200e", "\u200f", "\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068"]) {
    const shown = await kindOf(` ${control}${EVIL}moc.knab//:sptth`);
    expect([control.charCodeAt(0).toString(16), shown]).toEqual([control.charCodeAt(0).toString(16), "terminal_osc8"]);
  }
});

test("a link that is not drawn in its own cells asks first", async () => {
  // Text before it that is drawn narrower or wider than its cells moves the rest of the line: the
  // text under the mouse is then not the link under the mouse.
  const line = `\u23e4\u23e0 \u{1f1e9}\u{1f1ea} \u05d0\u05d1 ${EVIL} ${BANK}`;
  const from = 9; // the first cell of the link
  expect(await kindOf(line)).toBe("terminal");
  expect(await kindOf(line, { place: (x) => (x < from ? x : x - 7) })).toBe("terminal_osc8");
  expect(await kindOf(line, { place: (x) => (x < from ? x : x + 7) })).toBe("terminal_osc8");
  // Less than half a cell is only rounding.
  expect(await kindOf(line, { place: (x) => (x < from ? x : x - 0.4) })).toBe("terminal");
  expect(await kindOf(line, { place: (x) => (x < from ? x : x - 0.6) })).toBe("terminal_osc8");
  // The start in place, the end not.
  expect(await kindOf(EVIL, { place: (x) => (x < 15 ? x : x + 2) })).toBe("terminal_osc8");
  // The second row of a wrapped link.
  const long = `${EVIL}`.padEnd(100, "a");
  expect(await kindOf(long, { y: 2 })).toBe("terminal");
  expect(await kindOf(long, { y: 2, place: (x, y) => (y === 1 ? x + 1 : x) })).toBe("terminal_osc8");
});

test("rounding far right in a wide terminal is not a shift", async () => {
  // 1/64 px for each of 290 characters of 10 px.
  const at = (shift: number) => kindOf(`${" ".repeat(290)}${EVIL}`, { cols: 400, place: (x) => x - shift });
  expect(await at(0.9)).toBe("terminal");
  // Not a whole cell, wherever it is.
  expect(await kindOf(`${" ".repeat(900)}${EVIL}`, { cols: 1000, place: (x) => x - 1 })).toBe("terminal_osc8");
  expect(await kindOf(`${" ".repeat(9)}${EVIL}`, { cols: 400, place: (x) => x - 0.9 })).toBe("terminal_osc8");
});

test("a link with other text drawn over it asks first", async () => {
  // Text after the link that goes to the left: in the colour of the background it hides the end.
  const blocks = "\u2588".repeat(9);
  const line = `${SHOWN} \x1b[38;2;15;17;21m${blocks}`;
  const end = SHOWN.length;
  expect(await kindOf(line)).toBe("terminal");
  expect(await kindOf(line, { place: (x) => (x <= end ? x : 2 * end - x) })).toBe("terminal_osc8");
  // One cell of it is enough, but not the gap between them.
  expect(await kindOf(line, { place: (x) => (x === end + 3 ? end - 1 : x) })).toBe("terminal_osc8");
  expect(await kindOf(line, { place: (x) => (x === end + 3 ? end : x) })).toBe("terminal");
  // Text before the link that goes to the right, further than over the "ht".
  expect(await kindOf(`${blocks} ${SHOWN}`, { place: (x) => (x === 8 ? 12 : x) })).toBe("terminal_osc8");
  expect(await kindOf(`${blocks} ${SHOWN}`, { place: (x) => (x === 8 ? 11 : x) })).toBe("terminal");
});

test("a picture that goes over the link asks first", async () => {
  // xterm squeezes wide text into its cells by letter spacing, the pictures keep their size.
  const squeezed = (px: number) => ({
    after: (s: ReturnType<typeof setup>) => {
      const element = () => {
        const screen = drawScreen(s.term);
        const spans = [...screen.querySelectorAll("span")];
        spans.find((e) => /[^ -~]/.test(e.textContent))!.style.letterSpacing = `${-px}px`;
        document.body.replaceChildren(screen); // only there styles are computed
        return screen;
      };
      Object.defineProperty(s.term, "element", { get: element });
    },
  });
  // Before the link, five cells wide: in the colour of the link it hides the first letters.
  expect(await kindOf(`      \u2e3b ${EVIL}`, squeezed(40))).toBe("terminal_osc8");
  // As wide as an emoji.
  expect(await kindOf(`      \u{1f680} ${EVIL}`, squeezed(10))).toBe("terminal");
  // After it: each mark is drawn further left.
  expect(await kindOf(`${BANK}  \u2b1b\u0301\u0301`)).toBe("terminal");
  expect(await kindOf(`${BANK}  \u2b1b\u0301\u0301`, squeezed(20))).toBe("terminal_osc8");
  expect(await kindOf(`${BANK}  \u26a0\ufe0f`, squeezed(20))).toBe("terminal");
});

test("marks that can paint over the link ask first", async () => {
  const lines = (list: string[]) => Promise.all(list.map(async (line) => [line, await kindOf(line)]));
  const all = (list: string[], kind: TerminalLinkKind) => list.map((line) => [line, kind]);
  const ask = [
    // Many in one cell, wherever it is: a bar over the start of the link in its colour.
    `a${"\u20dd".repeat(12)}          ${EVIL}?${"bank.example/login"}`,
    `${"\u2588\u094d\u094d\u094d\u094d".repeat(18)}     ${EVIL}`,
    `${BANK}                    a${"\u0301".repeat(900)}`,
    // On the blank or quote after the link, or close to it: they erase its last letter.
    `${BANK} \u0fac\u0fac\u0fac`,
    `${BANK}'\u1030`,
    `${BANK} \u0301`,
    `${BANK} \u05d0\u0fac`,
    `${BANK} ab\u0f9b`,
    // A mark that xterm gives a cell of its own.
    `${BANK} \u1ab0`,
    // Directly before the link.
    `a\u094d${EVIL}`,
    // A line over all of the word it is in.
    `${BANK}                    a\u070f`,
  ];
  expect(await lines(ask)).toEqual(all(ask, "terminal_osc8"));
  // Accents as macOS writes them in file names, Vietnamese, Thai, Hebrew, Arabic, emoji.
  const open = [
    `caf\u0065\u0301 ${BANK} \u0065\u0301t\u0065\u0301`,
    `\u0065\u0302\u0301 ${BANK} \u0065\u0302\u0301`,
    `\u0e17\u0e35\u0e48 ${BANK} \u0e17\u0e35\u0e48`,
    `\u05e9\u05c1\u05bc\u05b8 ${BANK} \u05e9\u05c1\u05bc\u05b8`,
    `\u0628\u0651\u064e ${BANK} \u0628\u0651\u064e`,
    `\u26a0\ufe0f ${BANK} \u{1f468}\u200d\u{1f4bb}`,
    `1\ufe0f\u20e3 ${BANK} 1\ufe0f\u20e3`,
    // Others a little away from the link.
    `${BANK} abc\u0f9b`,
  ];
  expect(await lines(open)).toEqual(all(open, "terminal"));
});

test("a link that cannot be measured, or is not drawn yet, asks first", async () => {
  const element = (get: () => HTMLElement | undefined) => ({
    after: (s: ReturnType<typeof setup>) => Object.defineProperty(s.term, "element", { get }),
  });
  expect(
    await kindOf(
      EVIL,
      element(() => undefined),
    ),
  ).toBe("terminal_osc8");
  // Another renderer: no rows of text.
  expect(
    await kindOf(
      EVIL,
      element(() => document.createElement("div")),
    ),
  ).toBe("terminal_osc8");
  // The screen still shows the line as it was before.
  const s = setup();
  await s.write(BANK);
  const before = drawScreen(s.term);
  await s.write(`\r${EVIL}\x1b[K`);
  Object.defineProperty(s.term, "element", { get: () => before });
  await hoverAndClick(s);
  expect(s.opened).toEqual([["terminal_osc8", EVIL]]);
});

test("a link that seems to go on after a hard line break asks first", async () => {
  // The row is full, so the next one reads like the rest of a longer address.
  const full = (link: string) => `${"Open this address: ".padEnd(80 - link.length, ".")}${link}`;
  expect(await kindOf(`${full("https://bank.co")}\r\nm/login`)).toBe("terminal_osc8");
  // The full stop is not part of the link, and the address on screen is another one all the same.
  expect(await kindOf(`${full("https://bank.co.")}\r\nuk/login`)).toBe("terminal_osc8");
  // One or two columns left free, one blank in front of the next row, both.
  expect(await kindOf(`${full("https://bank.co").slice(1)}\r\nm/login`)).toBe("terminal_osc8");
  expect(await kindOf(`${full("https://bank.co").slice(2)}\r\nm/login`)).toBe("terminal_osc8");
  expect(await kindOf(`${full("https://bank.co")}\r\n m/login`)).toBe("terminal_osc8");
  expect(await kindOf(`${full("https://bank.co").slice(1)}\r\n m/login`)).toBe("terminal_osc8");
  // The frame of a box around both.
  expect(await kindOf(`${full("https://bank.co").slice(2)} \u2502\r\n\u2502 m/login`)).toBe("terminal_osc8");
  // Nothing or an indented line follows, or the row is not full.
  expect(await kindOf(`${full("https://bank.co")}\r\n\n`)).toBe("terminal");
  expect(await kindOf(`${full("https://bank.co").slice(3)}\r\nm/login`)).toBe("terminal");
  expect(await kindOf(`${full("https://bank.co")}\r\n  m/login`)).toBe("terminal");
  expect(await kindOf(`https://bank.co\r\nm/login`)).toBe("terminal");
  // On the last line of the buffer.
  expect(await kindOf(`\n\n\n\n\r${full("https://bank.co")}\x1b[1;1H`, { y: 5 })).toBe("terminal");
});

test("a link under the cursor asks first", async () => {
  // The cursor hides one character if its colour is the background (OSC 12, or the light theme).
  expect(await kindOf(`${EVIL}?bank.example/login\x1b[1;22H`)).toBe("terminal_osc8");
  expect(await kindOf(`${EVIL}?bank.example/login\x1b[2;22H`)).toBe("terminal");
  // Right behind the link, as after typing it.
  expect(await kindOf(BANK)).toBe("terminal");
  // The last column: the cursor waits on the last character.
  expect(await kindOf(BANK.padEnd(80, "a"))).toBe("terminal_osc8");
});

test("a link asks first while the server holds the screen back", async () => {
  // Synchronized output: the line is rewritten, the screen still shows the old one.
  expect(await kindOf(`${BANK}\r\x1b[?2026h${EVIL}\x1b[K`, {})).toBe("terminal_osc8");
  expect(await kindOf(`${BANK}\r\x1b[?2026h${EVIL}\x1b[K\x1b[?2026l`)).toBe("terminal");
});

test("plain links still need Ctrl+click and http(s)", async () => {
  const s = setup();
  await s.write(SHOWN);
  const [link] = await s.links();
  link.hover?.(click, link.text);
  s.press();
  link.activate({ ctrlKey: false } as MouseEvent, link.text);
  expect(s.opened).toEqual([]);
});
